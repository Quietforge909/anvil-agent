use super::transport::{DownloadTransport, DownloadTransportRequest, DownloadTransportResponse};
use super::types::{
    DOWNLOAD_PROFILE_VERSION, DOWNLOAD_RECEIPT_VERSION, DownloadError, DownloadProfile,
    DownloadReceipt, DownloadRedirect, DownloadRequest,
};
use local_ai_core::{ActionId, Sha256Digest};
use local_ai_research::{AddressResolver, PublicUrl, UrlPolicy, is_public_ip};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;
use url::Host;

const CHECKPOINT_VERSION: u32 = 1;
const OPERATION_RECEIPT_VERSION: u32 = 1;
const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024;
const MAX_OPERATION_RECEIPT_BYTES: u64 = 256 * 1024;
const MAX_PURPOSE_BYTES: usize = 2_048;
const MAX_HEADER_VALUE_BYTES: usize = 16 * 1024;
const MAX_RESOLVED_ADDRESSES: usize = 16;
const STREAM_BUFFER_BYTES: usize = 256 * 1024;

pub struct DownloadManager<R, T> {
    profile: DownloadProfile,
    policy: UrlPolicy,
    resolver: R,
    transport: T,
    staging_root: PathBuf,
    objects_root: PathBuf,
    operations_root: PathBuf,
    #[cfg(windows)]
    _native_roots: [local_ai_host::filesystem::Root; 4],
    profile_sha256: Sha256Digest,
    isolation_profile_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DownloadCheckpoint {
    version: u32,
    action_id: ActionId,
    request_sha256: Sha256Digest,
    observed_bytes: u64,
    declared_total_bytes: Option<u64>,
    etag: Option<String>,
    last_modified: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DownloadOperationReceipt {
    version: u32,
    action_id: ActionId,
    request_sha256: Sha256Digest,
    receipt: DownloadReceipt,
}

#[derive(Clone, Debug)]
struct ResumeState {
    observed_bytes: u64,
    declared_total_bytes: Option<u64>,
    etag: Option<String>,
    last_modified: Option<String>,
}

impl ResumeState {
    const fn fresh() -> Self {
        Self {
            observed_bytes: 0,
            declared_total_bytes: None,
            etag: None,
            last_modified: None,
        }
    }

    fn validator(&self) -> Option<String> {
        self.etag.clone().or_else(|| self.last_modified.clone())
    }
}

struct TransferMetadata {
    declared_total_bytes: Option<u64>,
    expected_segment_bytes: Option<u64>,
    media_type: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    append_offset: u64,
}

impl<R, T> DownloadManager<R, T>
where
    R: AddressResolver,
    T: DownloadTransport,
{
    pub fn open(
        mut profile: DownloadProfile,
        resolver: R,
        transport: T,
    ) -> Result<Self, DownloadError> {
        validate_profile(&profile)?;
        ensure_directory(&profile.quarantine_root)?;
        profile.quarantine_root = fs::canonicalize(&profile.quarantine_root)?;
        let staging_root = profile.quarantine_root.join("staging");
        let objects_root = profile.quarantine_root.join("sha256");
        let operations_root = profile.quarantine_root.join("operations");
        ensure_directory(&staging_root)?;
        ensure_directory(&objects_root)?;
        ensure_directory(&operations_root)?;
        #[cfg(windows)]
        let native_roots = {
            use local_ai_host::filesystem::Root;
            let root = Root::open(&profile.quarantine_root)?;
            let subroot = |name| root.open_directory(name).map_err(native_open_error);
            [
                subroot("staging")?,
                subroot("sha256")?,
                subroot("operations")?,
                root,
            ]
        };
        let policy = UrlPolicy {
            allow_http: false,
            allow_non_default_ports: false,
            allowed_domains: profile.allowed_domains.clone(),
            max_url_bytes: 8 * 1024,
        };
        let profile_sha256 = digest_json(&profile)?;
        let isolation_profile_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&serde_json::json!({
                "profile_sha256": profile_sha256,
                "network": "public-https-exact-resolver-v1",
                "redirects": "manual-revalidation-v1",
                "proxy": "disabled",
            }))?);
        Ok(Self {
            profile,
            policy,
            resolver,
            transport,
            staging_root,
            objects_root,
            operations_root,
            #[cfg(windows)]
            _native_roots: native_roots,
            profile_sha256,
            isolation_profile_sha256,
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &DownloadProfile {
        &self.profile
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.isolation_profile_sha256
    }

    #[must_use]
    pub fn transport_identity(&self) -> &'static str {
        self.transport.identity()
    }

    /// Download one exact public HTTPS representation into content-addressed
    /// quarantine. An interrupted idempotent action can reuse only a durable
    /// range checkpoint bound to the same request and representation validator.
    #[allow(clippy::too_many_lines)]
    pub fn download(
        &self,
        action_id: ActionId,
        request: &DownloadRequest,
        retrieved_at_ms: i64,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<DownloadReceipt, DownloadError> {
        self.validate_request(request, retrieved_at_ms)?;
        let started = Instant::now();
        let requested = self.policy.parse(&request.url)?;
        let requested_url = requested.canonical().to_owned();
        let request_sha256 = digest_json(request)?;
        let part_path = self.part_path(action_id);
        let checkpoint_path = self.checkpoint_path(action_id);
        let operation_path = self.operation_path(action_id);
        if let Some(receipt) = self.load_completed_operation(
            action_id,
            request_sha256,
            request,
            &requested_url,
            &part_path,
            &checkpoint_path,
            &operation_path,
        )? {
            return Ok(receipt);
        }
        let mut resume = self.load_resume(
            action_id,
            request_sha256,
            request.max_bytes,
            &part_path,
            &checkpoint_path,
        )?;
        let mut restarted_after_range_refusal = false;

        'request: loop {
            let attempted_resume = resume.observed_bytes;
            let mut current = requested.clone();
            let mut redirects = Vec::new();
            let mut visited = HashSet::from([requested_url.clone()]);

            loop {
                if cancelled() {
                    return self.interrupted(
                        action_id,
                        request_sha256,
                        &part_path,
                        &checkpoint_path,
                        &resume,
                        "cancelled before the next HTTP request",
                    );
                }
                let addresses = self.resolve_public(&current, self.remaining(started)?)?;
                let response = self.transport.get(&self.transport_request(
                    current.clone(),
                    addresses,
                    &resume,
                    self.remaining(started)?,
                ))?;
                if response.header_bytes > self.profile.maximum_header_bytes {
                    return Err(DownloadError::InvalidHeaders("header byte limit"));
                }
                if is_redirect(response.status) {
                    if redirects.len() >= usize::from(self.profile.maximum_redirects) {
                        return Err(DownloadError::TooManyRedirects);
                    }
                    let location = response.location.ok_or(DownloadError::MissingLocation)?;
                    let joined = current.as_url().join(&location).map_err(|error| {
                        DownloadError::Url(local_ai_research::UrlPolicyError::Parse(error))
                    })?;
                    let next = self.policy.parse(joined.as_str())?;
                    if !visited.insert(next.canonical().to_owned()) {
                        return Err(DownloadError::RedirectCycle(next.canonical().to_owned()));
                    }
                    redirects.push(DownloadRedirect {
                        status: response.status,
                        from_url: current.canonical().to_owned(),
                        to_url: next.canonical().to_owned(),
                    });
                    current = next;
                    continue;
                }

                if response.status == 416
                    && resume.observed_bytes > 0
                    && !restarted_after_range_refusal
                {
                    self.restart_partial(&part_path, &checkpoint_path)?;
                    resume = ResumeState::fresh();
                    restarted_after_range_refusal = true;
                    continue 'request;
                }
                if !matches!(response.status, 200 | 206) {
                    return Err(DownloadError::HttpStatus(response.status));
                }
                let metadata = Self::validate_transfer_response(request, &resume, &response)?;
                if metadata.append_offset == 0 && attempted_resume > 0 {
                    self.restart_partial(&part_path, &checkpoint_path)?;
                }
                let (observed_bytes, sha256) = self.copy_response_body(
                    action_id,
                    request_sha256,
                    request.max_bytes,
                    &part_path,
                    &checkpoint_path,
                    &metadata,
                    response.body,
                    cancelled,
                )?;
                Self::verify_completion(request, &metadata, observed_bytes, sha256)?;
                let quarantine_path = self.object_path(sha256);
                let receipt = DownloadReceipt {
                    version: DOWNLOAD_RECEIPT_VERSION,
                    action_id,
                    requested_url,
                    final_url: current.canonical().to_owned(),
                    redirects,
                    purpose: request.purpose.clone(),
                    declared_bytes: metadata.declared_total_bytes,
                    observed_bytes,
                    sha256,
                    expected_sha256_matched: request.expected_sha256.map(|_| true),
                    media_type: metadata.media_type,
                    etag: metadata.etag,
                    last_modified: metadata.last_modified,
                    quarantine_path,
                    resumed_from_bytes: metadata.append_offset,
                    retrieved_at_ms,
                    download_profile_sha256: self.profile_sha256,
                    transport_identity: self.transport.identity().to_owned(),
                };
                self.save_completed_operation(
                    action_id,
                    request_sha256,
                    &receipt,
                    &operation_path,
                )?;
                let published =
                    self.commit_quarantine(&part_path, &checkpoint_path, sha256, observed_bytes)?;
                if published != receipt.quarantine_path {
                    return Err(DownloadError::InvalidCheckpoint);
                }
                return Ok(receipt);
            }
        }
    }

    fn validate_request(
        &self,
        request: &DownloadRequest,
        retrieved_at_ms: i64,
    ) -> Result<(), DownloadError> {
        if retrieved_at_ms <= 0 {
            return Err(DownloadError::InvalidRequest("retrieval time"));
        }
        if request.purpose.trim().is_empty() || request.purpose.len() > MAX_PURPOSE_BYTES {
            return Err(DownloadError::InvalidRequest("purpose"));
        }
        if request.max_bytes == 0 || request.max_bytes > self.profile.maximum_artifact_bytes {
            return Err(DownloadError::InvalidRequest("maximum bytes"));
        }
        if request
            .expected_bytes
            .is_some_and(|expected| expected > request.max_bytes)
        {
            return Err(DownloadError::InvalidRequest("expected bytes"));
        }
        Ok(())
    }

    fn transport_request(
        &self,
        url: PublicUrl,
        addresses: Vec<SocketAddr>,
        resume: &ResumeState,
        remaining: Duration,
    ) -> DownloadTransportRequest {
        DownloadTransportRequest {
            url,
            addresses,
            range_start: (resume.observed_bytes > 0).then_some(resume.observed_bytes),
            if_range: resume.validator(),
            maximum_header_bytes: self.profile.maximum_header_bytes,
            dns_timeout: Duration::from_millis(self.profile.dns_timeout_ms).min(remaining),
            connect_timeout: Duration::from_millis(self.profile.connect_timeout_ms).min(remaining),
            response_timeout: Duration::from_millis(self.profile.response_timeout_ms)
                .min(remaining),
            body_timeout: Duration::from_millis(self.profile.body_timeout_ms).min(remaining),
            total_timeout: remaining,
        }
    }

    fn remaining(&self, started: Instant) -> Result<Duration, DownloadError> {
        Duration::from_millis(self.profile.total_timeout_ms)
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(DownloadError::TotalTimeout)
    }

    fn resolve_public(
        &self,
        url: &PublicUrl,
        remaining: Duration,
    ) -> Result<Vec<SocketAddr>, DownloadError> {
        let port = url.port();
        let addresses = match url.as_url().host().ok_or(DownloadError::InvalidAddresses)? {
            Host::Ipv4(address) => vec![SocketAddr::new(IpAddr::V4(address), port)],
            Host::Ipv6(address) => vec![SocketAddr::new(IpAddr::V6(address), port)],
            Host::Domain(host) => self.resolver.resolve(
                host,
                port,
                Duration::from_millis(self.profile.dns_timeout_ms).min(remaining),
            )?,
        };
        if addresses.is_empty() || addresses.len() > MAX_RESOLVED_ADDRESSES {
            return Err(DownloadError::InvalidAddresses);
        }
        let mut unique = BTreeSet::new();
        for address in addresses {
            if address.port() != port {
                return Err(DownloadError::InvalidAddresses);
            }
            if !is_public_ip(address.ip()) {
                return Err(DownloadError::NonPublicAddress(address.ip()));
            }
            unique.insert(address);
        }
        Ok(unique.into_iter().collect())
    }

    fn validate_transfer_response<B>(
        request: &DownloadRequest,
        resume: &ResumeState,
        response: &DownloadTransportResponse<B>,
    ) -> Result<TransferMetadata, DownloadError> {
        if response
            .content_encoding
            .as_deref()
            .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
        {
            return Err(DownloadError::InvalidHeaders("encoded artifact body"));
        }
        let content_length = response
            .content_length
            .as_deref()
            .map(parse_u64_header)
            .transpose()?;
        let media_type = response
            .content_type
            .as_deref()
            .map(parse_media_type)
            .transpose()?;
        let etag = response
            .etag
            .as_deref()
            .map(bounded_header_value)
            .transpose()?;
        let last_modified = response
            .last_modified
            .as_deref()
            .map(bounded_header_value)
            .transpose()?;

        let (append_offset, declared_total_bytes, expected_segment_bytes) =
            if response.status == 206 {
                if resume.observed_bytes == 0 {
                    return Err(DownloadError::RangeMismatch);
                }
                validate_resume_validator(resume, etag.as_deref(), last_modified.as_deref())?;
                let (start, end, total) = parse_content_range(
                    response
                        .content_range
                        .as_deref()
                        .ok_or(DownloadError::RangeMismatch)?,
                )?;
                if start != resume.observed_bytes
                    || resume
                        .declared_total_bytes
                        .is_some_and(|expected| expected != total)
                {
                    return Err(DownloadError::RangeMismatch);
                }
                let segment = end
                    .checked_sub(start)
                    .and_then(|value| value.checked_add(1))
                    .ok_or(DownloadError::RangeMismatch)?;
                if content_length.is_some_and(|length| length != segment) {
                    return Err(DownloadError::RangeMismatch);
                }
                (start, Some(total), Some(segment))
            } else {
                (0, content_length, content_length)
            };

        if let Some(declared) = declared_total_bytes {
            if declared > request.max_bytes {
                return Err(DownloadError::TooLarge {
                    maximum: request.max_bytes,
                    observed_at_least: declared,
                });
            }
            if request
                .expected_bytes
                .is_some_and(|expected| expected != declared)
            {
                return Err(DownloadError::LengthMismatch {
                    expected: request.expected_bytes.unwrap_or_default(),
                    actual: declared,
                });
            }
        }
        let response_etag = strong_etag(etag);
        let (etag, last_modified) = if append_offset > 0 {
            (
                response_etag.or_else(|| resume.etag.clone()),
                last_modified.or_else(|| resume.last_modified.clone()),
            )
        } else {
            (response_etag, last_modified)
        };
        Ok(TransferMetadata {
            declared_total_bytes,
            expected_segment_bytes,
            media_type,
            etag,
            last_modified,
            append_offset,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_response_body<B: Read>(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        maximum_bytes: u64,
        part_path: &Path,
        checkpoint_path: &Path,
        metadata: &TransferMetadata,
        mut body: B,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(u64, Sha256Digest), DownloadError> {
        let mut hasher = if metadata.append_offset == 0 {
            File::create(part_path)?;
            Sha256::new()
        } else {
            hash_existing(part_path, metadata.append_offset)?
        };
        let mut output = OpenOptions::new().append(true).open(part_path)?;
        let mut observed = metadata.append_offset;
        let mut segment_bytes = 0_u64;
        let mut next_checkpoint = observed.saturating_add(self.profile.checkpoint_interval_bytes);
        let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES].into_boxed_slice();
        loop {
            if cancelled() {
                output.sync_data()?;
                let state = ResumeState {
                    observed_bytes: observed,
                    declared_total_bytes: metadata.declared_total_bytes,
                    etag: metadata.etag.clone(),
                    last_modified: metadata.last_modified.clone(),
                };
                self.save_checkpoint(action_id, request_sha256, checkpoint_path, &state)?;
                return Err(DownloadError::Interrupted {
                    observed_bytes: observed,
                    detail: "cancelled during body transfer".to_owned(),
                });
            }
            let read = match body.read(&mut buffer) {
                Ok(read) => read,
                Err(error) => {
                    output.sync_data()?;
                    let state = ResumeState {
                        observed_bytes: observed,
                        declared_total_bytes: metadata.declared_total_bytes,
                        etag: metadata.etag.clone(),
                        last_modified: metadata.last_modified.clone(),
                    };
                    self.save_checkpoint(action_id, request_sha256, checkpoint_path, &state)?;
                    return Err(DownloadError::Interrupted {
                        observed_bytes: observed,
                        detail: error.to_string(),
                    });
                }
            };
            if read == 0 {
                break;
            }
            let read_u64 = u64::try_from(read).map_err(|_| DownloadError::TooLarge {
                maximum: maximum_bytes,
                observed_at_least: u64::MAX,
            })?;
            let next = observed
                .checked_add(read_u64)
                .ok_or(DownloadError::TooLarge {
                    maximum: maximum_bytes,
                    observed_at_least: u64::MAX,
                })?;
            if next > maximum_bytes {
                return Err(DownloadError::TooLarge {
                    maximum: maximum_bytes,
                    observed_at_least: next,
                });
            }
            output.write_all(&buffer[..read])?;
            hasher.update(&buffer[..read]);
            observed = next;
            segment_bytes = segment_bytes
                .checked_add(read_u64)
                .ok_or(DownloadError::TooLarge {
                    maximum: maximum_bytes,
                    observed_at_least: u64::MAX,
                })?;
            if observed >= next_checkpoint {
                output.sync_data()?;
                let state = ResumeState {
                    observed_bytes: observed,
                    declared_total_bytes: metadata.declared_total_bytes,
                    etag: metadata.etag.clone(),
                    last_modified: metadata.last_modified.clone(),
                };
                self.save_checkpoint(action_id, request_sha256, checkpoint_path, &state)?;
                next_checkpoint = observed.saturating_add(self.profile.checkpoint_interval_bytes);
            }
        }
        output.sync_all()?;
        if metadata
            .expected_segment_bytes
            .is_some_and(|expected| expected != segment_bytes)
        {
            return Err(DownloadError::LengthMismatch {
                expected: metadata.expected_segment_bytes.unwrap_or_default(),
                actual: segment_bytes,
            });
        }
        Ok((observed, Sha256Digest::from_bytes(hasher.finalize().into())))
    }

    fn verify_completion(
        request: &DownloadRequest,
        metadata: &TransferMetadata,
        observed_bytes: u64,
        sha256: Sha256Digest,
    ) -> Result<(), DownloadError> {
        if let Some(expected) = metadata.declared_total_bytes
            && expected != observed_bytes
        {
            return Err(DownloadError::LengthMismatch {
                expected,
                actual: observed_bytes,
            });
        }
        if let Some(expected) = request.expected_bytes
            && expected != observed_bytes
        {
            return Err(DownloadError::LengthMismatch {
                expected,
                actual: observed_bytes,
            });
        }
        if request
            .expected_sha256
            .is_some_and(|expected| expected != sha256)
        {
            return Err(DownloadError::DigestMismatch);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn load_completed_operation(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        request: &DownloadRequest,
        requested_url: &str,
        part_path: &Path,
        checkpoint_path: &Path,
        operation_path: &Path,
    ) -> Result<Option<DownloadReceipt>, DownloadError> {
        let metadata = match fs::symlink_metadata(operation_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > MAX_OPERATION_RECEIPT_BYTES
        {
            return Err(DownloadError::InvalidCheckpoint);
        }
        let operation: DownloadOperationReceipt =
            serde_json::from_slice(&fs::read(operation_path)?)?;
        if operation.version != OPERATION_RECEIPT_VERSION
            || operation.action_id != action_id
            || operation.request_sha256 != request_sha256
        {
            return Err(DownloadError::InvalidCheckpoint);
        }
        self.validate_completed_receipt(action_id, request, requested_url, &operation.receipt)?;

        match fs::symlink_metadata(&operation.receipt.quarantine_path) {
            Ok(_) => {
                verify_file(
                    &operation.receipt.quarantine_path,
                    operation.receipt.observed_bytes,
                    operation.receipt.sha256,
                )?;
                remove_if_file(part_path)?;
                remove_if_file(checkpoint_path)?;
                sync_directory(&self.staging_root)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                verify_file(
                    part_path,
                    operation.receipt.observed_bytes,
                    operation.receipt.sha256,
                )
                .map_err(|_| DownloadError::InvalidCheckpoint)?;
                let published = self.commit_quarantine(
                    part_path,
                    checkpoint_path,
                    operation.receipt.sha256,
                    operation.receipt.observed_bytes,
                )?;
                if published != operation.receipt.quarantine_path {
                    return Err(DownloadError::InvalidCheckpoint);
                }
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Some(operation.receipt))
    }

    fn validate_completed_receipt(
        &self,
        action_id: ActionId,
        request: &DownloadRequest,
        requested_url: &str,
        receipt: &DownloadReceipt,
    ) -> Result<(), DownloadError> {
        if receipt.version != DOWNLOAD_RECEIPT_VERSION
            || receipt.action_id != action_id
            || receipt.requested_url != requested_url
            || receipt.purpose != request.purpose
            || receipt.observed_bytes > request.max_bytes
            || receipt.retrieved_at_ms <= 0
            || receipt.download_profile_sha256 != self.profile_sha256
            || receipt.transport_identity != self.transport.identity()
            || receipt.quarantine_path != self.object_path(receipt.sha256)
            || receipt.redirects.len() > usize::from(self.profile.maximum_redirects)
            || receipt
                .declared_bytes
                .is_some_and(|declared| declared != receipt.observed_bytes)
            || request
                .expected_bytes
                .is_some_and(|expected| expected != receipt.observed_bytes)
            || request
                .expected_sha256
                .is_some_and(|expected| expected != receipt.sha256)
            || receipt.expected_sha256_matched != request.expected_sha256.map(|_| true)
        {
            return Err(DownloadError::InvalidCheckpoint);
        }
        if let Some(media_type) = &receipt.media_type
            && parse_media_type(media_type)? != *media_type
        {
            return Err(DownloadError::InvalidCheckpoint);
        }
        if let Some(etag) = &receipt.etag
            && strong_etag(Some(bounded_header_value(etag)?)) != Some(etag.clone())
        {
            return Err(DownloadError::InvalidCheckpoint);
        }
        if let Some(last_modified) = &receipt.last_modified {
            bounded_header_value(last_modified)?;
        }

        let final_url = self.policy.parse(&receipt.final_url)?;
        if final_url.canonical() != receipt.final_url {
            return Err(DownloadError::InvalidCheckpoint);
        }
        let mut prior = requested_url;
        for redirect in &receipt.redirects {
            if !is_redirect(redirect.status) || redirect.from_url != prior {
                return Err(DownloadError::InvalidCheckpoint);
            }
            let from = self.policy.parse(&redirect.from_url)?;
            let to = self.policy.parse(&redirect.to_url)?;
            if from.canonical() != redirect.from_url || to.canonical() != redirect.to_url {
                return Err(DownloadError::InvalidCheckpoint);
            }
            prior = &redirect.to_url;
        }
        if prior != receipt.final_url {
            return Err(DownloadError::InvalidCheckpoint);
        }
        Ok(())
    }

    fn save_completed_operation(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        receipt: &DownloadReceipt,
        operation_path: &Path,
    ) -> Result<(), DownloadError> {
        let operation = DownloadOperationReceipt {
            version: OPERATION_RECEIPT_VERSION,
            action_id,
            request_sha256,
            receipt: receipt.clone(),
        };
        let bytes = serde_json::to_vec(&operation)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_OPERATION_RECEIPT_BYTES {
            return Err(DownloadError::InvalidCheckpoint);
        }
        let mut staged = NamedTempFile::new_in(&self.operations_root)?;
        staged.write_all(&bytes)?;
        seal_file(staged.path())?;
        staged.as_file_mut().sync_all()?;
        let publication = rename_no_replace(staged.path(), operation_path);
        #[cfg(windows)]
        if publication.is_err() {
            // Let the exact owned temporary file be cleaned after any failure.
            unseal_staged_file(staged.path())?;
        }
        match publication {
            Ok(()) => {}
            Err(error) => {
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
                let retained: DownloadOperationReceipt =
                    serde_json::from_slice(&fs::read(operation_path)?)?;
                if retained != operation {
                    return Err(DownloadError::InvalidCheckpoint);
                }
            }
        }
        sync_directory(&self.operations_root)?;
        Ok(())
    }

    fn load_resume(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        maximum_bytes: u64,
        part_path: &Path,
        checkpoint_path: &Path,
    ) -> Result<ResumeState, DownloadError> {
        let checkpoint = match fs::symlink_metadata(checkpoint_path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.len() > MAX_CHECKPOINT_BYTES
                {
                    return Err(DownloadError::InvalidCheckpoint);
                }
                Some(serde_json::from_slice::<DownloadCheckpoint>(&fs::read(
                    checkpoint_path,
                )?)?)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let part_metadata = match fs::symlink_metadata(part_path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    return Err(DownloadError::InvalidCheckpoint);
                }
                Some(metadata)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let Some(checkpoint) = checkpoint else {
            if part_metadata.is_some() {
                File::create(part_path)?.sync_all()?;
            }
            return Ok(ResumeState::fresh());
        };
        if checkpoint.version != CHECKPOINT_VERSION
            || checkpoint.action_id != action_id
            || checkpoint.request_sha256 != request_sha256
            || checkpoint.observed_bytes > maximum_bytes
            || checkpoint
                .declared_total_bytes
                .is_some_and(|total| total > maximum_bytes)
        {
            return Err(DownloadError::InvalidCheckpoint);
        }
        let Some(part_metadata) = part_metadata else {
            return Err(DownloadError::InvalidCheckpoint);
        };
        if part_metadata.len() < checkpoint.observed_bytes {
            return Err(DownloadError::InvalidCheckpoint);
        }
        if part_metadata.len() > checkpoint.observed_bytes {
            OpenOptions::new()
                .write(true)
                .open(part_path)?
                .set_len(checkpoint.observed_bytes)?;
        }
        let mut resume = ResumeState {
            observed_bytes: checkpoint.observed_bytes,
            declared_total_bytes: checkpoint.declared_total_bytes,
            etag: checkpoint.etag,
            last_modified: checkpoint.last_modified,
        };
        if resume.observed_bytes > 0 && resume.validator().is_none() {
            self.restart_partial(part_path, checkpoint_path)?;
            resume = ResumeState::fresh();
        }
        Ok(resume)
    }

    fn save_checkpoint(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        checkpoint_path: &Path,
        state: &ResumeState,
    ) -> Result<(), DownloadError> {
        let checkpoint = DownloadCheckpoint {
            version: CHECKPOINT_VERSION,
            action_id,
            request_sha256,
            observed_bytes: state.observed_bytes,
            declared_total_bytes: state.declared_total_bytes,
            etag: state.etag.clone(),
            last_modified: state.last_modified.clone(),
        };
        let bytes = serde_json::to_vec(&checkpoint)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CHECKPOINT_BYTES {
            return Err(DownloadError::InvalidCheckpoint);
        }
        let mut staged = NamedTempFile::new_in(&self.staging_root)?;
        staged.write_all(&bytes)?;
        staged.as_file_mut().sync_all()?;
        fs::rename(staged.path(), checkpoint_path)?;
        sync_directory(&self.staging_root)?;
        Ok(())
    }

    fn interrupted<U>(
        &self,
        action_id: ActionId,
        request_sha256: Sha256Digest,
        part_path: &Path,
        checkpoint_path: &Path,
        state: &ResumeState,
        detail: &str,
    ) -> Result<U, DownloadError> {
        if state.observed_bytes > 0 {
            if let Ok(file) = File::open(part_path) {
                #[cfg(target_os = "linux")]
                file.sync_all()?;
                #[cfg(windows)]
                {
                    drop(file);
                    OpenOptions::new().write(true).open(part_path)?.sync_all()?;
                }
            }
            self.save_checkpoint(action_id, request_sha256, checkpoint_path, state)?;
        }
        Err(DownloadError::Interrupted {
            observed_bytes: state.observed_bytes,
            detail: detail.to_owned(),
        })
    }

    fn restart_partial(
        &self,
        part_path: &Path,
        checkpoint_path: &Path,
    ) -> Result<(), DownloadError> {
        File::create(part_path)?.sync_all()?;
        remove_if_file(checkpoint_path)?;
        sync_directory(&self.staging_root)?;
        Ok(())
    }

    fn commit_quarantine(
        &self,
        part_path: &Path,
        checkpoint_path: &Path,
        sha256: Sha256Digest,
        bytes: u64,
    ) -> Result<PathBuf, DownloadError> {
        let encoded = sha256.to_hex();
        let parent = self.objects_root.join(&encoded[..2]);
        ensure_directory(&parent)?;
        let destination = parent.join(&encoded);
        seal_and_sync_staged_file(part_path)?;
        match rename_no_replace(part_path, &destination) {
            Ok(()) => {}
            Err(error) => {
                if error.kind() != std::io::ErrorKind::AlreadyExists
                    || verify_file(&destination, bytes, sha256).is_err()
                {
                    return Err(DownloadError::QuarantineConflict);
                }
                #[cfg(windows)]
                unseal_staged_file(part_path)?;
                fs::remove_file(part_path)?;
            }
        }
        verify_file(&destination, bytes, sha256)?;
        remove_if_file(checkpoint_path)?;
        sync_directory(&self.staging_root)?;
        sync_directory(&parent)?;
        Ok(destination)
    }

    fn part_path(&self, action_id: ActionId) -> PathBuf {
        self.staging_root.join(format!("{action_id}.part"))
    }

    fn checkpoint_path(&self, action_id: ActionId) -> PathBuf {
        self.staging_root.join(format!("{action_id}.json"))
    }

    fn operation_path(&self, action_id: ActionId) -> PathBuf {
        self.operations_root.join(format!("{action_id}.json"))
    }

    fn object_path(&self, sha256: Sha256Digest) -> PathBuf {
        let encoded = sha256.to_hex();
        self.objects_root.join(&encoded[..2]).join(encoded)
    }
}

fn validate_profile(profile: &DownloadProfile) -> Result<(), DownloadError> {
    let timeouts = [
        profile.dns_timeout_ms,
        profile.connect_timeout_ms,
        profile.response_timeout_ms,
        profile.body_timeout_ms,
        profile.total_timeout_ms,
    ];
    if profile.version != DOWNLOAD_PROFILE_VERSION
        || profile.maximum_artifact_bytes == 0
        || profile.maximum_redirects > 16
        || profile.maximum_header_bytes == 0
        || profile.maximum_header_bytes > 1024 * 1024
        || timeouts.contains(&0)
        || timeouts
            .iter()
            .any(|value| *value > 7 * 24 * 60 * 60 * 1_000)
        || profile.checkpoint_interval_bytes == 0
        || profile.checkpoint_interval_bytes > profile.maximum_artifact_bytes
        || profile.allowed_domains.len() > 1_024
    {
        return Err(DownloadError::InvalidProfile("shape or limits"));
    }
    if profile.allowed_domains.iter().any(|domain| {
        domain.is_empty()
            || domain.len() > 253
            || domain.chars().any(char::is_control)
            || domain.contains('/')
            || !domain.contains('.')
    }) {
        return Err(DownloadError::InvalidProfile("allowed domain"));
    }
    Ok(())
}

fn validate_resume_validator(
    resume: &ResumeState,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<(), DownloadError> {
    if let Some(expected) = &resume.etag {
        if etag != Some(expected.as_str()) {
            return Err(DownloadError::ValidatorMismatch);
        }
    } else if let Some(expected) = &resume.last_modified
        && last_modified != Some(expected.as_str())
    {
        return Err(DownloadError::ValidatorMismatch);
    }
    Ok(())
}

fn strong_etag(value: Option<String>) -> Option<String> {
    value.filter(|etag| !etag.trim_start().starts_with("W/"))
}

fn parse_u64_header(value: &str) -> Result<u64, DownloadError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DownloadError::InvalidHeaders("invalid decimal header"));
    }
    value
        .parse()
        .map_err(|_| DownloadError::InvalidHeaders("decimal header overflow"))
}

fn parse_content_range(value: &str) -> Result<(u64, u64, u64), DownloadError> {
    let value = value
        .strip_prefix("bytes ")
        .ok_or(DownloadError::RangeMismatch)?;
    let (range, total) = value.split_once('/').ok_or(DownloadError::RangeMismatch)?;
    let (start, end) = range.split_once('-').ok_or(DownloadError::RangeMismatch)?;
    let start = parse_u64_header(start)?;
    let end = parse_u64_header(end)?;
    let total = parse_u64_header(total)?;
    if end < start || total == 0 || end >= total {
        return Err(DownloadError::RangeMismatch);
    }
    Ok((start, end, total))
}

fn bounded_header_value(value: &str) -> Result<String, DownloadError> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_HEADER_VALUE_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(DownloadError::InvalidHeaders("invalid header value"));
    }
    Ok(value.to_owned())
}

fn parse_media_type(value: &str) -> Result<String, DownloadError> {
    let value = bounded_header_value(value)?;
    let media_type = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media_type.is_empty()
        || !media_type
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'+' | b'-' | b'.'))
    {
        return Err(DownloadError::InvalidHeaders("invalid media type"));
    }
    Ok(media_type)
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn hash_existing(path: &Path, expected_bytes: u64) -> Result<Sha256, DownloadError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        observed = observed
            .checked_add(u64::try_from(read).map_err(|_| DownloadError::InvalidCheckpoint)?)
            .ok_or(DownloadError::InvalidCheckpoint)?;
        if observed > expected_bytes {
            return Err(DownloadError::InvalidCheckpoint);
        }
        hasher.update(&buffer[..read]);
    }
    if observed != expected_bytes {
        return Err(DownloadError::InvalidCheckpoint);
    }
    Ok(hasher)
}

fn verify_file(
    path: &Path,
    expected_bytes: u64,
    expected_sha256: Sha256Digest,
) -> Result<(), DownloadError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() != expected_bytes
    {
        return Err(DownloadError::QuarantineConflict);
    }
    let hasher = hash_existing(path, expected_bytes)?;
    if Sha256Digest::from_bytes(hasher.finalize().into()) != expected_sha256 {
        return Err(DownloadError::QuarantineConflict);
    }
    Ok(())
}

fn remove_if_file(path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            fs::remove_file(path)?;
        }
        Ok(_) => return Err(DownloadError::InvalidCheckpoint),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn ensure_directory(path: &Path) -> Result<(), DownloadError> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(DownloadError::InvalidProfile("unsafe quarantine directory"));
        }
    } else {
        fs::create_dir_all(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(DownloadError::InvalidProfile("unsafe quarantine directory"));
        }
    }
    #[cfg(windows)]
    local_ai_host::private_fs::restrict(path)?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), DownloadError> {
    local_ai_host::private_fs::sync_directory(path)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_no_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, source, CWD, target, RenameFlags::NOREPLACE).map_err(std::io::Error::from)
}
#[cfg(windows)]
fn native_open_error(error: local_ai_host::filesystem::OpenError) -> std::io::Error {
    match error {
        local_ai_host::filesystem::OpenError::Io(error) => error,
        other => std::io::Error::new(std::io::ErrorKind::InvalidInput, other),
    }
}
#[cfg(windows)]
fn rename_no_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    use local_ai_host::filesystem::Root;
    let name = |path: &Path| {
        path.file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Invalid quarantine filename",
                )
            })
    };
    let parent = |path: &Path| {
        path.parent()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Missing quarantine parent",
                )
            })
            .and_then(Root::open)
    };
    parent(source)?
        .rename_child_no_replace_into(&name(source)?, &parent(target)?, &name(target)?)
        .map_err(native_open_error)
}
fn seal_file(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))
    }
    #[cfg(windows)]
    {
        local_ai_host::private_fs::restrict(path)?;
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions)
    }
}
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn unseal_staged_file(path: &Path) -> std::io::Result<()> {
    // Windows attribute only; the protected owner DACL remains unchanged.
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}
fn seal_and_sync_staged_file(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        seal_file(path)?;
        File::open(path)?.sync_all()
    }
    #[cfg(windows)]
    {
        // Flush a writable handle before sealing: Windows cannot flush a read-only handle.
        unseal_staged_file(path)?;
        OpenOptions::new().write(true).open(path)?.sync_all()?;
        seal_file(path)
    }
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, DownloadError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

#[cfg(test)]
mod tests {
    use super::{DOWNLOAD_PROFILE_VERSION, DownloadManager, DownloadProfile, DownloadRequest};
    use crate::download::{
        DownloadError, DownloadTransport, DownloadTransportRequest, DownloadTransportResponse,
    };
    use local_ai_core::{ActionId, Sha256Digest};
    use local_ai_research::{AddressResolver, FetchError};
    use std::collections::VecDeque;
    use std::io::{self, Read};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Clone)]
    struct FixedResolver {
        addresses: Vec<SocketAddr>,
    }

    impl AddressResolver for FixedResolver {
        fn resolve(
            &self,
            _host: &str,
            _port: u16,
            _timeout: Duration,
        ) -> Result<Vec<SocketAddr>, FetchError> {
            Ok(self.addresses.clone())
        }
    }

    struct TestBody {
        bytes: Vec<u8>,
        position: usize,
        fail_at: Option<usize>,
    }

    impl Read for TestBody {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if self.fail_at.is_some_and(|limit| self.position >= limit) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "fixture interruption",
                ));
            }
            let stop = self
                .fail_at
                .map_or(self.bytes.len(), |limit| limit.min(self.bytes.len()));
            if self.position >= stop {
                return Ok(0);
            }
            let count = output.len().min(stop - self.position);
            output[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
            self.position += count;
            Ok(count)
        }
    }

    struct QueuedResponse {
        status: u16,
        content_type: Option<String>,
        content_encoding: Option<String>,
        content_length: Option<String>,
        content_range: Option<String>,
        location: Option<String>,
        etag: Option<String>,
        last_modified: Option<String>,
        body: TestBody,
    }

    struct QueueTransport {
        responses: Mutex<VecDeque<QueuedResponse>>,
        requests: Mutex<Vec<DownloadTransportRequest>>,
    }

    impl QueueTransport {
        fn new(responses: Vec<QueuedResponse>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl DownloadTransport for QueueTransport {
        type Body = TestBody;

        fn get(
            &self,
            request: &DownloadTransportRequest,
        ) -> Result<DownloadTransportResponse<Self::Body>, DownloadError> {
            self.requests
                .lock()
                .expect("request log")
                .push(request.clone());
            let response = self
                .responses
                .lock()
                .expect("response queue")
                .pop_front()
                .ok_or_else(|| DownloadError::Transport("fixture exhausted".into()))?;
            Ok(DownloadTransportResponse {
                status: response.status,
                content_type: response.content_type,
                content_encoding: response.content_encoding,
                content_length: response.content_length,
                content_range: response.content_range,
                location: response.location,
                etag: response.etag,
                last_modified: response.last_modified,
                header_bytes: 128,
                body: response.body,
            })
        }

        fn identity(&self) -> &'static str {
            "fixture-transport/v1"
        }
    }

    fn response(status: u16, bytes: &[u8]) -> QueuedResponse {
        QueuedResponse {
            status,
            content_type: Some("application/octet-stream".into()),
            content_encoding: None,
            content_length: Some(bytes.len().to_string()),
            content_range: None,
            location: None,
            etag: Some("\"v1\"".into()),
            last_modified: None,
            body: TestBody {
                bytes: bytes.to_vec(),
                position: 0,
                fail_at: None,
            },
        }
    }

    fn profile(root: &std::path::Path) -> DownloadProfile {
        DownloadProfile {
            version: DOWNLOAD_PROFILE_VERSION,
            quarantine_root: root.join("quarantine"),
            allowed_domains: Vec::new(),
            maximum_artifact_bytes: 1024,
            maximum_redirects: 4,
            maximum_header_bytes: 64 * 1024,
            dns_timeout_ms: 1000,
            connect_timeout_ms: 1000,
            response_timeout_ms: 1000,
            body_timeout_ms: 1000,
            total_timeout_ms: 5000,
            checkpoint_interval_bytes: 2,
        }
    }

    fn resolver() -> FixedResolver {
        FixedResolver {
            addresses: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443,
            )],
        }
    }

    fn request(bytes: &[u8]) -> DownloadRequest {
        DownloadRequest {
            url: "https://example.com/artifact.bin".into(),
            purpose: "download fixture".into(),
            max_bytes: 64,
            expected_bytes: Some(u64::try_from(bytes.len()).expect("fixture length")),
            expected_sha256: Some(Sha256Digest::hash(bytes)),
        }
    }

    #[test]
    fn exact_stream_is_digest_addressed_in_quarantine() {
        let directory = tempfile::tempdir().expect("download fixture");
        let bytes = b"complete artifact";
        let manager = DownloadManager::open(
            profile(directory.path()),
            resolver(),
            QueueTransport::new(vec![response(200, bytes)]),
        )
        .expect("download manager");
        let receipt = manager
            .download(ActionId::new(), &request(bytes), 1, &mut || false)
            .expect("download");
        assert_eq!(receipt.observed_bytes, bytes.len() as u64);
        assert_eq!(receipt.sha256, Sha256Digest::hash(bytes));
        assert_eq!(
            std::fs::read(&receipt.quarantine_path).expect("object"),
            bytes
        );
        assert!(receipt.quarantine_path.ends_with(receipt.sha256.to_hex()));
    }

    #[test]
    fn redirect_to_private_address_is_rejected_before_second_transport_call() {
        let directory = tempfile::tempdir().expect("download fixture");
        let mut redirect = response(302, b"");
        redirect.location = Some("https://127.0.0.1/private".into());
        let manager = DownloadManager::open(
            profile(directory.path()),
            resolver(),
            QueueTransport::new(vec![redirect]),
        )
        .expect("download manager");
        assert!(matches!(
            manager.download(ActionId::new(), &request(b""), 1, &mut || false),
            Err(DownloadError::Url(_))
        ));
        assert_eq!(
            manager.transport.requests.lock().expect("requests").len(),
            1
        );
    }

    #[test]
    fn interrupted_transfer_resumes_only_at_matching_validator_and_range() {
        let directory = tempfile::tempdir().expect("download fixture");
        let bytes = b"abcdefghij";
        let mut interrupted = response(200, bytes);
        interrupted.body.fail_at = Some(4);
        let mut resumed = response(206, b"efghij");
        resumed.content_range = Some("bytes 4-9/10".into());
        let manager = DownloadManager::open(
            profile(directory.path()),
            resolver(),
            QueueTransport::new(vec![interrupted, resumed]),
        )
        .expect("download manager");
        let action_id = ActionId::new();
        assert!(matches!(
            manager.download(action_id, &request(bytes), 1, &mut || false),
            Err(DownloadError::Interrupted {
                observed_bytes: 4,
                ..
            })
        ));
        let receipt = manager
            .download(action_id, &request(bytes), 2, &mut || false)
            .expect("resumed download");
        assert_eq!(receipt.resumed_from_bytes, 4);
        assert_eq!(receipt.sha256, Sha256Digest::hash(bytes));
        let requests = manager.transport.requests.lock().expect("requests");
        assert_eq!(requests[1].range_start, Some(4));
        assert_eq!(requests[1].if_range.as_deref(), Some("\"v1\""));
    }

    #[test]
    fn full_response_after_resume_request_restarts_instead_of_combining_bytes() {
        let directory = tempfile::tempdir().expect("download fixture");
        let first = b"abcdefghij";
        let replacement = b"0123456789";
        let mut interrupted = response(200, first);
        interrupted.body.fail_at = Some(4);
        let mut changed = response(200, replacement);
        changed.etag = Some("\"v2\"".into());
        let manager = DownloadManager::open(
            profile(directory.path()),
            resolver(),
            QueueTransport::new(vec![interrupted, changed]),
        )
        .expect("download manager");
        let action_id = ActionId::new();
        let flexible_request = DownloadRequest {
            expected_sha256: None,
            ..request(replacement)
        };
        assert!(matches!(
            manager.download(action_id, &flexible_request, 1, &mut || false),
            Err(DownloadError::Interrupted { .. })
        ));
        let receipt = manager
            .download(action_id, &flexible_request, 2, &mut || false)
            .expect("safe restart");
        assert_eq!(receipt.resumed_from_bytes, 0);
        assert_eq!(receipt.sha256, Sha256Digest::hash(replacement));
        assert_eq!(
            std::fs::read(receipt.quarantine_path).expect("replacement object"),
            replacement
        );
    }

    #[test]
    fn completed_operation_replays_without_a_second_transport_request() {
        let directory = tempfile::tempdir().expect("download fixture");
        let bytes = b"durable completed artifact";
        let action_id = ActionId::new();
        let download_profile = profile(directory.path());
        let manager = DownloadManager::open(
            download_profile.clone(),
            resolver(),
            QueueTransport::new(vec![response(200, bytes)]),
        )
        .expect("download manager");
        let completed = manager
            .download(action_id, &request(bytes), 10, &mut || false)
            .expect("initial download");
        drop(manager);

        let reopened = DownloadManager::open(
            download_profile,
            resolver(),
            QueueTransport::new(Vec::new()),
        )
        .expect("reopened download manager");
        let replayed = reopened
            .download(action_id, &request(bytes), 20, &mut || false)
            .expect("durable completed replay");
        assert_eq!(replayed, completed);
        assert!(
            reopened
                .transport
                .requests
                .lock()
                .expect("requests")
                .is_empty()
        );

        let changed = DownloadRequest {
            purpose: "changed action intent".into(),
            ..request(bytes)
        };
        assert!(matches!(
            reopened.download(action_id, &changed, 30, &mut || false),
            Err(DownloadError::InvalidCheckpoint)
        ));
        assert!(
            reopened
                .transport
                .requests
                .lock()
                .expect("requests")
                .is_empty()
        );
    }

    #[test]
    fn completed_part_publishes_from_its_durable_receipt_without_network_replay() {
        let directory = tempfile::tempdir().expect("download fixture");
        let bytes = b"publish after completed-operation interruption";
        let digest = Sha256Digest::hash(bytes);
        let action_id = ActionId::new();
        let manager = DownloadManager::open(
            profile(directory.path()),
            resolver(),
            QueueTransport::new(vec![response(200, bytes)]),
        )
        .expect("download manager");
        let blocking_parent = directory
            .path()
            .join("quarantine/sha256")
            .join(&digest.to_hex()[..2]);
        std::fs::write(&blocking_parent, b"block object directory")
            .expect("block quarantine publication");
        assert!(matches!(
            manager.download(action_id, &request(bytes), 10, &mut || false),
            Err(DownloadError::InvalidProfile("unsafe quarantine directory"))
        ));
        std::fs::remove_file(&blocking_parent).expect("unblock quarantine publication");

        let recovered = manager
            .download(action_id, &request(bytes), 20, &mut || false)
            .expect("publish completed part without network replay");
        assert_eq!(recovered.sha256, digest);
        assert_eq!(recovered.retrieved_at_ms, 10);
        assert_eq!(
            std::fs::read(&recovered.quarantine_path).expect("published object"),
            bytes
        );
        assert_eq!(
            manager.transport.requests.lock().expect("requests").len(),
            1
        );
    }

    #[test]
    fn declared_oversize_and_private_dns_fail_before_body_write() {
        let directory = tempfile::tempdir().expect("download fixture");
        let mut oversized = response(200, b"x");
        oversized.content_length = Some("65".into());
        let manager = DownloadManager::open(
            profile(directory.path()),
            resolver(),
            QueueTransport::new(vec![oversized]),
        )
        .expect("download manager");
        assert!(matches!(
            manager.download(ActionId::new(), &request(b"x"), 1, &mut || false),
            Err(DownloadError::TooLarge { .. } | DownloadError::LengthMismatch { .. })
        ));

        let private = FixedResolver {
            addresses: vec![SocketAddr::from(([10, 0, 0, 1], 443))],
        };
        let manager = DownloadManager::open(
            profile(directory.path()),
            private,
            QueueTransport::new(vec![response(200, b"x")]),
        )
        .expect("download manager");
        assert!(matches!(
            manager.download(ActionId::new(), &request(b"x"), 1, &mut || false),
            Err(DownloadError::NonPublicAddress(_))
        ));
    }
}
