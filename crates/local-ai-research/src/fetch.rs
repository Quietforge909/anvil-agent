use crate::runtime::{ResearchRuntimeReceiptError, digest_json, zero_digest};
use crate::snapshot::{ContentKind, RedirectHop};
use crate::url_policy::{PublicUrl, UrlPolicy, UrlPolicyError, is_public_ip};
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use thiserror::Error;
use ureq::config::Config;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

const MAX_RESOLVED_ADDRESSES: usize = 16;
pub const PUBLIC_HTTP_READER_RUNTIME_RECEIPT_VERSION: u16 = 1;
const SYSTEM_RESOLVER_CONTRACT_REVISION: &str =
    "std-to-socket-addrs-bounded-public-revalidation-v1";
const UREQ_TRANSPORT_CONTRACT_REVISION: &str = "ureq-3.4.0-pinned-resolver-no-proxy-no-redirect-v1";
const UREQ_USER_AGENT: &str = "LocalAI-Research/0.1";

fn valid_sec_user_agent(value: &str) -> bool {
    let Some(email) = value.strip_prefix("LocalAI-Research/0.1 (contact: ").and_then(|v| v.strip_suffix(')')) else { return false; };
    if value.len() > 320 || !email.bytes().all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~@".contains(&b)) { return false; }
    let Some((local, domain)) = email.split_once('@') else { return false; };
    !local.is_empty() && !local.starts_with('.') && !local.ends_with('.')
        && !email.contains("..") && !domain.contains('@') && domain.contains('.')
        && domain.split('.').all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
const RESPONSE_CONTRACT_REVISION: &str = "strict-fetch-direct-navigation-error-body-v1";

#[cfg(test)]
#[path = "fetch_navigation_tests.rs"]
mod navigation_tests;

/// Exact immutable behavior and authority of the production public HTTP
/// reader. Durations are serialized as milliseconds so the receipt remains
/// stable across serde implementation details.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct PublicHttpReaderRuntimeReceipt {
    pub version: u16,
    pub allow_http: bool,
    pub allow_non_default_ports: bool,
    pub allowed_domains: Vec<String>,
    pub max_url_bytes: usize,
    pub max_redirects: u8,
    pub max_response_bytes: u64,
    pub max_header_bytes: usize,
    pub dns_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub response_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub resolver_contract_revision: String,
    pub resolver_contract_sha256: Sha256Digest,
    pub transport_contract_revision: String,
    pub transport_contract_sha256: Sha256Digest,
    pub user_agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_user_agent: Option<String>,
    pub proxy_disabled: bool,
    pub library_redirects_disabled: bool,
    pub address_revalidated_each_hop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_contract_revision: Option<String>,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

impl PublicHttpReaderRuntimeReceipt {
    pub fn verify(&self) -> Result<(), ResearchRuntimeReceiptError> {
        if self.version != PUBLIC_HTTP_READER_RUNTIME_RECEIPT_VERSION
            || self.max_url_bytes == 0
            || self.max_response_bytes == 0
            || self.max_header_bytes == 0
            || [
                self.dns_timeout_ms,
                self.connect_timeout_ms,
                self.response_timeout_ms,
                self.body_timeout_ms,
                self.total_timeout_ms,
            ]
            .contains(&0)
            || self.resolver_contract_revision != SYSTEM_RESOLVER_CONTRACT_REVISION
            || self.resolver_contract_sha256
                != Sha256Digest::hash(SYSTEM_RESOLVER_CONTRACT_REVISION.as_bytes())
            || self.transport_contract_revision != UREQ_TRANSPORT_CONTRACT_REVISION
            || self.transport_contract_sha256
                != Sha256Digest::hash(UREQ_TRANSPORT_CONTRACT_REVISION.as_bytes())
            || self.user_agent != UREQ_USER_AGENT
            || self.sec_user_agent.as_deref().is_some_and(|value| !valid_sec_user_agent(value))
            || !self.proxy_disabled
            || !self.library_redirects_disabled
            || !self.address_revalidated_each_hop
            || self
                .response_contract_revision
                .as_deref()
                .is_some_and(|revision| revision != RESPONSE_CONTRACT_REVISION)
            || self
                .allowed_domains
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self.allowed_domains.iter().any(|domain| {
                domain.is_empty() || domain != &domain.to_ascii_lowercase() || domain.ends_with('.')
            })
        {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "public HTTP reader profile",
            ));
        }
        if self.configuration_sha256 != reader_configuration_digest(self)?
            || self.isolation_profile_sha256 != reader_isolation_digest(self)?
        {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "public HTTP reader aggregate",
            ));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "public HTTP reader integrity",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchLimits {
    pub max_redirects: u8,
    pub max_response_bytes: u64,
    pub max_header_bytes: usize,
    pub dns_timeout: Duration,
    pub connect_timeout: Duration,
    pub response_timeout: Duration,
    pub body_timeout: Duration,
    pub total_timeout: Duration,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            max_redirects: 5,
            max_response_bytes: 8 * 1024 * 1024,
            max_header_bytes: 64 * 1024,
            dns_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            response_timeout: Duration::from_secs(20),
            body_timeout: Duration::from_secs(30),
            total_timeout: Duration::from_secs(45),
        }
    }
}

impl FetchLimits {
    fn validate(&self) -> Result<(), FetchError> {
        if self.max_response_bytes == 0 || self.max_header_bytes == 0 {
            return Err(FetchError::InvalidLimits);
        }
        if [
            self.dns_timeout,
            self.connect_timeout,
            self.response_timeout,
            self.body_timeout,
            self.total_timeout,
        ]
        .contains(&Duration::ZERO)
        {
            return Err(FetchError::InvalidLimits);
        }
        Ok(())
    }
}

pub trait AddressResolver: Send + Sync {
    fn resolve(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, FetchError>;
}

/// Bounded system resolver. A platform DNS call that outlives its deadline is
/// detached; its result is never accepted later.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl AddressResolver for SystemResolver {
    fn resolve(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, FetchError> {
        let authority = format!("{host}:{port}");
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let result = authority
                .to_socket_addrs()
                .map(|addresses| addresses.take(MAX_RESOLVED_ADDRESSES).collect::<Vec<_>>());
            let _ = sender.send(result);
        });
        let mut addresses = receiver
            .recv_timeout(timeout)
            .map_err(|_| FetchError::DnsTimeout)?
            .map_err(FetchError::Dns)?;
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(FetchError::NoAddresses);
        }
        Ok(addresses)
    }
}

pub trait HttpTransport: Send + Sync {
    /// GET one exact URL by using only the already-vetted socket addresses.
    fn get(
        &self,
        url: &PublicUrl,
        addresses: &[SocketAddr],
        limits: &FetchLimits,
    ) -> Result<RawHttpResponse, FetchError>;

    fn get_with_user_agent(&self, url: &PublicUrl, addresses: &[SocketAddr], limits: &FetchLimits, user_agent: &str)
        -> Result<RawHttpResponse, FetchError> {
        if user_agent != UREQ_USER_AGENT { return Err(FetchError::InvalidSecIdentity); }
        self.get(url, addresses, limits)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawHttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_length: Option<String>,
    pub location: Option<String>,
    pub header_bytes: usize,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchResponse {
    pub http_status: u16,
    pub original_url: String,
    pub final_url: String,
    pub redirects: Vec<RedirectHop>,
    pub content_kind: ContentKind,
    pub media_type: String,
    pub body: Vec<u8>,
}

/// Manual-redirect reader that repeats URL and address validation for every hop.
pub struct BoundedHttpReader<R, T> {
    policy: UrlPolicy,
    limits: FetchLimits,
    resolver: R,
    transport: T,
    sec_user_agent: Option<String>,
}

impl<R, T> BoundedHttpReader<R, T>
where
    R: AddressResolver,
    T: HttpTransport,
{
    pub fn new(
        policy: UrlPolicy,
        limits: FetchLimits,
        resolver: R,
        transport: T,
    ) -> Result<Self, FetchError> {
        limits.validate()?;
        Ok(Self {
            policy,
            limits,
            resolver,
            transport,
            sec_user_agent: None,
        })
    }

    pub fn with_sec_user_agent(mut self, identity: Option<String>) -> Result<Self, FetchError> {
        if identity.as_deref().is_some_and(|value| !valid_sec_user_agent(value)) {
            return Err(FetchError::InvalidSecIdentity);
        }
        self.sec_user_agent = identity;
        Ok(self)
    }

    /// The contact is sent only to sec.gov and its subdomains, recomputed at every redirect.
    fn user_agent_for(&self, url: &PublicUrl) -> &str {
        let host = url.as_url().host_str().unwrap_or_default();
        if host == "sec.gov" || host.ends_with(".sec.gov") {
            self.sec_user_agent.as_deref().unwrap_or(UREQ_USER_AGENT)
        } else { UREQ_USER_AGENT }
    }

    pub fn fetch(&self, input: &str) -> Result<FetchResponse, FetchError> {
        self.fetch_response(input, false)
    }

    /// Retain readable HTTP error content for direct model-directed navigation.
    /// The status remains attached; callers must not interpret this as 2xx.
    /// URL, address, redirect, type, size and time bounds are identical to fetch.
    pub fn fetch_for_navigation(&self, input: &str) -> Result<FetchResponse, FetchError> {
        self.fetch_response(input, true)
    }

    fn fetch_response(
        &self,
        input: &str,
        retain_error_body: bool,
    ) -> Result<FetchResponse, FetchError> {
        let started = Instant::now();
        let original = self.policy.parse(input)?;
        let original_url = original.canonical().to_owned();
        let mut current = original;
        let mut redirects = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(current.canonical().to_owned());

        loop {
            let remaining = self.remaining(started)?;
            let addresses = self.resolve_public(&current, remaining)?;
            let request_limits = limits_with_remaining(&self.limits, self.remaining(started)?);
            let response = self.transport.get_with_user_agent(&current, &addresses, &request_limits, self.user_agent_for(&current))?;
            if response.header_bytes > self.limits.max_header_bytes {
                return Err(FetchError::HeadersTooLarge {
                    maximum: self.limits.max_header_bytes,
                    actual: response.header_bytes,
                });
            }
            if is_redirect(response.status) {
                if redirects.len() >= usize::from(self.limits.max_redirects) {
                    return Err(FetchError::TooManyRedirects(self.limits.max_redirects));
                }
                let location = response.location.ok_or(FetchError::MissingLocation)?;
                let joined = current
                    .as_url()
                    .join(&location)
                    .map_err(UrlPolicyError::Parse)?;
                let next = self.policy.parse(joined.as_str())?;
                if !visited.insert(next.canonical().to_owned()) {
                    return Err(FetchError::RedirectCycle(next.canonical().to_owned()));
                }
                redirects.push(RedirectHop {
                    status: response.status,
                    from_url: current.canonical().to_owned(),
                    to_url: next.canonical().to_owned(),
                });
                current = next;
                continue;
            }
            if !((200..=299).contains(&response.status)
                || (retain_error_body && (400..=599).contains(&response.status)))
            {
                return Err(FetchError::HttpStatus(response.status));
            }
            let (media_type, content_kind) =
                validate_response_body(&response, self.limits.max_response_bytes).map_err(|reason| {
                    if (400..=599).contains(&response.status) {
                        FetchError::HttpErrorBody {
                            status: response.status,
                            reason: Box::new(reason),
                        }
                    } else {
                        reason
                    }
                })?;
            return Ok(FetchResponse {
                http_status: response.status,
                original_url,
                final_url: current.canonical().to_owned(),
                redirects,
                content_kind,
                media_type,
                body: response.body,
            });
        }
    }

    fn remaining(&self, started: Instant) -> Result<Duration, FetchError> {
        self.limits
            .total_timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(FetchError::TotalTimeout)
    }

    fn resolve_public(
        &self,
        url: &PublicUrl,
        remaining: Duration,
    ) -> Result<Vec<SocketAddr>, FetchError> {
        let port = url.port();
        let addresses = match url.as_url().host().ok_or(FetchError::NoAddresses)? {
            url::Host::Ipv4(address) => vec![SocketAddr::new(IpAddr::V4(address), port)],
            url::Host::Ipv6(address) => vec![SocketAddr::new(IpAddr::V6(address), port)],
            url::Host::Domain(host) => {
                self.resolver
                    .resolve(host, port, self.limits.dns_timeout.min(remaining))?
            }
        };
        if addresses.is_empty() || addresses.len() > MAX_RESOLVED_ADDRESSES {
            return Err(FetchError::InvalidAddressCount(addresses.len()));
        }
        let mut unique = BTreeSet::new();
        for address in addresses {
            if address.port() != port {
                return Err(FetchError::ResolvedPort {
                    expected: port,
                    actual: address.port(),
                });
            }
            if !is_public_ip(address.ip()) {
                return Err(FetchError::NonPublicResolution(address.ip()));
            }
            unique.insert(address);
        }
        Ok(unique.into_iter().collect())
    }
}

fn validate_response_body(
    response: &RawHttpResponse,
    maximum: u64,
) -> Result<(String, ContentKind), FetchError> {
    if response.body.is_empty() && (400..=599).contains(&response.status) {
        return Err(FetchError::HttpStatus(response.status));
    }
    let media_type = parse_media_type(
        response
            .content_type
            .as_deref()
            .ok_or(FetchError::MissingContentType)?,
    )?;
    let content_kind = ContentKind::detect(&media_type)
        .ok_or_else(|| FetchError::UnsupportedContentType(media_type.clone()))?;
    if let Some(content_length) = &response.content_length {
        let announced = content_length
            .trim()
            .parse::<u64>()
            .map_err(|_| FetchError::InvalidContentLength(content_length.clone()))?;
        if announced > maximum {
            return Err(FetchError::ResponseTooLarge {
                maximum,
                actual_at_least: announced,
            });
        }
    }
    let actual = u64::try_from(response.body.len()).unwrap_or(u64::MAX);
    if actual > maximum {
        return Err(FetchError::ResponseTooLarge {
            maximum,
            actual_at_least: actual,
        });
    }
    Ok((media_type, content_kind))
}

impl BoundedHttpReader<SystemResolver, UreqTransport> {
    /// Derive the production reader identity from the normalized URL policy,
    /// exact limits, and the fixed resolver/transport contracts actually held
    /// by this reader.
    pub fn runtime_receipt(
        &self,
    ) -> Result<PublicHttpReaderRuntimeReceipt, ResearchRuntimeReceiptError> {
        self.limits
            .validate()
            .map_err(|_| ResearchRuntimeReceiptError::Invalid("public HTTP reader limits"))?;
        if self.policy.max_url_bytes == 0 {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "public HTTP reader URL policy",
            ));
        }
        let mut allowed_domains = self
            .policy
            .allowed_domains
            .iter()
            .map(|domain| domain.trim_end_matches('.').to_ascii_lowercase())
            .collect::<Vec<_>>();
        if allowed_domains.iter().any(String::is_empty) {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "public HTTP reader allowed domain",
            ));
        }
        allowed_domains.sort();
        allowed_domains.dedup();
        let mut receipt = PublicHttpReaderRuntimeReceipt {
            version: PUBLIC_HTTP_READER_RUNTIME_RECEIPT_VERSION,
            allow_http: self.policy.allow_http,
            allow_non_default_ports: self.policy.allow_non_default_ports,
            allowed_domains,
            max_url_bytes: self.policy.max_url_bytes,
            max_redirects: self.limits.max_redirects,
            max_response_bytes: self.limits.max_response_bytes,
            max_header_bytes: self.limits.max_header_bytes,
            dns_timeout_ms: duration_ms(self.limits.dns_timeout)?,
            connect_timeout_ms: duration_ms(self.limits.connect_timeout)?,
            response_timeout_ms: duration_ms(self.limits.response_timeout)?,
            body_timeout_ms: duration_ms(self.limits.body_timeout)?,
            total_timeout_ms: duration_ms(self.limits.total_timeout)?,
            resolver_contract_revision: SYSTEM_RESOLVER_CONTRACT_REVISION.into(),
            resolver_contract_sha256: Sha256Digest::hash(
                SYSTEM_RESOLVER_CONTRACT_REVISION.as_bytes(),
            ),
            transport_contract_revision: UREQ_TRANSPORT_CONTRACT_REVISION.into(),
            transport_contract_sha256: Sha256Digest::hash(
                UREQ_TRANSPORT_CONTRACT_REVISION.as_bytes(),
            ),
            user_agent: UREQ_USER_AGENT.into(),
            sec_user_agent: self.sec_user_agent.clone(),
            proxy_disabled: true,
            library_redirects_disabled: true,
            address_revalidated_each_hop: true,
            response_contract_revision: Some(RESPONSE_CONTRACT_REVISION.into()),
            configuration_sha256: zero_digest(),
            isolation_profile_sha256: zero_digest(),
            integrity_sha256: zero_digest(),
        };
        receipt.configuration_sha256 = reader_configuration_digest(&receipt)?;
        receipt.isolation_profile_sha256 = reader_isolation_digest(&receipt)?;
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify()?;
        Ok(receipt)
    }
}

fn reader_configuration_digest(
    receipt: &PublicHttpReaderRuntimeReceipt,
) -> Result<Sha256Digest, ResearchRuntimeReceiptError> {
    let legacy = digest_json(&(
        "public-http-reader-configuration-v1",
        (
            receipt.allow_http,
            receipt.allow_non_default_ports,
            &receipt.allowed_domains,
            receipt.max_url_bytes,
            receipt.max_redirects,
            receipt.max_response_bytes,
            receipt.max_header_bytes,
            receipt.dns_timeout_ms,
            receipt.connect_timeout_ms,
            receipt.response_timeout_ms,
            receipt.body_timeout_ms,
            receipt.total_timeout_ms,
        ),
        (
            &receipt.resolver_contract_revision,
            receipt.resolver_contract_sha256,
            &receipt.transport_contract_revision,
            receipt.transport_contract_sha256,
            &receipt.user_agent,
        ),
    ))?;
    let configuration = match &receipt.response_contract_revision {
        Some(revision) => digest_json(&(legacy, revision)),
        None => Ok(legacy),
    }?;
    match &receipt.sec_user_agent {
        Some(identity) => digest_json(&(configuration, "sec-user-agent-host-scope-v1", identity)),
        None => Ok(configuration),
    }
}

fn reader_isolation_digest(
    receipt: &PublicHttpReaderRuntimeReceipt,
) -> Result<Sha256Digest, ResearchRuntimeReceiptError> {
    digest_json(&(
        "public-http-reader-isolation-v1",
        receipt.allow_http,
        receipt.allow_non_default_ports,
        &receipt.allowed_domains,
        receipt.proxy_disabled,
        receipt.library_redirects_disabled,
        receipt.address_revalidated_each_hop,
        receipt.max_redirects,
        receipt.total_timeout_ms,
        receipt.resolver_contract_sha256,
        receipt.transport_contract_sha256,
    ))
}

fn duration_ms(value: Duration) -> Result<u64, ResearchRuntimeReceiptError> {
    u64::try_from(value.as_millis())
        .map_err(|_| ResearchRuntimeReceiptError::Invalid("duration exceeds u64 milliseconds"))
}

fn limits_with_remaining(limits: &FetchLimits, remaining: Duration) -> FetchLimits {
    FetchLimits {
        max_redirects: limits.max_redirects,
        max_response_bytes: limits.max_response_bytes,
        max_header_bytes: limits.max_header_bytes,
        dns_timeout: limits.dns_timeout.min(remaining),
        connect_timeout: limits.connect_timeout.min(remaining),
        response_timeout: limits.response_timeout.min(remaining),
        body_timeout: limits.body_timeout.min(remaining),
        total_timeout: remaining,
    }
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn parse_media_type(value: &str) -> Result<String, FetchError> {
    let invalid = || FetchError::InvalidContentType(value.to_owned());
    let mut selected = None;
    let mut parameters = BTreeMap::new();
    // Some origin/CDN combinations emit the same Content-Type twice, either
    // as separate fields or a comma-folded field. Accept only consistent
    // declarations; never pick an arbitrary first/last conflicting value.
    for entry in split_content_type(value, b',').ok_or_else(invalid)? {
        let parts = split_content_type(entry, b';').ok_or_else(invalid)?;
        let media_type = parts[0].trim().to_ascii_lowercase();
        let (kind, subtype) = media_type.split_once('/').ok_or_else(invalid)?;
        if kind.is_empty() || subtype.is_empty()
            || ![kind, subtype].into_iter().all(|part| part.bytes().all(|byte|
                byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')))
            || selected.as_ref().is_some_and(|previous| previous != &media_type)
        {
            return Err(invalid());
        }
        selected = Some(media_type);
        for parameter in &parts[1..] {
            let (name, raw) = parameter.trim().split_once('=').ok_or_else(invalid)?;
            let name = name.trim().to_ascii_lowercase();
            if !content_type_token(&name) { return Err(invalid()); }
            let raw = raw.trim();
            let mut parsed = if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
                let mut decoded = String::new();
                let mut escaped = false;
                for character in raw[1..raw.len()-1].chars() {
                    if escaped { decoded.push(character); escaped = false; }
                    else if character == '\\' { escaped = true; }
                    else if character == '"' { return Err(invalid()); }
                    else { decoded.push(character); }
                }
                if escaped { return Err(invalid()); }
                decoded
            } else {
                if !content_type_token(raw) { return Err(invalid()); }
                raw.to_owned()
            };
            if name == "charset" { parsed.make_ascii_lowercase(); }
            if parameters.get(&name).is_some_and(|previous| previous != &parsed) {
                return Err(invalid());
            }
            parameters.insert(name, parsed);
        }
    }
    selected.ok_or_else(invalid)
}

fn content_type_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric()
        || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn split_content_type(value: &str, separator: u8) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (offset, byte) in value.bytes().enumerate() {
        if byte.is_ascii_control() && byte != b'\t' { return None; }
        if escaped { escaped = false; }
        else if quoted && byte == b'\\' { escaped = true; }
        else if byte == b'"' { quoted = !quoted; }
        else if !quoted && byte == separator {
            parts.push(&value[start..offset]);
            start = offset + 1;
        }
    }
    if quoted || escaped { return None; }
    parts.push(&value[start..]);
    Some(parts)
}

fn content_type_header(headers: &ureq::http::HeaderMap) -> Result<Option<String>, FetchError> {
    let values = headers.get_all("content-type").iter()
        .map(|value| value.to_str().map_err(|_| FetchError::NonTextHeader("content-type")))
        .collect::<Result<Vec<_>, _>>()?;
    if values.is_empty() { return Ok(None); }
    let combined = values.join(",");
    if values.len() > 1 { parse_media_type(&combined)?; }
    Ok(Some(combined))
}

/// Production HTTP/1.1 transport. It disables proxies and library redirects,
/// and supplies an exact pinned resolver for each request.
#[derive(Clone, Copy, Debug, Default)]
pub struct UreqTransport;

impl HttpTransport for UreqTransport {
    fn get(
        &self,
        url: &PublicUrl,
        addresses: &[SocketAddr],
        limits: &FetchLimits,
    ) -> Result<RawHttpResponse, FetchError> {
        self.get_with_user_agent(url, addresses, limits, UREQ_USER_AGENT)
    }

    fn get_with_user_agent(&self, url: &PublicUrl, addresses: &[SocketAddr], limits: &FetchLimits, user_agent: &str)
        -> Result<RawHttpResponse, FetchError> {
        if user_agent != UREQ_USER_AGENT && !valid_sec_user_agent(user_agent) {
            return Err(FetchError::InvalidSecIdentity);
        }
        let config = Config::builder()
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_response_header_size(limits.max_header_bytes)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .timeout_global(Some(limits.total_timeout))
            .timeout_resolve(Some(limits.dns_timeout))
            .timeout_connect(Some(limits.connect_timeout))
            .timeout_recv_response(Some(limits.response_timeout))
            .timeout_recv_body(Some(limits.body_timeout))
            .user_agent(user_agent)
            .accept("text/html, text/plain, text/markdown, application/xhtml+xml, application/json, application/ld+json, application/xml, text/xml, application/pdf")
            .build();
        let resolver = PinnedResolver::new(url, addresses)?;
        let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), resolver);
        let mut request = agent.get(url.canonical());
        if url.as_url().host_str() == Some("api.github.com") {
            // GitHub recommends this fixed media type and an explicit REST API
            // version. This is a controller-owned profile, never a model-
            // supplied arbitrary-header capability.
            request = request
                .header("accept", "application/vnd.github+json")
                .header("x-github-api-version", "2026-03-10");
        }
        let mut response = request.call().map_err(FetchError::Ureq)?;
        let status = response.status().as_u16();
        let header_bytes =
            response
                .headers()
                .iter()
                .try_fold(0_usize, |total, (name, value)| {
                    total
                        .checked_add(name.as_str().len())
                        .and_then(|value_total| value_total.checked_add(value.as_bytes().len()))
                        .and_then(|value_total| value_total.checked_add(4))
                        .ok_or(FetchError::HeaderOverflow)
                })?;
        let content_type = content_type_header(response.headers())?;
        let content_length = single_header(response.headers(), "content-length")?;
        let location = single_header(response.headers(), "location")?;
        let body = if is_redirect(status) {
            Vec::new()
        } else {
            let limit = limits
                .max_response_bytes
                .checked_add(1)
                .ok_or(FetchError::InvalidLimits)?;
            match response.body_mut().with_config().limit(limit).read_to_vec() {
                Ok(bytes) => bytes,
                Err(ureq::Error::BodyExceedsLimit(_)) => {
                    return Err(FetchError::ResponseTooLarge {
                        maximum: limits.max_response_bytes,
                        actual_at_least: limit,
                    });
                }
                Err(error) => return Err(FetchError::Ureq(error)),
            }
        };
        Ok(RawHttpResponse {
            status,
            content_type,
            content_length,
            location,
            header_bytes,
            body,
        })
    }
}

fn single_header(
    headers: &ureq::http::HeaderMap,
    name: &'static str,
) -> Result<Option<String>, FetchError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(FetchError::AmbiguousHeader(name));
    }
    Ok(Some(
        value
            .to_str()
            .map_err(|_| FetchError::NonTextHeader(name))?
            .to_owned(),
    ))
}

#[derive(Clone)]
struct PinnedResolver {
    expected_host: String,
    expected_port: u16,
    addresses: Vec<SocketAddr>,
}

impl PinnedResolver {
    fn new(url: &PublicUrl, addresses: &[SocketAddr]) -> Result<Self, FetchError> {
        let expected_host = url
            .as_url()
            .host_str()
            .ok_or(FetchError::NoAddresses)?
            .to_owned();
        if addresses.is_empty() || addresses.len() > MAX_RESOLVED_ADDRESSES {
            return Err(FetchError::InvalidAddressCount(addresses.len()));
        }
        Ok(Self {
            expected_host,
            expected_port: url.port(),
            addresses: addresses.to_vec(),
        })
    }
}

impl fmt::Debug for PinnedResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PinnedResolver")
            .field("expected_host", &self.expected_host)
            .field("expected_port", &self.expected_port)
            .field("address_count", &self.addresses.len())
            .finish()
    }
}

impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host_matches = uri
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case(&self.expected_host));
        let port = uri.port_u16().or_else(|| match uri.scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        });
        if !host_matches || port != Some(self.expected_port) {
            return Err(ureq::Error::HostNotFound);
        }
        let mut resolved = self.empty();
        for address in &self.addresses {
            resolved.push(*address);
        }
        Ok(resolved)
    }
}

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("SEC identity must be LocalAI-Research/0.1 (contact: EMAIL) with a valid contact address")]
    InvalidSecIdentity,
    #[error("invalid or zero fetch limits")]
    InvalidLimits,
    #[error("URL policy rejected retrieval: {0}")]
    Url(#[from] UrlPolicyError),
    #[error("DNS resolution timed out")]
    DnsTimeout,
    #[error("complete retrieval exceeded its shared deadline")]
    TotalTimeout,
    #[error("DNS resolution failed: {0}")]
    Dns(std::io::Error),
    #[error("DNS returned no addresses")]
    NoAddresses,
    #[error("DNS returned an invalid address count: {0}")]
    InvalidAddressCount(usize),
    #[error("DNS returned non-public address: {0}")]
    NonPublicResolution(IpAddr),
    #[error("resolved port changed: expected {expected}, got {actual}")]
    ResolvedPort { expected: u16, actual: u16 },
    #[error("HTTP transport failed: {0}")]
    Ureq(ureq::Error),
    #[error("HTTP response headers are {actual} bytes; maximum is {maximum}")]
    HeadersTooLarge { maximum: usize, actual: usize },
    #[error("HTTP response header byte count overflowed")]
    HeaderOverflow,
    #[error("HTTP response repeated singleton header: {0}")]
    AmbiguousHeader(&'static str),
    #[error("HTTP response header is not text: {0}")]
    NonTextHeader(&'static str),
    #[error("redirect lacks Location")]
    MissingLocation,
    #[error("redirect limit exceeded: {0}")]
    TooManyRedirects(u8),
    #[error("redirect cycle reaches {0}")]
    RedirectCycle(String),
    #[error("HTTP status is not a successful research response: {0}")]
    HttpStatus(u16),
    #[error("HTTP {status} error content could not be retained: {reason}")]
    HttpErrorBody {
        status: u16,
        #[source]
        reason: Box<FetchError>,
    },
    #[error("response lacks Content-Type")]
    MissingContentType,
    #[error("invalid Content-Type: {0}")]
    InvalidContentType(String),
    #[error("unsupported research Content-Type: {0}")]
    UnsupportedContentType(String),
    #[error("invalid Content-Length: {0}")]
    InvalidContentLength(String),
    #[error("response reached at least {actual_at_least} bytes; maximum is {maximum}")]
    ResponseTooLarge { maximum: u64, actual_at_least: u64 },
}

#[cfg(test)]
mod tests {
    use super::{
        AddressResolver, BoundedHttpReader, FetchError, FetchLimits, HttpTransport,
        RawHttpResponse, SystemResolver, UreqTransport, content_type_header,
        parse_media_type, single_header, validate_response_body,
    };
    use crate::url_policy::{PublicUrl, UrlPolicy};
    use local_ai_core::Sha256Digest;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Mutex;
    use std::time::Duration;

    #[test]
    fn sec_contact_is_not_forwarded_to_a_redirected_non_sec_origin() {
        struct Recording { agents: Mutex<Vec<String>> }
        impl HttpTransport for Recording {
            fn get(&self,_:&crate::PublicUrl,_:&[SocketAddr],_:&FetchLimits)->Result<RawHttpResponse,FetchError> { panic!("identity-aware request required") }
            fn get_with_user_agent(&self,_:&crate::PublicUrl,_:&[SocketAddr],_:&FetchLimits,agent:&str)->Result<RawHttpResponse,FetchError> {
                let mut calls=self.agents.lock().unwrap();calls.push(agent.into());let redirect=calls.len()==1;
                Ok(RawHttpResponse {status:if redirect {302}else{200},content_type:Some("text/plain".into()),content_length:None,
                    location:redirect.then(||"https://example.org/report".into()),header_bytes:20,body:b"ok".to_vec()})
            }
        }
        let transport=Recording {agents:Mutex::new(Vec::new())};
        let reader=BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),FixedResolver {addresses:vec!["8.8.8.8:443".parse().unwrap()]},transport)
            .unwrap().with_sec_user_agent(Some("LocalAI-Research/0.1 (contact: research@example.org)".into())).unwrap();
        reader.fetch("https://www.sec.gov/report").unwrap();
        assert_eq!(*reader.transport.agents.lock().unwrap(),vec!["LocalAI-Research/0.1 (contact: research@example.org)",super::UREQ_USER_AGENT]);
    }

    #[test]
    fn sec_identity_is_host_scoped_redirect_safe_and_bound_to_the_receipt() {
        let identity = "LocalAI-Research/0.1 (contact: research@example.org)".to_owned();
        let reader = BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),SystemResolver,UreqTransport)
            .unwrap().with_sec_user_agent(Some(identity.clone())).unwrap();
        for (url, expected) in [("https://www.sec.gov/report",identity.as_str()),("https://data.sec.gov/report",identity.as_str()),
            ("https://example.org/",super::UREQ_USER_AGENT),("https://sec.gov.example.org/",super::UREQ_USER_AGENT)] {
            assert_eq!(reader.user_agent_for(&UrlPolicy::default().parse(url).unwrap()),expected);
        }
        let receipt = reader.runtime_receipt().unwrap();receipt.verify().unwrap();
        let mut changed = receipt.clone();changed.sec_user_agent = Some("LocalAI-Research/0.1 (contact: changed@example.org)".into());
        assert!(changed.verify().is_err());
        let legacy = BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),SystemResolver,UreqTransport).unwrap().runtime_receipt().unwrap();
        assert!(serde_json::to_value(legacy).unwrap().get("sec_user_agent").is_none());
        for value in ["LocalAI-Research/0.1", "LocalAI-Research/0.1 (contact: bad)","LocalAI-Research/0.1 (contact: a@example.org)\r\nX: x"] {
            assert!(BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),SystemResolver,UreqTransport).unwrap().with_sec_user_agent(Some(value.into())).is_err());
        }
    }

    #[test]
    fn production_reader_runtime_receipt_is_normalized_and_tamper_evident() {
        let reader = BoundedHttpReader::new(
            UrlPolicy {
                allow_http: false,
                allow_non_default_ports: false,
                allowed_domains: vec![
                    "RFC-EDITOR.ORG.".into(),
                    "example.net".into(),
                    "rfc-editor.org".into(),
                ],
                max_url_bytes: 4096,
            },
            FetchLimits::default(),
            SystemResolver,
            UreqTransport,
        )
        .expect("production reader");
        let receipt = reader.runtime_receipt().expect("reader runtime receipt");
        receipt.verify().expect("verify reader runtime receipt");
        assert_eq!(
            receipt.allowed_domains,
            vec!["example.net".to_owned(), "rfc-editor.org".to_owned()]
        );
        assert!(receipt.proxy_disabled);
        assert!(receipt.library_redirects_disabled);
        assert!(receipt.address_revalidated_each_hop);

        let mut changed = receipt.clone();
        changed.max_response_bytes += 1;
        assert!(changed.verify().is_err());

        let mut forged = receipt;
        forged.integrity_sha256 = Sha256Digest::hash(b"forged reader receipt");
        assert!(forged.verify().is_err());
    }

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

    struct QueueTransport {
        responses: Mutex<VecDeque<RawHttpResponse>>,
    }

    impl QueueTransport {
        fn new(responses: Vec<RawHttpResponse>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
            }
        }
    }

    impl HttpTransport for QueueTransport {
        fn get(
            &self,
            _url: &PublicUrl,
            _addresses: &[SocketAddr],
            _limits: &FetchLimits,
        ) -> Result<RawHttpResponse, FetchError> {
            self.responses
                .lock()
                .expect("response queue")
                .pop_front()
                .ok_or(FetchError::HttpStatus(599))
        }
    }

    fn public_resolver() -> FixedResolver {
        FixedResolver {
            addresses: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443,
            )],
        }
    }

    fn response(status: u16, content_type: Option<&str>, body: &[u8]) -> RawHttpResponse {
        RawHttpResponse {
            status,
            content_type: content_type.map(str::to_owned),
            content_length: Some(body.len().to_string()),
            location: None,
            header_bytes: 100,
            body: body.to_vec(),
        }
    }

    #[test]
    fn bounded_success_returns_exact_body_and_type() {
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            public_resolver(),
            QueueTransport::new(vec![response(
                200,
                Some("text/plain; charset=utf-8"),
                b"evidence",
            )]),
        )
        .expect("reader");
        let fetched = reader.fetch("https://example.com/a").expect("fetch");
        assert_eq!(fetched.body, b"evidence");
        assert_eq!(fetched.media_type, "text/plain");
    }

    #[test]
    fn duplicate_content_type_values_accept_only_consistent_declarations() {
        for header in [
            "text/html",
            "text/html; charset=utf-8",
            "text/html,text/html; charset=utf-8",
            "Text/HTML; Charset=\"UTF-8\", text/html; charset=utf-8",
            "text/html; profile=\"a,b;c\", text/html; profile=\"a,b;c\"",
        ] {
            assert_eq!(parse_media_type(header).unwrap(), "text/html", "{header}");
        }
        for header in [
            "text/html,application/json",
            "text/html; charset=utf-8,text/html; charset=utf-16",
            "text/html; profile=\"a,b\", text/html; profile=\"a,c\"",
            "text/html,",
            ",text/html",
            "text/html; charset=\"utf-8",
            "text/html\r\napplication/json",
            "text/html; charset=utf-8; charset=utf-16",
        ] {
            assert!(matches!(parse_media_type(header), Err(FetchError::InvalidContentType(_))), "{header}");
        }
    }

    #[test]
    fn repeated_content_type_fields_normalize_without_relaxing_other_singletons() {
        let mut headers = ureq::http::HeaderMap::new();
        headers.append("content-type", "text/html".parse().unwrap());
        headers.append("content-type", "text/html; charset=utf-8".parse().unwrap());
        let combined = content_type_header(&headers).unwrap().unwrap();
        assert_eq!(parse_media_type(&combined).unwrap(), "text/html");
        headers.append("content-type", "application/json".parse().unwrap());
        assert!(matches!(content_type_header(&headers), Err(FetchError::InvalidContentType(_))));
        headers.append("content-length", "4".parse().unwrap());
        headers.append("content-length", "4".parse().unwrap());
        assert!(matches!(single_header(&headers, "content-length"), Err(FetchError::AmbiguousHeader("content-length"))));
    }

    #[test]
    fn duplicate_content_type_navigation_preserves_body_and_limits() {
        let raw = response(200, Some("text/html,text/html; charset=utf-8"), b"<p>Unity</p>");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(), FetchLimits::default(), public_resolver(),
            QueueTransport::new(vec![raw.clone()]),
        ).unwrap();
        let fetched = reader.fetch_for_navigation("https://example.com/unity").unwrap();
        assert_eq!(fetched.media_type, "text/html");
        assert_eq!(fetched.body, raw.body);
        assert!(matches!(validate_response_body(&raw, 4), Err(FetchError::ResponseTooLarge { .. })));
        let unsupported = response(200, Some("application/zip,application/zip"), b"zip");
        assert!(matches!(validate_response_body(&unsupported, 4), Err(FetchError::UnsupportedContentType(_))));
    }

    #[test]
    fn every_redirect_is_reparsed_before_a_second_request() {
        let mut redirect = response(302, None, b"");
        redirect.location = Some("http://127.0.0.1/admin".into());
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            public_resolver(),
            QueueTransport::new(vec![redirect]),
        )
        .expect("reader");
        assert!(matches!(
            reader.fetch("https://example.com/a"),
            Err(FetchError::Url(_))
        ));
    }

    #[test]
    fn mixed_public_private_dns_answer_is_rejected() {
        let resolver = FixedResolver {
            addresses: vec![
                SocketAddr::from(([93, 184, 216, 34], 443)),
                SocketAddr::from(([10, 0, 0, 1], 443)),
            ],
        };
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            resolver,
            QueueTransport::new(Vec::new()),
        )
        .expect("reader");
        assert!(matches!(
            reader.fetch("https://example.com/a"),
            Err(FetchError::NonPublicResolution(_))
        ));
    }

    #[test]
    fn oversized_and_unsupported_responses_fail_closed() {
        let limits = FetchLimits {
            max_response_bytes: 4,
            ..FetchLimits::default()
        };
        let oversized = BoundedHttpReader::new(
            UrlPolicy::default(),
            limits.clone(),
            public_resolver(),
            QueueTransport::new(vec![response(200, Some("text/plain"), b"12345")]),
        )
        .expect("reader");
        assert!(matches!(
            oversized.fetch("https://example.com/a"),
            Err(FetchError::ResponseTooLarge { .. })
        ));

        let unsupported = BoundedHttpReader::new(
            UrlPolicy::default(),
            limits,
            public_resolver(),
            QueueTransport::new(vec![response(200, Some("application/zip"), b"123")]),
        )
        .expect("reader");
        assert!(matches!(
            unsupported.fetch("https://example.com/a"),
            Err(FetchError::UnsupportedContentType(_))
        ));
    }
}
