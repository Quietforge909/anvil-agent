//! Typed, bounded connector transport for the existing scoped vector protocols.
//! Bodies and replies are opaque bytes here: scope, hashes, readiness and rank
//! validation remain with the existing desktop/tools protocol implementations.
use serde::{Deserialize, Serialize};
use std::{fmt, net::SocketAddr, path::PathBuf, time::Duration};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum VectorEndpoint {
    PrivateUnix { path: PathBuf },
    LoopbackHttp { address: SocketAddr },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VectorOperation {
    CatalogRank,
    MemoryRank,
    SourceQuery,
    SourceIngest,
    SourceRankDiscovery,
    SourceSemanticPage,
}
#[derive(Clone, Copy, Debug)]
pub struct VectorExchangeLimits {
    pub request_bytes: usize,
    pub reply_bytes: usize,
    pub connect: Duration,
    pub write: Duration,
    pub read: Duration,
}
impl VectorOperation {
    pub const fn route(self) -> &'static str {
        match self {
            Self::CatalogRank => "/v1/vector/catalog",
            Self::MemoryRank => "/v1/vector/memory",
            Self::SourceQuery => "/v1/vector/source/query",
            Self::SourceIngest => "/v1/vector/source/ingest",
            Self::SourceRankDiscovery => "/v1/vector/source/rank-discovery",
            Self::SourceSemanticPage => "/v1/vector/source/semantic-page",
        }
    }
    pub const fn limits(self) -> VectorExchangeLimits {
        let (request_bytes, reply_bytes, connect_ms, write_ms, read_ms) = match self {
            Self::CatalogRank | Self::MemoryRank => (8 * 1024 * 1024, 65536, 200, 200, 3000),
            Self::SourceQuery => (4 * 1024 * 1024, 262144, 3000, 3000, 3000),
            Self::SourceIngest => (33 * 1024 * 1024, 1024, 200, 200, 200),
            Self::SourceRankDiscovery => (4 * 1024 * 1024, 262144, 3000, 3000, 90000),
            Self::SourceSemanticPage => (4 * 1024 * 1024, 262144, 3000, 3000, 15000),
        };
        VectorExchangeLimits {
            request_bytes,
            reply_bytes,
            connect: Duration::from_millis(connect_ms),
            write: Duration::from_millis(write_ms),
            read: Duration::from_millis(read_ms),
        }
    }
}

/// Credentials are process-private, never part of a registry record or a tool
/// argument. The paired connector resolves the credential before constructing
/// this immutable per-agent client. Debug output always redacts it.
#[derive(Clone)]
pub struct VectorClient {
    endpoint: VectorEndpoint,
    bearer: Option<Zeroizing<String>>,
}
impl fmt::Debug for VectorClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VectorClient")
            .field("endpoint", &self.endpoint)
            .field("credential", &"[redacted]")
            .finish()
    }
}
impl VectorClient {
    pub fn private_unix(path: PathBuf) -> Result<Self, VectorTransportError> {
        if !path.is_absolute() {
            return Err(VectorTransportError::InvalidEndpoint(
                "Unix endpoint must be absolute",
            ));
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(VectorTransportError::InvalidEndpoint(
                "Select a native loopback vector connector on this host",
            ))
        }
        #[cfg(unix)]
        {
            Ok(Self {
                endpoint: VectorEndpoint::PrivateUnix { path },
                bearer: None,
            })
        }
    }
    pub fn loopback_http(
        address: SocketAddr,
        bearer: String,
    ) -> Result<Self, VectorTransportError> {
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(VectorTransportError::InvalidEndpoint(
                "Vector connector must use a nonzero explicit loopback address",
            ));
        }
        if bearer.is_empty() || bearer.len() > 4096 || !bearer.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(VectorTransportError::InvalidEndpoint(
                "Invalid private vector connector credential",
            ));
        }
        Ok(Self {
            endpoint: VectorEndpoint::LoopbackHttp { address },
            bearer: Some(Zeroizing::new(bearer)),
        })
    }
    pub fn endpoint(&self) -> &VectorEndpoint {
        &self.endpoint
    }
    /// Stable opaque binding identity. Credentials are hashed directly without
    /// exposing or copying their plaintext into a receipt/configuration record.
    pub fn configuration_identity(&self) -> local_ai_core::Sha256Digest {
        use sha2::{Digest, Sha256};
        let mut hash=Sha256::new();
        hash.update(b"local-ai.vector-client.configuration.v1\0");
        match &self.endpoint {
            VectorEndpoint::PrivateUnix {path} => {
                hash.update(b"private-unix\0");
                hash.update(path.as_os_str().as_encoded_bytes());
            }
            VectorEndpoint::LoopbackHttp {address} => {
                hash.update(b"loopback-http\0");hash.update(address.to_string().as_bytes());
            }
        }
        hash.update([0]);
        match &self.bearer {
            None=>hash.update([0]),
            Some(value)=>{hash.update([1]);hash.update(value.as_bytes());}
        }
        local_ai_core::Sha256Digest::from_bytes(hash.finalize().into())
    }
    pub fn exchange(
        &self,
        operation: VectorOperation,
        body: &[u8],
    ) -> Result<Vec<u8>, VectorTransportError> {
        let limits = operation.limits();
        if body.len() > limits.request_bytes {
            return Err(VectorTransportError::RequestTooLarge);
        }
        match &self.endpoint {
            VectorEndpoint::PrivateUnix { path } => self.exchange_unix(path, limits, body),
            VectorEndpoint::LoopbackHttp { address } => {
                self.exchange_http(*address, operation, limits, body)
            }
        }
    }
    #[cfg(unix)]
    fn exchange_unix(
        &self,
        path: &std::path::Path,
        limits: VectorExchangeLimits,
        body: &[u8],
    ) -> Result<Vec<u8>, VectorTransportError> {
        use std::{
            io::{Read, Write},
            os::unix::{
                fs::{FileTypeExt, PermissionsExt},
                net::UnixStream,
            },
        };
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(VectorTransportError::InvalidEndpoint(
                "Vector endpoint must be an owner-private Unix socket",
            ));
        }
        let mut stream = UnixStream::connect(path)?;
        stream.set_write_timeout(Some(limits.write))?;
        stream.set_read_timeout(Some(limits.read))?;
        stream.write_all(body)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut bytes = Vec::new();
        stream
            .take(limits.reply_bytes as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limits.reply_bytes {
            return Err(VectorTransportError::ResponseTooLarge);
        }
        Ok(bytes)
    }
    #[cfg(not(unix))]
    fn exchange_unix(
        &self,
        _: &std::path::Path,
        _: VectorExchangeLimits,
        _: &[u8],
    ) -> Result<Vec<u8>, VectorTransportError> {
        Err(VectorTransportError::InvalidEndpoint(
            "Unix vector transport unavailable on this host",
        ))
    }
    fn exchange_http(
        &self,
        address: SocketAddr,
        operation: VectorOperation,
        limits: VectorExchangeLimits,
        body: &[u8],
    ) -> Result<Vec<u8>, VectorTransportError> {
        let config = ureq::config::Config::builder()
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .accept_encoding("")
            .max_response_header_size(16384)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .timeout_connect(Some(limits.connect))
            .timeout_send_request(Some(limits.write))
            .timeout_send_body(Some(limits.write))
            .timeout_recv_response(Some(limits.read))
            .timeout_recv_body(Some(limits.read))
            .timeout_global(Some(
                limits.connect + limits.write + limits.read + limits.read,
            ))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let bearer = self
            .bearer
            .as_ref()
            .ok_or(VectorTransportError::InvalidEndpoint(
                "Missing paired vector connector credential",
            ))?;
        let mut response = agent
            .post(format!("http://{address}{}", operation.route()))
            .header("authorization", format!("Bearer {}", bearer.as_str()))
            .header("content-type", "application/json")
            .header("accept-encoding", "identity")
            .send(body)
            .map_err(|_| VectorTransportError::ExchangeFailed)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(VectorTransportError::HttpStatus(status));
        }
        if response
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v.as_bytes() != b"identity")
        {
            return Err(VectorTransportError::InvalidResponse);
        }
        if response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/json")
        {
            return Err(VectorTransportError::InvalidResponse);
        }
        if response.headers().get("content-length").is_some_and(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .is_none_or(|n| n > limits.reply_bytes)
        }) {
            return Err(VectorTransportError::ResponseTooLarge);
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(limits.reply_bytes as u64 + 1)
            .read_to_vec()
            .map_err(|error| match error {
                ureq::Error::BodyExceedsLimit(_) => VectorTransportError::ResponseTooLarge,
                _ => VectorTransportError::ExchangeFailed,
            })?;
        if bytes.len() > limits.reply_bytes {
            return Err(VectorTransportError::ResponseTooLarge);
        }
        Ok(bytes)
    }
}
#[derive(Debug, Error)]
pub enum VectorTransportError {
    #[error("invalid vector connector: {0}")]
    InvalidEndpoint(&'static str),
    #[error("vector request exceeds its operation bound")]
    RequestTooLarge,
    #[error("vector reply exceeds its operation bound")]
    ResponseTooLarge,
    #[error("vector connector returned HTTP {0}; no reply was admitted")]
    HttpStatus(u16),
    #[error("vector connector returned an invalid response")]
    InvalidResponse,
    #[error("vector connector transport failed or timed out")]
    ExchangeFailed,
    #[error("private vector transport I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
