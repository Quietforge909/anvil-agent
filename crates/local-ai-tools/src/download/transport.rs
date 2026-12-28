use super::DownloadError;
use local_ai_research::PublicUrl;
use std::fmt;
use std::io::Read;
use std::net::SocketAddr;
use std::time::Duration;
use ureq::config::Config;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

pub const UREQ_DOWNLOAD_TRANSPORT_IDENTITY: &str = "ureq/3.4.0+rustls";

#[derive(Clone, Debug)]
pub struct DownloadTransportRequest {
    pub url: PublicUrl,
    pub addresses: Vec<SocketAddr>,
    pub range_start: Option<u64>,
    pub if_range: Option<String>,
    pub maximum_header_bytes: usize,
    pub dns_timeout: Duration,
    pub connect_timeout: Duration,
    pub response_timeout: Duration,
    pub body_timeout: Duration,
    pub total_timeout: Duration,
}

#[derive(Debug)]
pub struct DownloadTransportResponse<B> {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub content_length: Option<String>,
    pub content_range: Option<String>,
    pub location: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub header_bytes: usize,
    pub body: B,
}

pub trait DownloadTransport: Send + Sync {
    type Body: Read;

    fn get(
        &self,
        request: &DownloadTransportRequest,
    ) -> Result<DownloadTransportResponse<Self::Body>, DownloadError>;

    fn identity(&self) -> &'static str;
}

/// Exact-address HTTPS transport. Redirects remain disabled and are handled by
/// the manager after a fresh URL-policy and DNS decision for every hop.
#[derive(Clone, Copy, Debug, Default)]
pub struct UreqDownloadTransport;

impl DownloadTransport for UreqDownloadTransport {
    type Body = ureq::BodyReader<'static>;

    fn get(
        &self,
        request: &DownloadTransportRequest,
    ) -> Result<DownloadTransportResponse<Self::Body>, DownloadError> {
        let config = Config::builder()
            .http_status_as_error(false)
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_response_header_size(request.maximum_header_bytes)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .accept_encoding("")
            .timeout_global(Some(request.total_timeout))
            .timeout_resolve(Some(request.dns_timeout))
            .timeout_connect(Some(request.connect_timeout))
            .timeout_recv_response(Some(request.response_timeout))
            .timeout_recv_body(Some(request.body_timeout))
            .user_agent("LocalAI-Download/0.1")
            .build();
        let resolver = PinnedResolver::new(&request.url, &request.addresses)?;
        let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), resolver);
        let mut get = agent
            .get(request.url.canonical())
            .header("accept-encoding", "identity");
        if let Some(offset) = request.range_start {
            get = get.header("range", format!("bytes={offset}-"));
        }
        if let Some(validator) = &request.if_range {
            get = get.header("if-range", validator);
        }
        let response = get
            .call()
            .map_err(|error| DownloadError::Transport(error.to_string()))?;
        let status = response.status().as_u16();
        let header_bytes =
            response
                .headers()
                .iter()
                .try_fold(0_usize, |total, (name, value)| {
                    total
                        .checked_add(name.as_str().len())
                        .and_then(|next| next.checked_add(value.as_bytes().len()))
                        .and_then(|next| next.checked_add(4))
                        .ok_or(DownloadError::InvalidHeaders("header byte overflow"))
                })?;
        if header_bytes > request.maximum_header_bytes {
            return Err(DownloadError::InvalidHeaders("header byte limit"));
        }
        let content_type = single_header(response.headers(), "content-type")?;
        let content_encoding = single_header(response.headers(), "content-encoding")?;
        let content_length = single_header(response.headers(), "content-length")?;
        let content_range = single_header(response.headers(), "content-range")?;
        let location = single_header(response.headers(), "location")?;
        let etag = single_header(response.headers(), "etag")?;
        let last_modified = single_header(response.headers(), "last-modified")?;
        let (_, body) = response.into_parts();
        Ok(DownloadTransportResponse {
            status,
            content_type,
            content_encoding,
            content_length,
            content_range,
            location,
            etag,
            last_modified,
            header_bytes,
            body: body.into_reader(),
        })
    }

    fn identity(&self) -> &'static str {
        UREQ_DOWNLOAD_TRANSPORT_IDENTITY
    }
}

fn single_header(
    headers: &ureq::http::HeaderMap,
    name: &'static str,
) -> Result<Option<String>, DownloadError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DownloadError::InvalidHeaders("repeated singleton header"));
    }
    Ok(Some(
        value
            .to_str()
            .map_err(|_| DownloadError::InvalidHeaders("non-text header"))?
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
    fn new(url: &PublicUrl, addresses: &[SocketAddr]) -> Result<Self, DownloadError> {
        let expected_host = url
            .as_url()
            .host_str()
            .ok_or(DownloadError::InvalidAddresses)?
            .to_owned();
        if addresses.is_empty() || addresses.len() > 16 {
            return Err(DownloadError::InvalidAddresses);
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
