use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::{Host, Url};

const DEFAULT_MAX_URL_BYTES: usize = 8 * 1024;
const DENIED_IPV4_PREFIXES: &[(u32, u8)] = &[
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc000_0000, 24),
    (0xc000_0200, 24),
    (0xc058_6300, 24),
    (0xc0a8_0000, 16),
    (0xc612_0000, 15),
    (0xc633_6400, 24),
    (0xcb00_7100, 24),
    (0xe000_0000, 4),
    (0xf000_0000, 4),
];

/// Parsed URL whose syntax, scheme, authority, and literal host passed policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicUrl(Url);

impl PublicUrl {
    #[must_use]
    pub fn as_url(&self) -> &Url {
        &self.0
    }

    #[must_use]
    pub fn into_url(self) -> Url {
        self.0
    }

    #[must_use]
    pub fn canonical(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.0
            .port_or_known_default()
            .expect("validated HTTP(S) URLs always have a known port")
    }
}

/// Session-level public retrieval boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UrlPolicy {
    pub allow_http: bool,
    pub allow_non_default_ports: bool,
    pub allowed_domains: Vec<String>,
    pub max_url_bytes: usize,
}

impl Default for UrlPolicy {
    fn default() -> Self {
        Self {
            allow_http: true,
            allow_non_default_ports: false,
            allowed_domains: Vec::new(),
            max_url_bytes: DEFAULT_MAX_URL_BYTES,
        }
    }
}

impl UrlPolicy {
    /// Parse and normalize one URL without performing DNS resolution.
    pub fn parse(&self, input: &str) -> Result<PublicUrl, UrlPolicyError> {
        if input.is_empty() || input.len() > self.max_url_bytes {
            return Err(UrlPolicyError::InvalidLength {
                maximum: self.max_url_bytes,
                actual: input.len(),
            });
        }
        if input.chars().any(char::is_control) {
            return Err(UrlPolicyError::ControlCharacter);
        }
        let mut url = Url::parse(input).map_err(UrlPolicyError::Parse)?;
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            scheme => return Err(UrlPolicyError::Scheme(scheme.to_owned())),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(UrlPolicyError::Credentials);
        }
        if url.cannot_be_a_base() {
            return Err(UrlPolicyError::Opaque);
        }
        let host = url.host().ok_or(UrlPolicyError::MissingHost)?;
        match host {
            Host::Ipv4(address) => validate_literal_ip(IpAddr::V4(address))?,
            Host::Ipv6(address) => validate_literal_ip(IpAddr::V6(address))?,
            Host::Domain(domain) => self.validate_domain(domain)?,
        }
        if !self.allow_non_default_ports {
            let expected = if url.scheme() == "https" { 443 } else { 80 };
            if url.port_or_known_default() != Some(expected) {
                return Err(UrlPolicyError::Port(url.port()));
            }
        }
        url.set_fragment(None);
        Ok(PublicUrl(url))
    }

    fn validate_domain(&self, domain: &str) -> Result<(), UrlPolicyError> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !domain.contains('.') || is_local_name(&domain) {
            return Err(UrlPolicyError::LocalDomain(domain));
        }
        if !self.allowed_domains.is_empty()
            && !self.allowed_domains.iter().any(|allowed| {
                let allowed = allowed.trim_end_matches('.').to_ascii_lowercase();
                domain == allowed || domain.ends_with(&format!(".{allowed}"))
            })
        {
            return Err(UrlPolicyError::DomainNotAllowed(domain));
        }
        Ok(())
    }
}

fn validate_literal_ip(address: IpAddr) -> Result<(), UrlPolicyError> {
    if is_public_ip(address) {
        Ok(())
    } else {
        Err(UrlPolicyError::NonPublicAddress(address))
    }
}

fn is_local_name(domain: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "localhost",
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home.arpa",
        ".test",
        ".invalid",
        ".example",
    ];
    SUFFIXES
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(suffix))
}

/// Conservative public-internet test based on the IANA special-purpose ranges.
#[must_use]
pub fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    !DENIED_IPV4_PREFIXES
        .iter()
        .any(|(network, prefix)| in_ipv4_prefix(value, *network, *prefix))
}

fn in_ipv4_prefix(value: u32, network: u32, prefix: u8) -> bool {
    let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    value & mask == network & mask
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = address.segments();
    let global_unicast = segments[0] & 0xe000 == 0x2000;
    let ietf_protocol_assignments = segments[0] == 0x2001 && segments[1] & 0xfe00 == 0;
    let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let six_to_four = segments[0] == 0x2002;
    global_unicast && !ietf_protocol_assignments && !documentation && !six_to_four
}

#[derive(Debug, Error)]
pub enum UrlPolicyError {
    #[error("URL is {actual} bytes; required range is 1..={maximum}")]
    InvalidLength { maximum: usize, actual: usize },
    #[error("URL contains a control character")]
    ControlCharacter,
    #[error("URL parsing failed: {0}")]
    Parse(#[from] url::ParseError),
    #[error("URL scheme is not enabled for research: {0}")]
    Scheme(String),
    #[error("URL credentials are forbidden")]
    Credentials,
    #[error("opaque URLs are forbidden")]
    Opaque,
    #[error("URL has no host")]
    MissingHost,
    #[error("local or non-public domain is forbidden: {0}")]
    LocalDomain(String),
    #[error("domain is outside the session allowlist: {0}")]
    DomainNotAllowed(String),
    #[error("literal or resolved address is non-public: {0}")]
    NonPublicAddress(IpAddr),
    #[error("non-default network port is forbidden: {0:?}")]
    Port(Option<u16>),
}

#[cfg(test)]
mod tests {
    use super::{UrlPolicy, is_public_ip};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn parser_normalizes_and_accepts_public_https() {
        let parsed = UrlPolicy::default()
            .parse("HTTPS://EXAMPLE.COM:443/a/../b?q=1#fragment")
            .expect("public URL");
        assert_eq!(parsed.canonical(), "https://example.com/b?q=1");
    }

    #[test]
    fn url_tricks_cannot_reach_local_or_special_addresses() {
        let policy = UrlPolicy::default();
        for url in [
            "file:///etc/passwd",
            "http://localhost/",
            "http://service.internal/",
            "http://127.0.0.1/",
            "http://2130706433/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "https://user:secret@example.com/",
            "https://example.com:8443/",
        ] {
            assert!(policy.parse(url).is_err(), "unexpectedly accepted {url}");
        }
    }

    #[test]
    fn public_address_filter_covers_ipv4_and_ipv6_special_ranges() {
        for address in [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "64:ff9b::7f00:1".parse().expect("IPv6 fixture"),
            "2001:db8::1".parse().expect("IPv6 fixture"),
            "2002:7f00:1::".parse().expect("IPv6 fixture"),
        ] {
            assert!(
                !is_public_ip(address),
                "unexpected public address {address}"
            );
        }
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(is_public_ip(
            "2606:2800:220:1:248:1893:25c8:1946"
                .parse()
                .expect("IPv6 fixture")
        ));
    }
}
