use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;

struct Resolver(Vec<SocketAddr>);
impl AddressResolver for Resolver {
    fn resolve(&self, _: &str, _: u16, _: Duration) -> Result<Vec<SocketAddr>, FetchError> {
        Ok(self.0.clone())
    }
}
struct Transport(Mutex<VecDeque<RawHttpResponse>>);
impl HttpTransport for Transport {
    fn get(
        &self,
        _: &PublicUrl,
        _: &[SocketAddr],
        _: &FetchLimits,
    ) -> Result<RawHttpResponse, FetchError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("no automatic extra requests"))
    }
}
fn response(status: u16) -> RawHttpResponse {
    RawHttpResponse {
        status,
        content_type: Some("text/html".into()),
        content_length: None,
        location: None,
        header_bytes: 64,
        body: b"<p>Not found. <a href='/reports'>Reports</a></p>".to_vec(),
    }
}
fn reader(responses: Vec<RawHttpResponse>) -> BoundedHttpReader<Resolver, Transport> {
    BoundedHttpReader::new(
        UrlPolicy::default(),
        FetchLimits::default(),
        Resolver(vec![SocketAddr::from(([93, 184, 216, 34], 443))]),
        Transport(Mutex::new(responses.into())),
    )
    .unwrap()
}

#[test]
fn direct_navigation_preserves_error_status_and_body_while_strict_fetch_stays_strict() {
    for status in [200, 404, 403, 429, 503] {
        let raw = response(status);
        let fetched = reader(vec![raw.clone()])
            .fetch_for_navigation("https://example.com/missing")
            .unwrap();
        assert_eq!(fetched.http_status, status);
        assert_eq!(fetched.body, raw.body);
        let strict = reader(vec![raw]).fetch("https://example.com/missing");
        if status == 200 {
            assert_eq!(strict.unwrap().http_status, status);
        } else {
            assert!(matches!(strict, Err(FetchError::HttpStatus(actual)) if actual == status));
        }
    }
    for status in [101, 304, 600] {
        assert!(
            matches!(reader(vec![response(status)]).fetch_for_navigation("https://example.com/missing"),
            Err(FetchError::HttpStatus(actual)) if actual == status)
        );
    }
}

#[test]
fn navigation_keeps_public_address_redirect_type_and_byte_boundaries() {
    let mut mixed = reader(vec![]);
    mixed
        .resolver
        .0
        .push(SocketAddr::from(([127, 0, 0, 1], 443)));
    assert!(matches!(
        mixed.fetch_for_navigation("https://example.com/x"),
        Err(FetchError::NonPublicResolution(_))
    ));
    let mut redirect = response(302);
    redirect.location = Some("http://127.0.0.1/private".into());
    assert!(matches!(
        reader(vec![redirect]).fetch_for_navigation("https://example.com/x"),
        Err(FetchError::Url(_))
    ));
    let mut oversized = reader(vec![response(404)]);
    oversized.limits.max_response_bytes = 8;
    let error = oversized
        .fetch_for_navigation("https://example.com/x")
        .unwrap_err();
    assert!(
        matches!(&error, FetchError::HttpErrorBody {status:404,reason}
        if matches!(reason.as_ref(),FetchError::ResponseTooLarge {..}))
    );
    assert!(error.to_string().contains("HTTP 404"));
    let mut unsupported = response(503);
    unsupported.content_type = Some("application/octet-stream".into());
    assert!(
        matches!(reader(vec![unsupported]).fetch_for_navigation("https://example.com/x"),
        Err(FetchError::HttpErrorBody {status:503,reason}) if matches!(reason.as_ref(),FetchError::UnsupportedContentType(_)))
    );
    let mut empty = response(404);
    empty.body.clear();
    assert!(matches!(
        reader(vec![empty]).fetch_for_navigation("https://example.com/x"),
        Err(FetchError::HttpErrorBody { status: 404, .. })
    ));
}

#[test]
fn navigation_revalidates_public_redirects_and_retains_each_hop() {
    let mut redirect = response(302);
    redirect.location = Some("/new-location".into());
    let fetched = reader(vec![redirect, response(404)])
        .fetch_for_navigation("https://example.com/old")
        .unwrap();
    assert_eq!(fetched.http_status, 404);
    assert_eq!(fetched.final_url, "https://example.com/new-location");
    assert_eq!(fetched.redirects.len(), 1);
    assert_eq!(fetched.redirects[0].status, 302);
}

#[test]
fn new_reader_behavior_has_distinct_identity_and_old_receipts_still_verify() {
    let reader = BoundedHttpReader::new(
        UrlPolicy::default(),
        FetchLimits::default(),
        SystemResolver,
        UreqTransport,
    )
    .unwrap();
    let receipt = reader.runtime_receipt().unwrap();
    receipt.verify().unwrap();
    assert_eq!(
        receipt.response_contract_revision.as_deref(),
        Some(RESPONSE_CONTRACT_REVISION)
    );
    let mut old = receipt.clone();
    old.response_contract_revision = None;
    old.configuration_sha256 = reader_configuration_digest(&old).unwrap();
    old.integrity_sha256 = zero_digest();
    old.integrity_sha256 = digest_json(&old).unwrap();
    let bytes = serde_json::to_vec(&old).unwrap();
    let loaded: PublicHttpReaderRuntimeReceipt = serde_json::from_slice(&bytes).unwrap();
    loaded.verify().unwrap();
    assert_eq!(serde_json::to_vec(&loaded).unwrap(), bytes);
    assert!(
        !String::from_utf8(bytes)
            .unwrap()
            .contains("response_contract_revision")
    );
    assert_ne!(receipt.configuration_sha256, old.configuration_sha256);
    assert_eq!(
        receipt.isolation_profile_sha256,
        old.isolation_profile_sha256
    );
}

#[test]
fn retained_snapshot_preserves_status_and_missing_legacy_status_stays_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let store = local_ai_store::EvidenceStore::open(dir.path()).unwrap();
    let fetched = reader(vec![response(404)])
        .fetch_for_navigation("https://example.com/x")
        .unwrap();
    let mut snapshot = crate::retain_snapshot(&store, fetched, 1, None, None, None).unwrap();
    assert_eq!(snapshot.http_status, Some(404));
    snapshot.http_status = None;
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    let old: crate::SourceSnapshot = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(old.http_status, None);
    assert_eq!(serde_json::to_vec(&old).unwrap(), bytes);
    assert!(!String::from_utf8(bytes).unwrap().contains("http_status"));
}
