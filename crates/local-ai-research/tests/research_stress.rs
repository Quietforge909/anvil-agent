use local_ai_research::{
    CitationGate, ClaimKind, ClaimProposal, ContentKind, FetchResponse, ResearchOutcome, UrlPolicy,
    extract_source, retain_snapshot,
};
use local_ai_store::EvidenceStore;
use tempfile::tempdir;

#[test]
fn one_hundred_thousand_url_pairs_preserve_the_public_boundary() {
    let policy = UrlPolicy::default();
    for index in 0..100_000_u32 {
        let private = match index % 5 {
            0 => format!(
                "http://10.{}.{}.{}/",
                byte(index, 8),
                byte(index, 16),
                byte(index, 24)
            ),
            1 => format!(
                "http://127.{}.{}.{}/",
                byte(index, 8),
                byte(index, 16),
                byte(index, 24)
            ),
            2 => format!("http://169.254.{}.{}/", byte(index, 8), byte(index, 16)),
            3 => format!("http://192.168.{}.{}/", byte(index, 8), byte(index, 16)),
            _ => format!("http://[fd00::{index:x}]/"),
        };
        assert!(policy.parse(&private).is_err(), "accepted {private}");
        let public = format!("https://example.com/research/{index}?revision={index}");
        assert!(policy.parse(&public).is_ok(), "rejected {public}");
    }
}

#[test]
fn ten_thousand_claims_retain_exact_numeric_citations() {
    let directory = tempdir().expect("temporary directory");
    let store = EvidenceStore::open(directory.path()).expect("evidence store");
    let snapshot = retain_snapshot(
        &store,
        FetchResponse {
            http_status: 200,
            original_url: "https://example.com/measurement".into(),
            final_url: "https://example.com/measurement".into(),
            redirects: Vec::new(),
            content_kind: ContentKind::PlainText,
            media_type: "text/plain".into(),
            body: b"The retained measured value is 37.".to_vec(),
        },
        100,
        Some("2026-08-19".into()),
        None,
        None,
    )
    .expect("snapshot");
    let source = extract_source(&store, snapshot).expect("source");
    let evidence_id = source.evidence_spans[0].evidence_id.clone();
    let mut total = 0_usize;
    for batch in 0..40 {
        let claims = (0..250)
            .map(|index| ClaimProposal {
                claim_id: format!("claim-{batch}-{index}"),
                text: "The retained measured value is 37.".into(),
                kind: ClaimKind::MaterialFact,
                evidence_ids: vec![evidence_id.clone()],
                claim_key: None,
                normalized_value: None,
            })
            .collect::<Vec<_>>();
        let answer = CitationGate::new(&store)
            .evaluate(200, std::slice::from_ref(&source), &claims)
            .expect("citation gate");
        assert_eq!(answer.outcome, ResearchOutcome::Complete);
        assert_eq!(answer.claims.len(), 250);
        total += answer.claims.len();
    }
    assert_eq!(total, 10_000);
}

const fn byte(value: u32, shift: u32) -> u8 {
    ((value >> shift) & 0xff) as u8
}
