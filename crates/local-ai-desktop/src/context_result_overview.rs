//! Existing settled-result view; complete payload stays in retained evidence.
use serde_json::{Value, json};
/// A useful result view ahead of an older automatic-feed backlog. Research
/// claims and their qualifiers stay exact; large packing ledgers stay retained.
/// Other contracts use the existing bounded JSON preview and retain its
/// incompleteness marker. Every contract keeps the complete byte feed.
#[must_use]
pub fn settled_result_overview(result: &Value) -> Option<Value> {
    let output = result.get("output").unwrap_or(result);
    if !output["answer"]["claims"].is_array() {
        let (text, incomplete) =
            crate::context_output_preview::bounded_function_read_output(output)
                .unwrap_or_else(|| crate::context_output_preview::bounded_tool_output(output));
        let preview: Value = serde_json::from_str(&text).ok()?;
        return Some(json!({"output":preview,"preview_incomplete":incomplete,
            "complete_raw_result":false,"summary":result["summary"]}));
    }
    let sources = output["sources"]
        .as_array()?
        .iter()
        .map(|source| {
            [
                "source_id",
                "final_url",
                "http_status",
                "published_date",
                "retrieved_at_unix_ms",
            ]
            .into_iter()
            .filter_map(|key| source.get(key).map(|v| (key.into(), v.clone())))
            .collect::<serde_json::Map<_, _>>()
        })
        .collect::<Vec<_>>();
    let documents = output["documents"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    json!({"document_sha256":row["document_sha256"],
            "source_id":row["document"]["source_id"],"url":row["document"]["url"]})
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let source_packing = [
        "max_sources",
        "max_sources_per_domain",
        "unique_candidate_count",
        "domain_cap_skip_count",
    ]
    .into_iter()
    .filter_map(|key| {
        output["source_packing"]
            .get(key)
            .map(|v| (key.into(), v.clone()))
    })
    .collect::<serde_json::Map<_, _>>();
    Some(json!({"answer":output["answer"],"sources":sources,
        "documents":documents,"failures":output["failures"],"source_packing":source_packing,
        "detail_omitted_from_overview":["document records","search and model packing ledgers"],
        "answer_fields_preserved":true,"complete_raw_result":false}))
}
