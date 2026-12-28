//! Finite recovery of model-authored memory; original responses stay untouched.
use crate::cumulative_rolling_context::RollingMemory;
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};

pub const PREFIX: &str = "AI_ROLLING_RECOVERY_V1\n";
pub const ITEM: &str = "rolling-summary-recovery";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub incomplete: bool,
    pub unresolved_recoveries: u32,
    pub first_response_sha256: Sha256Digest,
    pub latest_response_sha256: Sha256Digest,
    pub reason: String,
}

impl Notice {
    pub fn new(digest: Sha256Digest, reason: &str, previous: Option<Self>) -> Self {
        Self {
            incomplete: true,
            unresolved_recoveries: previous.as_ref().map_or(1, |n| n.unresolved_recoveries.saturating_add(1)),
            first_response_sha256: previous.map_or(digest, |n| n.first_response_sha256),
            latest_response_sha256: digest,
            reason: reason.into(),
        }
    }

    pub fn footer(&self) -> serde_json::Value {
        serde_json::json!({
            "summary_incomplete":true,
            "reason":self.reason,
            "unresolved_recoveries":self.unresolved_recoveries,
            "first_original_response":self.first_response_sha256,
            "latest_original_response":self.latest_response_sha256,
            "originals_retained":true
        })
    }
}

/// Only repair an EOF-truncated JSON object. Never reinterpret a syntax error,
/// a tool call, or an arbitrary response as a successful full summary.
pub fn eof_memory(text: &str) -> Result<RollingMemory, String> {
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(_) => return RollingMemory::parse(text),
        Err(error) if error.is_eof() => {}
        Err(_) => return Err("Summary syntax error is not an EOF recovery".into()),
    }
    // A trailing request array may be cut off after a complete
    // narrative. Recover that narrative; never execute incomplete requests/edits.
    let mut depth=0usize;let mut quoted=false;let mut escaped=false;let mut begin=0usize;
    for (i,ch) in text.char_indices() {
        if quoted {
            if escaped {escaped=false;continue}
            if ch=='\\' {escaped=true;continue}
            if ch=='"' {
                quoted=false;
                if depth==1 && text[i+1..].trim_start().starts_with(':') && matches!(serde_json::from_str::<String>(&text[begin..i+1]).ok().as_deref(),Some("next_turn_files")) {
                    let prefix=text[..begin].trim_end().trim_end_matches(',');
                    let candidate=format!("{prefix}}}");
                    if let Ok(value)=serde_json::from_str::<serde_json::Value>(&candidate) {
                        let Some(object)=value.as_object() else {continue};
                        if object.keys().any(|key|!matches!(key.as_str(),"active_notes"|"topic"|"body"|"next_turn_files")) {continue;}
                        if let Some(body)=value["body"].as_str().filter(|s|!s.trim().is_empty()) {
                            return Ok(RollingMemory {active_notes:serde_json::from_value(value["active_notes"].clone()).unwrap_or_default(),topic:value["topic"].as_str().filter(|s|!s.trim().is_empty()).unwrap_or("Current owner task; topic incomplete, consult original instructions").into(),body:body.into()})
                        }
                    }
                }
            }
        } else {match ch {'"'=>{quoted=true;begin=i},'{'=>depth+=1,'}'=>depth=depth.saturating_sub(1),_=>()}}
    }
    // A partial escape or surrogate pair needs at most 12 trailing characters
    // removed. Closing a string/object does not add any model-authored facts.
    let mut boundaries = text.char_indices().map(|(i, _)| i).collect::<Vec<_>>();
    boundaries.push(text.len());
    for &end in boundaries.iter().rev().take(13) {
        for suffix in ["\"}", "}"] {
            let candidate = format!("{}{suffix}", &text[..end]);
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&candidate) else { continue };
            let Some(object) = value.as_object() else { continue };
            if object.keys().any(|key| !matches!(key.as_str(), "active_notes" | "topic" | "body" | "next_turn_files")) { continue }
            let Some(body) = object.get("body").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) else { continue };
            let topic = object.get("topic").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty())
                .unwrap_or("Current owner task; topic incomplete, consult original instructions");
            return Ok(RollingMemory { active_notes:serde_json::from_value(value["active_notes"].clone()).unwrap_or_default(), topic:topic.into(), body:body.into() });
        }
    }
    Err("No nonempty model-authored body survived the output limit".into())
}

/// Keep the largest tested UTF-8 prefix that fits, preferring a completed line.
/// Exact token counting is supplied by the active adapter, not a byte estimate.
pub fn fit_memory(
    memory: &RollingMemory,
    mut fits: impl FnMut(&RollingMemory) -> Result<bool, String>,
) -> Result<RollingMemory, String> {
    if fits(memory)? { return Ok(memory.clone()) }
    let mut seed = RollingMemory {
        active_notes:memory.active_notes.clone(),
        topic:memory.topic.clone(), body:memory.body.chars().take(1).collect(),
    };
    if !fits(&seed)? {
        seed.topic = memory.topic.chars().take(1).collect();
        if !fits(&seed)? { return Err("No safe partial summary fits the next-input budget".into()) }
        seed.topic = largest_prefix(&memory.topic, |topic| {
            let mut candidate = seed.clone(); candidate.topic = topic.into(); fits(&candidate)
        })?;
    }
    seed.body = largest_prefix(&memory.body, |body| {
        let mut candidate = seed.clone(); candidate.body = body.into(); fits(&candidate)
    })?;
    if !fits(&seed)? { return Err("Recovered summary failed its final exact-token check".into()) }
    Ok(seed)
}

fn largest_prefix(text: &str, mut fits: impl FnMut(&str) -> Result<bool, String>) -> Result<String, String> {
    let boundaries = text.char_indices().skip(1).map(|(i, _)| i).chain(std::iter::once(text.len())).collect::<Vec<_>>();
    if boundaries.is_empty() { return Err("Empty partial memory".into()) }
    let mut low = 0; let mut high = boundaries.len();
    while low + 1 < high {
        let mid = low + (high-low)/2;
        if fits(&text[..boundaries[mid]])? { low=mid } else { high=mid }
    }
    let prefix = &text[..boundaries[low]];
    // Prefer a completed line without discarding most of a long, useful line.
    let boundary = prefix.rfind('\n').filter(|i| *i >= prefix.len()/2)
        .or_else(|| prefix.rfind(char::is_whitespace).filter(|i| *i >= prefix.len()/2));
    let preferred = boundary.map(|i| &prefix[..i]).filter(|s| !s.trim().is_empty()).unwrap_or(prefix);
    if fits(preferred)? { Ok(preferred.into()) }
    else if fits(prefix)? { Ok(prefix.into()) }
    else { Err("Partial memory prefix does not fit".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eof_recovery_keeps_only_decoded_model_text_and_marks_missing_topic() {
        let m=eof_memory(r#"{"topic":"Build app","body":"Verified A. Next check B.\u12"#).unwrap();
        assert_eq!(m.topic,"Build app"); assert_eq!(m.body,"Verified A. Next check B.");
        let m=eof_memory(r#"{"body":"Keep replay; verify --at"#).unwrap();
        assert!(m.topic.contains("topic incomplete")); assert_eq!(m.body,"Keep replay; verify --at");
        assert!(eof_memory(r#"{"topic":"x","body":bad"#).is_err());
        assert!(eof_memory(r#"{"topic":"x","other":"y","body":"abc"#).is_err());
        assert!(eof_memory(r#"{"topic":"x","body":""#).is_err());
    }

    #[test]
    fn fitting_preserves_utf8_prefixes_and_references_without_false_full_coverage() {
        let m=RollingMemory {active_notes:vec!["Use event time for replay.".into()],topic:"Repair expiry".into(),body:"Keep exact replay.\n".to_owned()+&"检查过期。 ".repeat(5000)};
        let shortened=fit_memory(&m,|m|Ok(m.topic.chars().count()+m.body.chars().count()<=120)).unwrap();
        assert_eq!(shortened.active_notes,m.active_notes);
        assert!(m.body.starts_with(&shortened.body)); assert!(shortened.body.starts_with("Keep exact replay."));
        assert!(shortened.body.chars().count()>60);
        assert!(fit_memory(&m,|_|Ok(false)).is_err());
        let digest=Sha256Digest::hash(b"original");
        let next=Sha256Digest::hash(b"next");
        let notice=Notice::new(next,"summary_output_limit",Some(Notice::new(digest,"summary_size_limit",None)));
        assert_eq!(notice.unresolved_recoveries,2);assert_eq!(notice.first_response_sha256,digest);
        assert_eq!(notice.footer()["summary_incomplete"],true);
    }
}
