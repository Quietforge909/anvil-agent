//! Read-only browser presentation from exact retained native observations.
//! This module cannot start, observe, navigate, or capture a browser.
use super::*;

const MAX_CAPTURE: u64 = 8 * 1024 * 1024;

fn png_dimensions(bytes: &[u8]) -> Result<(u32, u32)> {
    if bytes.len() < 33 || &bytes[..8] != b"\x89PNG\r\n\x1a\n"
        || bytes[8..12] != 13u32.to_be_bytes() || &bytes[12..16] != b"IHDR" {
        return Err("Invalid retained browser PNG header".into());
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into()?);
    if width == 0 || height == 0 || width > 32768 || height > 32768
        || u64::from(width) * u64::from(height) > 100_000_000 {
        return Err("Retained browser PNG dimensions exceed preview limits".into());
    }
    Ok((width, height))
}

impl NativeActivityStore {
    fn browser_source(&self, ordinal: u64) -> Result<Option<(Record, String, Value, Value)>> {
        let record = self.record(ordinal)?;
        if !record.tool.starts_with("browser.") { return Ok(None); }
        if !self.readable_scope(&record.scope) || record.sources.observation.is_none() {
            return Err("Browser observation is outside this exact activity scope".into());
        }
        let (status, args, mut output, _) = self.source(&record)?;
        // Failed observations may omit the session in their result. Resolve it
        // from the verified native arguments, not a historical model alias.
        if output.get("browser_session_id").is_none() {
            let proof = record.sources.observation.as_ref().ok_or("Missing browser observation")?;
            let native = self.read_json(proof.arguments_sha256)?;
            if let Some(session) = native.get("browser_session_id") {output["browser_session_id"] = session.clone();}
        }
        let session = output.get("browser_session_id").or_else(|| args.get("browser_session_id"))
            .and_then(Value::as_str).ok_or("Browser receipt has no session identity")?;
        let _: local_ai_core::BrowserSessionId = serde_json::from_value(json!(session))?;
        Ok(Some((record, status, args, output)))
    }

    pub(crate) fn browser_snapshot(&self, ordinal: u64) -> Result<Option<Value>> {
        let Some((record, status, args, output)) = self.browser_source(ordinal)? else { return Ok(None); };
        let snapshot = output.get("snapshot").or_else(|| output.get("initial_snapshot"))
            .or_else(|| output.get("final_snapshot")).unwrap_or(&Value::Null);
        let session = output.get("browser_session_id").or_else(|| args.get("browser_session_id"));
        let capture = status == "passed" && snapshot["screenshot_bytes"].as_u64()
            .is_some_and(|n| n > 0 && n <= MAX_CAPTURE)
            && snapshot["screenshot_evidence_sha256"].as_str().and_then(|s| s.parse::<Sha256Digest>().ok()).is_some()
            && snapshot["screenshot_evidence_sha256"] == snapshot["screenshot_sha256"];
        let label = args["browser_session_id"].as_str().filter(|id| id.len() <= 8 && id.starts_with('b') && id[1..].bytes().all(|v| v.is_ascii_digit()) && id.len() > 1);
        Ok(Some(json!({"session_id":session,"session_label":label,"ordinal":ordinal,"observed_ms":record.observed_ms,
            "tool":record.tool,"result_status":status,"retained":true,"live_video":false,
            "session_state":if output["closed_at_ms"].is_i64(){"recorded_closed"}else if status=="passed"{"recorded_open"}else{"recorded_error"},
            "page_id":snapshot["page_id"],"title":safe_value(&snapshot["title"],0,false),
            "url":safe_value(&snapshot["url"]["display_url"],0,false),
            "http_status":snapshot["access"]["http_status"],"access_state":snapshot["access"]["state"],
            "snapshot_sha256":snapshot["snapshot_sha256"],"capture_available":capture,
            "capture_bytes":if capture{snapshot["screenshot_bytes"].clone()}else{Value::Null},
            "capture_sha256":if capture{snapshot["screenshot_sha256"].clone()}else{Value::Null}})))
    }

    pub(crate) fn recorded_browser_capture(&self, ordinal: u64) -> Result<Vec<u8>> {
        let Some((_, status, _, output)) = self.browser_source(ordinal)? else { return Err("Not a browser observation".into()); };
        if status != "passed" { return Err("No successful retained browser capture".into()); }
        let snapshot = output.get("snapshot").or_else(|| output.get("initial_snapshot"))
            .or_else(|| output.get("final_snapshot")).ok_or("No retained browser snapshot")?;
        let bytes = snapshot["screenshot_bytes"].as_u64().filter(|n| *n > 0 && *n <= MAX_CAPTURE)
            .ok_or("No bounded retained screenshot")?;
        let sha = snapshot["screenshot_evidence_sha256"].as_str().ok_or("No screenshot evidence")?
            .parse::<Sha256Digest>()?;
        if snapshot["screenshot_sha256"] != json!(sha) { return Err("Screenshot identities disagree".into()); }
        let data = self.evidence.read_verified(sha, bytes, MAX_CAPTURE)?;
        png_dimensions(&data)?;
        Ok(data)
    }
}

#[cfg(test)]
#[path = "browser_capture_tests.rs"]
mod tests;
