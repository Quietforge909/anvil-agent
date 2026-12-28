//! One model view of a settled result for the held-context summary suffix.
//! Full observations and source outputs remain in their original evidence.
use super::{ActionObservation, ActionStatus, Value, model_project_map_history_observation};
#[cfg(test)]
use serde_json::json;

pub(crate) fn project(tool: &str, observation: &ActionObservation) -> ActionObservation {
    if observation.status != ActionStatus::Passed {
        return observation.clone();
    }
    if tool == "project.map" && observation.evidence_sha256.is_some() {
        // Use the already accepted map view, with exact omitted counts and
        // the full evidence reference, instead of a second full symbol graph.
        return model_project_map_history_observation(observation);
    }
    let mut projected = observation.clone();
    if tool == "file.read" {
        remove_duplicate_text(&mut projected.output);
        if projected.output["mode"] == "function"
            && let Some(entries) = projected.output["functions"].as_array_mut()
        {
            for entry in entries {
                remove_duplicate_text(entry);
            }
        }
    }
    projected
}

fn remove_duplicate_text(value: &mut Value) {
    let (Some(text), Some(numbered), Some(start)) = (
        value["text"].as_str(), value["numbered_text"].as_str(), value["start_line"].as_u64(),
    ) else { return; };
    // Prove that the numbered view contains every returned source line. A
    // partial preview or a different raw body must retain its raw text too.
    let mut offset = 0;
    for (index, segment) in text.split_inclusive('\n').enumerate() {
        let Some(line_number) = start.checked_add(index as u64) else { return; };
        let without_lf = segment.strip_suffix('\n').unwrap_or(segment);
        let line = if segment.ends_with('\n') {
            without_lf.strip_suffix('\r').unwrap_or(without_lf)
        } else { without_lf };
        let row = format!("{line_number}: {line}\n");
        if !numbered[offset..].starts_with(&row) { return; }
        offset += row.len();
    }
    if offset == numbered.len() {
        value.as_object_mut().expect("text fields belong to an object").remove("text");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{ActionId, Sha256Digest};

    fn observation(output: Value) -> ActionObservation {
        ActionObservation { action_id: ActionId::new(), status: ActionStatus::Passed,
            summary: "Retained successful result".into(), output,
            evidence_sha256: Some(Sha256Digest::hash(b"original raw evidence")) }
    }

    #[test]
    fn summary_outcome_preserves_every_file_line_without_duplicate_bodies() {
        for (raw, numbered) in [("α\r\n\r\nlast", "200: α\n201: \n202: last\n"), ("", "")] {
            let original = observation(json!({"path":"x.rs","start_line":200,"end_line":202,
                "text":raw,"numbered_text":numbered,"sha256":"source hash"}));
            let projected = project("file.read", &original);
            assert!(projected.output.get("text").is_none());
            assert_eq!(projected.output["numbered_text"], numbered);
            assert_eq!(projected.output["sha256"], original.output["sha256"]);
            assert_eq!(projected.evidence_sha256, original.evidence_sha256);
            assert_eq!(original.output["text"], raw);
        }
        let partial = observation(json!({"start_line":1,"text":"a\nb\n","numbered_text":"1: a\n"}));
        assert_eq!(project("file.read", &partial), partial);
        let mut failed = partial.clone(); failed.status = ActionStatus::Failed;
        assert_eq!(project("file.read", &failed), failed);
        assert_eq!(project("process.run", &partial), partial);
        let functions = observation(json!({"mode":"function","functions":[
            {"start_line":12,"text":"fn f() {}\n","numbered_text":"12: fn f() {}\n"}]}));
        let projected = project("file.read", &functions);
        assert!(projected.output["functions"][0].get("text").is_none());
        assert_eq!(projected.output["functions"][0]["numbered_text"], functions.output["functions"][0]["numbered_text"]);
    }

    #[test]
    fn summary_outcome_map_uses_existing_source_bound_coverage_view() {
        let original = observation(json!({"files":["x.rs"],"symbols":(0..200).collect::<Vec<_>>(),
            "references":(0..100).collect::<Vec<_>>() }));
        let projected = project("project.map", &original);
        assert_eq!(projected, model_project_map_history_observation(&original));
        assert_eq!(projected.output["files"], original.output["files"]);
        assert_eq!(projected.output["history_coverage"]["symbols"]["history_omitted_count"], 184);
        assert_eq!(projected.output["history_coverage"]["references"]["history_omitted_count"], 84);
        let mut unretained = original.clone(); unretained.evidence_sha256 = None;
        assert_eq!(project("project.map", &unretained), unretained);
    }

    #[test]
    #[ignore = "Explicit retained overflow outputs, projection only; no inference or actions"]
    fn retained_summary_overflow_outputs_keep_source_and_reduce_suffix() {
        let config: Value = serde_json::from_slice(&std::fs::read(std::env::var("LOCAL_AI_SUMMARY_OUTCOME_FIXTURE").unwrap()).unwrap()).unwrap();
        let evidence = crate::platform::EvidenceStore::open(config["evidence_root"].as_str().unwrap()).unwrap();
        let mut results = Vec::new();
        for case in config["cases"].as_array().unwrap() {
            let digest: Sha256Digest = serde_json::from_value(case["output_sha256"].clone()).unwrap();
            let output: Value = crate::platform::read_evidence_json(&evidence, digest).unwrap();
            let mut original = observation(output.clone()); original.evidence_sha256 = Some(digest);
            let projected = project(case["tool"].as_str().unwrap(), &original);
            let before = serde_json::to_vec(&original).unwrap().len();
            let after = serde_json::to_vec(&projected).unwrap().len();
            assert!(after < before);
            assert_eq!(crate::platform::read_evidence_json::<Value>(&evidence, digest).unwrap(), output);
            if case["tool"] == "file.read" {
                assert!(projected.output.get("text").is_none());
                assert_eq!(projected.output["numbered_text"], original.output["numbered_text"]);
                assert_eq!(projected.output["end_line"], original.output["end_line"]);
                assert!(projected.output.get("preview_text").is_none());
            } else {
                assert_eq!(projected.output["files"], original.output["files"]);
                assert_eq!(projected.output["full_map_evidence_sha256"], case["output_sha256"]);
            }
            results.push(json!({"tool":case["tool"],"original_bytes":before,"model_view_bytes":after,
                "raw_output_sha256":digest,"raw_evidence_unchanged":true,"file_lines_clipped":false}));
        }
        std::fs::write(config["result_path"].as_str().unwrap(), serde_json::to_vec_pretty(&results).unwrap()).unwrap();
    }
}
