
use serde_json::{Value, json};

pub const MAX_TOOL_PREVIEW_BYTES: usize = 4000;

/// A small result fits intact. For larger results, bound values inside JSON
/// rather than clipping serialized syntax or silently erasing operational IDs.
pub fn bounded_tool_output(output: &Value) -> (String, bool) {
    let complete = output.to_string();
    if complete.len() <= MAX_TOOL_PREVIEW_BYTES {
        return (complete, false);
    }
    for (string_bytes, entries) in [(2048, 8), (1024, 8), (512, 4), (256, 2), (64, 1)] {
        let preview = project(output, 0, string_bytes, entries).to_string();
        if preview.len() <= MAX_TOOL_PREVIEW_BYTES {
            return (preview, true);
        }
    }
    // Even a field name can exceed the budget. Keep the result reloadable
    // without manufacturing a partial object or marking it as complete.
    (
        json!({"preview_omitted":true, "original_bytes":complete.len()}).to_string(),
        true,
    )
}

/// Keep the identity and an exact source prefix of every requested function
/// together. Shrink prefixes before dropping entries; generic object previews
/// can otherwise retain only file metadata and hide the entire function array.
/// This is an explicitly partial overview; the original result feed is intact.
pub fn bounded_function_read_output(output: &Value) -> Option<(String, bool)> {
    if output["mode"] != "function" { return None; }
    let functions = output["functions"].as_array()?;
    if output.to_string().len() <= MAX_TOOL_PREVIEW_BYTES {
        return Some(bounded_tool_output(output));
    }
    for limit in [512_usize, 256, 128, 64, 0] {
        let mut view = ["mode", "path", "sha256", "missing_functions", "ambiguous_functions",
            "search_complete", "search_skipped"].into_iter()
            .filter_map(|key| output.get(key).map(|value| (key.to_owned(), value.clone())))
            .collect::<serde_json::Map<_, _>>();
        view.insert("functions".into(), functions.iter().map(|function| {
            let mut item = ["name", "qualified_name", "path", "sha256", "start_line",
                "end_line", "total_lines", "truncated"].into_iter()
                .filter_map(|key| function.get(key).map(|value| (key.to_owned(), value.clone())))
                .collect::<serde_json::Map<_, _>>();
            for key in ["numbered_text", "text"] {
                if let Some(text) = function[key].as_str() {
                    let mut end = limit.min(text.len());
                    while !text.is_char_boundary(end) { end -= 1; }
                    item.insert(format!("{key}_prefix"), text[..end].into());
                    item.insert("prefix_complete".into(), (end == text.len()).into());
                    break;
                }
            }
            Value::Object(item)
        }).collect::<Vec<_>>().into());
        view.insert("original_function_results_retained_in_raw_feed".into(), true.into());
        let text = Value::Object(view).to_string();
        if text.len() <= MAX_TOOL_PREVIEW_BYTES { return Some((text, true)); }
    }
    None
}

/// Remove only the verified duplicate numbered view from a large native read.
/// Keep one exact code body, range/version metadata, and the same preview budget.
/// Small results and any distinct numbered content keep their original behavior.
pub fn bounded_file_read_output(output: &Value) -> (String, bool) {
    if output.to_string().len() <= MAX_TOOL_PREVIEW_BYTES {
        return bounded_tool_output(output);
    }
    let (Some(text), Some(numbered_text), Some(start_line)) = (
        output["text"].as_str(),
        output["numbered_text"].as_str(),
        output["start_line"].as_u64().filter(|start| *start > 0),
    ) else {
        return bounded_tool_output(output);
    };
    let mut expected = String::new();
    for (index, line) in text.lines().enumerate() {
        let Some(number) = u64::try_from(index)
            .ok()
            .and_then(|offset| start_line.checked_add(offset))
        else {
            return bounded_tool_output(output);
        };
        expected.push_str(&format!("{number}: {line}\n"));
    }
    if expected != numbered_text {
        return bounded_tool_output(output);
    }
    let mut normalized = output.clone();
    normalized.as_object_mut().unwrap().remove("numbered_text");
    if normalized.to_string().len() <= MAX_TOOL_PREVIEW_BYTES {
        return bounded_tool_output(&normalized);
    }
    // Give the code body the remaining budget before falling back to the
    // generic multi-field preview. A fixed 2 KiB string cap can erase the
    // inspected expression even when this 4 KiB result budget has room for it.
    let mut lower = 0;
    let mut upper = text.len().min(MAX_TOOL_PREVIEW_BYTES);
    let mut retained = None;
    while lower <= upper {
        let budget = lower + (upper - lower) / 2;
        normalized["text"] = bounded_semantic_preview(text, budget).into();
        let preview = normalized.to_string();
        if preview.len() <= MAX_TOOL_PREVIEW_BYTES {
            retained = Some(preview);
            lower = budget + 1;
        } else if budget == 0 {
            break;
        } else {
            upper = budget - 1;
        }
    }
    if let Some(preview) = retained {
        (preview, true)
    } else {
        normalized["text"] = text.into();
        bounded_tool_output(&normalized)
    }
}

fn project(value: &Value, depth: usize, string_bytes: usize, entries: usize) -> Value {
    if depth > 6 {
        return json!("[nested detail retained]");
    }
    match value {
        Value::Object(object) => {
            let mut fields = object
                .iter()
                .filter(|(key, _)| {
                    !matches!(
                        key.as_str(),
                        "mutation_ledger" | "inspection_ledger" | "prior_head"
                    )
                })
                .collect::<Vec<_>>();
            // Result meaning must survive ahead of alphabetically earlier
            // sandbox hashes. Raw evidence remains authoritative and reloadable.
            fields.sort_by_key(|(key, _)| (preview_field_priority(key), key.as_str()));
            fields
                .into_iter()
                .take(entries)
                .map(|(key, value)| {
                    (
                        key.clone(),
                        project(value, depth + 1, string_bytes, entries),
                    )
                })
                .collect::<serde_json::Map<_, _>>()
                .into()
        }
        Value::Array(array) => array
            .iter()
            .take(entries)
            .map(|value| project(value, depth + 1, string_bytes, entries))
            .collect::<Vec<_>>()
            .into(),
        Value::String(text) => bounded_semantic_preview(text, string_bytes).into(),
        _ => value.clone(),
    }
}

fn preview_field_priority(key: &str) -> u8 {
    match key {
        "status" | "exit_code" | "exit_signal" | "error" | "error_code" | "span_kind" => 0,
        "stdout" | "stderr" | "text" | "numbered_text" => 1,
        "head_text" | "tail_text" | "program" | "path" => 2,
        "retained_evidence_sha256" | "start_line" | "end_line" | "next_start_line" => 3,
        "total_lines" | "truncated" | "total_bytes" | "working_directory" | "termination" => 4,
        _ => 5,
    }
}

#[must_use]
pub fn bounded_semantic_preview(text: &str, maximum: usize) -> String {
    if text.len() <= maximum {
        return text.into();
    }
    let prefix = bounded_utf8_prefix(text.into(), maximum / 2).0;
    let mut tail = text.len().saturating_sub(maximum / 2);
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!(
        "{prefix}\n[preview truncated; original retained]\n{}",
        &text[tail..]
    )
}

#[must_use]
pub fn bounded_utf8_prefix(mut value: String, maximum: usize) -> (String, bool) {
    let truncated = value.len() > maximum;
    if truncated {
        let mut end = maximum;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
    (value, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_overview_keeps_all_identities_and_source_prefixes_ahead_of_metadata() {
        let functions = (0..8).map(|i| json!({"name":format!("method_{i}"),
            "qualified_name":format!("Module.Store.method_{i}"), "path":"pkg/store.py",
            "sha256":"a".repeat(64), "start_line":i*100+1, "end_line":i*100+80,
            "total_lines":80, "truncated":false,
            "numbered_text":format!("{}: def method_{i}(self, tenant, records):\n{}", i*100+1,"αβγ\n".repeat(2000))})).collect::<Vec<_>>();
        let original = json!({"mode":"function","path":"pkg/store.py","sha256":"a".repeat(64),
            "bytes":90000,"functions":functions,"text":"","matches":[],
            "missing_functions":[],"ambiguous_functions":[],"search_complete":true,"search_skipped":[]});
        let before = original.clone();
        let (text, incomplete) = bounded_function_read_output(&original).unwrap();
        assert!(incomplete); assert!(text.len() <= MAX_TOOL_PREVIEW_BYTES);
        let view: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(view["functions"].as_array().unwrap().len(), 8);
        for (index, function) in view["functions"].as_array().unwrap().iter().enumerate() {
            for key in ["name","qualified_name","path","sha256","start_line","end_line"] {
                assert_eq!(function[key], original["functions"][index][key]);
            }
            let prefix = function["numbered_text_prefix"].as_str().unwrap();
            assert!(prefix.contains(&format!("def method_{index}(self, tenant, records):")));
            assert!(original["functions"][index]["numbered_text"].as_str().unwrap().starts_with(prefix));
            assert_eq!(function["prefix_complete"], false);
        }
        assert_eq!(original, before);
        assert!(bounded_function_read_output(&json!({"mode":"file","text":"small"})).is_none());
        let small = json!({"mode":"function","functions":[]});
        assert_eq!(bounded_function_read_output(&small).unwrap(), (small.to_string(), false));
    }

    #[test]
    fn native_read_preview_keeps_observed_budget_expression_and_metadata() {
        let original: Value =
            serde_json::from_str(include_str!("fixtures/native_file_read_pod_ord8.json")).unwrap();
        let before = original.clone();
        let (text, incomplete) = bounded_file_read_output(&original);
        assert!(incomplete);
        assert!(text.len() <= MAX_TOOL_PREVIEW_BYTES);
        let preview: Value = serde_json::from_str(&text).unwrap();
        assert!(preview["text"].as_str().unwrap().contains(
            "total_bytes.saturating_sub(used).min(MAX_REVISION_WORKING_SET_INSPECTED_BYTES)"
        ));
        for (key, value) in original.as_object().unwrap() {
            if key != "text" && key != "numbered_text" {
                assert_eq!(&preview[key], value, "{key}");
            }
        }
        assert_eq!(original, before);
    }

    #[test]
    fn representative_search_span_label_survives_native_bounded_preview() {
        for fixture in [
            include_str!("fixtures/project_search_ord34_representative.json"),
            include_str!("fixtures/project_search_ord17_representative.json"),
        ] {
            let output: Value = serde_json::from_str(fixture).unwrap();
            assert!(output.to_string().len() > MAX_TOOL_PREVIEW_BYTES);
            let original = output.clone();
            let (text, incomplete) = bounded_tool_output(&output);
            let preview: Value = serde_json::from_str(&text).unwrap();
            let results = preview["results"].as_array().unwrap();
            assert!(!results.is_empty());
            for result in results {
                assert_eq!(
                    result["span_kind"], "representative",
                    "A representative search span must remain distinct from an exact definition"
                );
            }
            assert!(incomplete);
            assert!(text.len() <= MAX_TOOL_PREVIEW_BYTES);
            assert_eq!(output, original);
        }
    }

    #[test]
    fn small_results_preserve_ids_times_hashes_array_tails_and_empty_values() {
        for output in [
            json!({"event_id":"event-9", "resource_id":"gpu-1", "expires_at_ms":123,
                "sha256":"version", "results":(0..20).collect::<Vec<_>>()}),
            json!(null),
            json!([]),
            json!({}),
            json!(""),
        ] {
            let (text, incomplete) = bounded_tool_output(&output);
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), output);
            assert!(!incomplete);
        }
    }

    #[test]
    fn failed_process_preview_preserves_diagnostics_before_sandbox_metadata() {
        let output = json!({
            "bubblewrap_sha256":"a".repeat(64), "elapsed_ms":46590,
            "exit_code":101, "exit_signal":null, "forced_kill":false,
            "isolation_profile_sha256":"b".repeat(64),
            "process_group_kill_delivered":false, "process_group_kill_error":null,
            "program":"cargo", "program_path":"/toolchain/cargo",
            "program_sha256":"c".repeat(64), "sandbox_helper_sha256":"d".repeat(64),
            "stdout":{"head_text":"running 1 test\n".repeat(600),
                "tail_text":"test result: FAILED. 0 passed; 1 failed",
                "retained_evidence_sha256":"stdout-evidence", "truncated":true},
            "stderr":{"head_text":"Compiling dependency\n".repeat(600),
                "tail_text":"error: test failed; exact failure retained",
                "retained_evidence_sha256":"stderr-evidence", "truncated":true},
            "termination":"completed", "working_directory":"/isolated/candidate"
        });
        let (text, incomplete) = bounded_tool_output(&output);
        let preview: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(preview["exit_code"], 101);
        assert_eq!(preview["program"], "cargo");
        assert_eq!(
            preview["stdout"]["tail_text"],
            output["stdout"]["tail_text"]
        );
        assert_eq!(
            preview["stderr"]["tail_text"],
            output["stderr"]["tail_text"]
        );
        assert_eq!(
            preview["stdout"]["retained_evidence_sha256"],
            "stdout-evidence"
        );
        assert_eq!(
            preview["stderr"]["retained_evidence_sha256"],
            "stderr-evidence"
        );
        assert!(incomplete);
        assert!(text.len() <= MAX_TOOL_PREVIEW_BYTES);
    }

    #[test]
    fn large_results_stay_bounded_with_unicode_escaping_deep_and_wide_objects() {
        let mut deep = json!("x".repeat(10_000));
        for _ in 0..10 {
            deep = json!({"child":deep});
        }
        for output in [
            json!({"path":"source.py", "text":"λ\\\"\n".repeat(10_000)}),
            json!({"a":"α".repeat(8000),"b":"β".repeat(8000)}),
            json!((0..1000).map(|n| format!("item-{n}")).collect::<Vec<_>>()),
            json!({"x".repeat(5000):"value"}),
            deep,
        ] {
            let (text, incomplete) = bounded_tool_output(&output);
            serde_json::from_str::<Value>(&text).unwrap();
            assert!(text.len() <= MAX_TOOL_PREVIEW_BYTES);
            assert!(incomplete);
        }
    }
}
