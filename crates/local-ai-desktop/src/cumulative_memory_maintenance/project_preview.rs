use super::bounded_semantic_preview;
use serde_json::{Value, json};

const MAX_PROJECT_PREVIEW_BYTES: usize = 4000;

/// Preserve every ranked source reference through compaction, including late candidates.
pub(super) fn bounded_source_candidates(output:&Value)->Option<(String,bool)> {
    let candidates=output.get("source_candidates").or_else(||
        (output["operation"]=="search_sources").then(||&output["candidates"]))?.as_array()?;
    for maximum in [120,60,0] {
        let items=candidates.iter().map(|candidate| {
            let mut item=candidate.clone();
            if let Some(text)=item["preview"].as_str() {
                item["preview"]=json!(bounded_semantic_preview(text,maximum));
            }
            item
        }).collect::<Vec<_>>();
        let exact=output["results"].as_array().into_iter().flatten().take(8)
            .map(|hit|json!({"path":hit["path"],"start_line":hit["start_line"],"end_line":hit["end_line"]})).collect::<Vec<_>>();
        let view=json!({"source_candidates":items,"existing_result_locations":exact,
            "source_discovery":output["source_discovery"],"source_urls":output["source_urls"],
            "candidate_count":candidates.len(),"candidates_are_unverified_relevance_hints":true,
            "full_result_retained":true});
        if view.to_string().len()<=MAX_PROJECT_PREVIEW_BYTES {return Some((view.to_string(),true));}
    }
    None
}

/// Bound each excerpt inside valid JSON. Clipping across serialized excerpts
/// can erase a required middle source while retaining an unrelated tail.
pub(super) fn bounded_project_context_output(output: &Value) -> Option<(String, bool)> {
    // project.explore returns the same excerpt contract inside its context envelope.
    let output = output.get("context").unwrap_or(output);
    let excerpts = output.get("excerpts")?.as_array()?;
    let query = output.get("query")?.as_str()?;
    let query_incomplete = query.len() > 256;
    let upstream_omitted = output.get("omitted")?.as_array()?.len();
    let mut view = json!({
        "schema":"local-ai.project-context-semantic-preview.v1",
        "query":bounded_semantic_preview(query,256),
        "query_is_incomplete":query_incomplete,
        "returned_excerpt_count":excerpts.len(),
        "displayed_excerpt_count":0,
        "omitted_excerpt_count":excerpts.len(),
        "upstream_omitted_count":upstream_omitted,
        "excerpts":[],
    });
    let mut order = (0..excerpts.len()).collect::<Vec<_>>();
    // Keep required sources first, preserving their original rank within each
    // group. No semantic interpretation or task-specific selection is added.
    order.sort_by_key(|index| !excerpts[*index]["required"].as_bool().unwrap_or(false));
    let mut incomplete = query_incomplete || upstream_omitted != 0;
    for index in order {
        let excerpt = &excerpts[index];
        let required = excerpt.get("required")?.as_bool()?;
        let content = excerpt.get("content")?.as_str()?;
        excerpt.get("path")?.as_str()?;
        excerpt.get("start_line")?.as_u64()?;
        excerpt.get("end_line")?.as_u64()?;
        let limit = if required { 1024 } else { 384 };
        let Some(truncated) = append_bounded_excerpt(&mut view, excerpt, content, limit) else {
            break;
        };
        incomplete |= truncated;
    }
    let displayed = view["excerpts"].as_array()?.len();
    view["displayed_excerpt_count"] = json!(displayed);
    view["omitted_excerpt_count"] = json!(excerpts.len() - displayed);
    Some((view.to_string(), incomplete || displayed < excerpts.len()))
}

fn append_bounded_excerpt(
    view: &mut Value,
    excerpt: &Value,
    content: &str,
    mut limit: usize,
) -> Option<bool> {
    loop {
        let preview = if limit == 0 {
            String::new()
        } else {
            bounded_semantic_preview(content, limit)
        };
        let truncated = preview != content;
        let item = json!({
            "path":excerpt["path"], "start_line":excerpt["start_line"],
            "end_line":excerpt["end_line"], "required":excerpt["required"],
            "content_preview":preview, "content_is_incomplete":truncated,
        });
        view["excerpts"].as_array_mut()?.push(item);
        let displayed = view["excerpts"].as_array()?.len();
        view["displayed_excerpt_count"] = json!(displayed);
        let returned = view["returned_excerpt_count"].as_u64()?;
        view["omitted_excerpt_count"] = json!(returned - u64::try_from(displayed).ok()?);
        if view.to_string().len() <= MAX_PROJECT_PREVIEW_BYTES {
            return Some(truncated);
        }
        view["excerpts"].as_array_mut()?.pop();
        if limit == 0 {
            return None;
        }
        limit /= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::{MAX_PROJECT_PREVIEW_BYTES, bounded_project_context_output};
    use local_ai_core::{BranchId, ConversationId};
    use local_ai_memory::MessageRole;
    use serde_json::Value;

    #[test]
    fn candidate_preview_keeps_every_reference_without_promoting_evidence() {
        let output=json!({"results":[{"path":"exact.rs","passage":"x".repeat(9000)}],
            "source_candidates":(0..8).map(|i|json!({"reference":format!("file-{i}.rs"),
                "preview":"evidence data ".repeat(500),"start_line":1,"end_line":10})).collect::<Vec<_>>(),
            "source_discovery":{"mode":"hybrid"}});
        let (text,partial)=super::bounded_source_candidates(&output).unwrap();
        let value:Value=serde_json::from_str(&text).unwrap();
        assert!(partial);assert_eq!(value["source_candidates"].as_array().unwrap().len(),8);
        assert_eq!(value["source_candidates"][7]["reference"],"file-7.rs");
        assert_eq!(value["candidates_are_unverified_relevance_hints"],true);
    }

    fn source_message(tool: &str, output: &serde_json::Value) -> MessageRecord {
        let content = json!({
            "kind":"model_action_outcome", "tool_name":tool,
            "observation":{"status":"passed", "summary":"completed",
                "output_json":output.to_string(), "output_truncated":false},
        })
        .to_string();
        MessageRecord {
            seq: 1,
            message_id: MessageId::new(),
            conversation_id: ConversationId::new(),
            branch_id: BranchId::new(),
            role: MessageRole::Tool,
            integrity_sha256: Sha256Digest::hash(content.as_bytes()),
            content,
            occurred_at_ms: 1,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        }
    }

    fn assert_required_preview(output: &serde_json::Value, path: &str) {
        assert_required_tool_preview("project.context", output, path);
    }

    fn assert_required_tool_preview(tool: &str, output: &serde_json::Value, path: &str) {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let message = source_message(tool, output);
        let before = message.content.clone();
        let projected = semantic_message_projection(&evidence, 0, &message).unwrap();
        let text = projected["information"]["relevant_output"]
            .as_str()
            .unwrap();
        let view: serde_json::Value = serde_json::from_str(text)
            .expect("a bounded structured tool preview must remain valid JSON");
        let original = output.get("context").unwrap_or(output)["excerpts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|excerpt| excerpt["path"] == path)
            .unwrap();
        let required = view["excerpts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|excerpt| excerpt["path"] == path)
            .expect("required middle excerpt retained with its source boundaries");
        assert_eq!(required["content_preview"], original["content"]);
        assert_eq!(required["start_line"], original["start_line"]);
        assert_eq!(required["end_line"], original["end_line"]);
        assert_eq!(required["content_is_incomplete"], false);
        assert!(text.len() <= 4000);
        assert_eq!(projected["information"]["preview_is_incomplete"], true);
        assert_eq!(message.content, before, "retained source message unchanged");
    }

    #[test]
    fn structured_explore_compactor_preview_preserves_required_middle_source() {
        let output = json!({"context":{"query":"inspect source capacity", "excerpts":[
            {"path":"TASK.md", "required":true, "start_line":1, "end_line":50,
                "content":"owner task line\n".repeat(300)},
            {"path":"fixtures/failure.json", "required":true, "start_line":1,
                "end_line":2, "content":"{\"cause\":\"inspected capacity omitted\"}"},
            {"path":"src/unrelated.rs", "required":false, "start_line":1000,
                "end_line":1080, "content":"unrelated capacity logic\n".repeat(300)},
        ], "omitted":[]}, "explorer_version":"adaptive-graph-novelty-explorer-v1"});
        assert_required_tool_preview("project.explore", &output, "fixtures/failure.json");
    }

    #[test]
    #[ignore = "requires retained native project.explore output; no new inference"]
    fn retained_project_explore_compactor_preview_preserves_structured_sources() {
        let path = std::env::var_os("LOCAL_AI_RETAINED_PROJECT_EXPLORE_PREVIEW_CONFIG")
            .expect("retained native project.explore fixture");
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let digest =
            serde_json::from_value(config["project_explore_output_sha256"].clone()).unwrap();
        let output: serde_json::Value = read_evidence_json(&evidence, digest).unwrap();
        let message = source_message("project.explore", &output);
        let original_message = message.clone();
        let projected = semantic_message_projection(&evidence, 0, &message).unwrap();
        let text = projected["information"]["relevant_output"]
            .as_str()
            .unwrap();
        let view: Value = serde_json::from_str(text).expect("structured native explore preview");
        let context = &output["context"];
        let originals = context["excerpts"].as_array().unwrap();
        let displayed = view["excerpts"].as_array().unwrap();
        assert!(text.len() <= MAX_PROJECT_PREVIEW_BYTES);
        assert_eq!(view["returned_excerpt_count"], originals.len());
        assert_eq!(view["displayed_excerpt_count"], displayed.len());
        assert_eq!(
            view["omitted_excerpt_count"],
            originals.len() - displayed.len()
        );
        assert_eq!(projected["information"]["preview_is_incomplete"], true);
        assert_eq!(displayed[0]["required"], true);
        for item in displayed {
            let original = originals
                .iter()
                .find(|original| original["path"] == item["path"])
                .unwrap();
            assert_eq!(item["start_line"], original["start_line"]);
            assert_eq!(item["end_line"], original["end_line"]);
            assert_eq!(
                item["content_is_incomplete"],
                item["content_preview"] != original["content"]
            );
        }
        assert_eq!(
            message, original_message,
            "retained native message unchanged"
        );
        evidence.verify(digest).unwrap();
    }

    #[test]
    fn structured_compactor_preview_preserves_required_middle_source() {
        let output = json!({"query":"inspect source capacity", "excerpts":[
            {"path":"TASK.md", "required":true, "start_line":1, "end_line":50,
                "content":"owner task line\n".repeat(300)},
            {"path":"fixtures/failure.json", "required":true, "start_line":1,
                "end_line":2, "content":"{\"cause\":\"inspected capacity omitted\"}"},
            {"path":"src/implementation.rs", "required":false, "start_line":100,
                "end_line":180, "content":"source body\n".repeat(300)},
            {"path":"src/unrelated.rs", "required":false, "start_line":1000,
                "end_line":1080, "content":"unrelated capacity logic\n".repeat(300)},
        ], "omitted":[]});
        assert_required_preview(&output, "fixtures/failure.json");
    }

    #[test]
    fn structured_preview_bounds_escaped_unicode_and_reports_omitted_sources() {
        let output = json!({"query":"query", "excerpts":(0..40).map(|index| {
            json!({"path":format!("src/source-{index}.rs"), "start_line":1,
                "end_line":80, "required":index==20,
                "content":"\0界\n\\\"".repeat(2000)})
        }).collect::<Vec<_>>(), "omitted":[{"path":"upstream.rs"}]});
        let (text, incomplete) = bounded_project_context_output(&output).unwrap();
        let view: Value = serde_json::from_str(&text).unwrap();
        assert!(text.len() <= MAX_PROJECT_PREVIEW_BYTES);
        assert!(incomplete);
        assert_eq!(view["excerpts"][0]["path"], "src/source-20.rs");
        assert_eq!(view["excerpts"][0]["required"], true);
        assert_eq!(view["upstream_omitted_count"], 1);
        let displayed = view["excerpts"].as_array().unwrap().len();
        assert_eq!(view["displayed_excerpt_count"], displayed);
        assert_eq!(view["omitted_excerpt_count"], 40 - displayed);
        assert!(displayed < 40);
        assert!(
            view["excerpts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|excerpt| { excerpt["content_is_incomplete"] == true })
        );
    }

    #[test]
    #[ignore = "requires the retained live project-context output; no new inference"]
    fn retained_project_context_compactor_preview_preserves_required_fixture() {
        let path = std::env::var_os("LOCAL_AI_RETAINED_PROJECT_CONTEXT_PREVIEW_CONFIG")
            .expect("retained native project-context fixture");
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let digest =
            serde_json::from_value(config["project_context_output_sha256"].clone()).unwrap();
        let output: serde_json::Value = read_evidence_json(&evidence, digest).unwrap();
        assert_required_preview(&output, "fixtures/retained_failure.json");
    }
}
