//! Compatibility presentation over verified native receipts and live observations.
//! Reads never create a worker or execute a model/tool.
use super::GeneratedFileDownload;
use super::*;
use local_ai_core::Sha256Digest;
type Reply = (u16, Value);
fn fail(code: u16, text: &str) -> Reply {
    (code, json!({"error":text}))
}
#[derive(Debug, PartialEq)]
enum Address<'a> {
    Detail(&'a str, u64),
    Stream(&'a str, u64, &'a str),
    Live(&'a str, bool),
}
fn identity(id: &str) -> bool {
    !id.is_empty()
        && !matches!(id, "." | "..")
        && id.len() <= 192
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
fn address(route: &str) -> Option<Result<Address<'_>, Reply>> {
    let (path, query) = route.split_once('?').unwrap_or((route, ""));
    let tail = path.strip_prefix("/api/chat/")?;
    let p = tail.split('/').collect::<Vec<_>>();
    if !p
        .get(1)
        .is_some_and(|part| matches!(*part, "live" | "activity"))
    {
        return None;
    }
    Some((|| {
        if !identity(p[0]) {
            return Err(fail(400, "Invalid chat identity"));
        }
        if p[1] == "live" {
            if p.len() != 2 {
                return Err(fail(400, "Invalid live route"));
            }
            let debug = match query {
                "" | "debug_thinking=0" => false,
                "debug_thinking=1" => true,
                _ => return Err(fail(400, "Invalid live query")),
            };
            return Ok(Address::Live(p[0], debug));
        }
        if !query.is_empty() || !(p.len() == 3 || p.len() == 4) {
            return Err(fail(400, "Invalid receipt route"));
        }
        let ordinal = p[2]
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0 && v.to_string() == p[2])
            .ok_or_else(|| fail(400, "Invalid receipt ordinal"))?;
        if p.len() == 3 {
            Ok(Address::Detail(p[0], ordinal))
        } else if matches!(p[3], "stdout" | "stderr" | "browser-capture" | "image") {
            Ok(Address::Stream(p[0], ordinal, p[3]))
        } else {
            Err(fail(400, "Unknown retained stream"))
        }
    })())
}
pub(in crate::service) fn activity_stream_address(route: &str) -> bool {
    matches!(address(route), Some(Ok(Address::Stream(..))))
}
impl OwnerApi {
    pub(in crate::service) fn live_or_receipt(&self, method: &str, route: &str) -> Option<Reply> {
        let parsed = address(route)?;
        Some((|| {
            if method != "GET" {
                return fail(405, "Use GET for receipt and live observations");
            }
            let parsed = match parsed {
                Ok(value) => value,
                Err(error) => return error,
            };
            match parsed {
                Address::Detail(id, ordinal) => {
                    let activity = match self.verified_chat_activity(id) {
                        Ok(Some(a)) => a,
                        Ok(None) => return fail(404, "No retained activity"),
                        Err(e) => return e,
                    };
                    match activity.detail(ordinal) {
                        Ok(mut detail) => {
                            detail["ordinal"] = json!(ordinal);
                            match activity.browser_snapshot(ordinal) {
                                Ok(Some(browser)) => detail["browser"] = browser,
                                Ok(None) => {},
                                Err(_) => detail["browser_error"] = json!("Retained browser observation could not be verified"),
                            }
                            (200, detail)
                        }
                        Err(_) => fail(422, "Retained receipt could not be verified"),
                    }
                }
                Address::Live(id, debug) => self.native_live_snapshot(id, debug),
                Address::Stream(..) => fail(405, "Retained stream requires binary download"),
            }
        })())
    }
    fn native_live_snapshot(&self, id: &str, debug: bool) -> Reply {
        let (chat, core) = match self.selected_chat(id) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut sample = json!({"id":chat.id,"conversation_id":chat.conversation_id,"native_desktop":true,"active":false,"phase":"unavailable","generating":false,"window":chat.model.as_ref().map(|m|m.context_tokens),"reserve":null,"compaction_trigger":null,"current":null,"last":null,"reply":null,"work":[],"compaction":null,"saved_compaction":null,"debug_thinking":null,"settled_message_id":null,"observed_at_ms":crate::native_activity::observed_now_ms(),"live_process_output_available":false});
        #[cfg(any(
            windows,
            all(target_os = "linux", feature = "native-attached-inference")
        ))]
        {
            if self.refresh_worker_projection(id).is_err() {
                sample["observer_error"] = json!("Native worker observation unavailable");
                return (200, sample);
            }
            self.apply_worker_projection(&chat, &mut sample);
            if let Ok(goal) = self.goal_projection(&chat, &core) {
                if let Some(fields) = goal.as_object() {
                    for (k, v) in fields {
                        sample[k] = v.clone();
                    }
                }
            }
            self.apply_goal_timing(&chat, &core, &mut sample);
        }
        let activity = match self.verified_chat_activity(id) {
            Ok(Some(a)) => a,
            Ok(None) => return (200, sample),
            Err(_) => {
                sample["observer_error"] = json!("Native activity observation unavailable");
                return (200, sample);
            }
        };
        let phase = activity.phase();
        sample["activity_phase"] = json!(phase);
        if sample["active"] == true {
            if let Some(frame) = phase.as_ref().filter(|p| p.activity == "tool") {
                if let Some(tool) = &frame.tool {
                    sample["active_tool"] = json!(tool);
                    sample["work"] = json!([{"id":format!("phase:{}:{}",chat.conversation_id,frame.observed_at_ms),"tool":tool,"text":"","state":"Running · live output unavailable","truncated":false,"provisional":false,"observed_at_ms":frame.observed_at_ms}]);
                }
            }
        }
        if phase.as_ref().is_some_and(|p| p.activity == "compaction") && sample["active"] == true {
            sample["compaction"] = json!({"state":"Compacting context","observed_at_ms":phase.as_ref().unwrap().observed_at_ms});
        }
        match activity.last_saved_compaction() {
            Ok(saved) => sample["saved_compaction"] = saved,
            Err(_) => {
                sample["compaction_observer_error"] =
                    json!("Saved compaction observation unavailable; retained evidence preserved")
            }
        };
        #[cfg(windows)]
        match activity.live_process_work() {
            Ok(work) => {
                if !work.is_empty() {
                    sample["live_process_output_available"] = json!(true);
                    sample["process_unsettled"] = json!(true);
                    sample["work"] = json!(work);
                }
            }
            Err(_) => {
                sample["process_observer_error"] =
                    json!("Owned process output could not be verified")
            }
        }
        let binding = match activity.model_observation_binding() {
            Ok(Some(b)) => b,
            Ok(None) => return (200, sample),
            Err(_) => {
                sample["observer_error"] = json!("Bound model stream could not be verified");
                return (200, sample);
            }
        };
        let selected = match activity.model_selected_profile(&binding) {
            Ok(v) => v,
            Err(_) => return (200, sample),
        };
        if !chat.model.as_ref().is_some_and(|m| {
            selected["id"] == m.profile_id
                && serde_json::to_value(m.manifest_sha256).ok()
                    == Some(selected["manifest_sha256"].clone())
                && m.context_tokens == binding.profile.context_size
        }) {
            sample["observer_error"] = json!("Stream profile differs from the saved chat");
            return (200, sample);
        }
        let frame = {
            let Ok(mut cursors) = self.live_cursors.lock() else {
                return fail(503, "Live observer cache unavailable");
            };
            if !cursors.contains_key(id) && cursors.len() >= 8 {
                if let Some(old) = cursors
                    .iter()
                    .min_by_key(|(_, c)| c.touched)
                    .map(|(id, _)| id.clone())
                {
                    cursors.remove(&old);
                }
            }
            if !cursors.contains_key(id) {
                match crate::native_activity::NativeLiveCursor::new(&binding) {
                    Ok(c) => {
                        cursors.insert(id.into(), c);
                    }
                    Err(_) => return fail(503, "Live observer unavailable"),
                }
            }
            cursors.get_mut(id).unwrap().poll(&binding)
        };
        let frame = match frame {
            Ok(v) => v,
            Err(_) => {
                sample["observer_error"] = json!("Live stream read is incomplete or unavailable");
                return (200, sample);
            }
        };
        sample["stream_generation"] = frame["generation"].clone();
        sample["stream_observed_at_ms"] = frame["observed_ms"].clone();
        sample["stream_caught_up"] = frame["caught_up"].clone();
        sample["last"] = frame["last"].clone();
        if sample["last"].is_object() {
            sample["last"]["source"] = json!("last");
        }
        if !frame["error"].is_null() {
            sample["observer_error"] = frame["error"].clone();
        }
        let mut attachment_current = false;
        #[cfg(any(
            windows,
            all(target_os = "linux", feature = "native-attached-inference")
        ))]
        if let Some(handle) = self
            .chat_ingress()
            .and_then(|i| i.coordinator.handle(&chat).ok().flatten())
        {
            attachment_current = live_attachment_is_current(
                handle.model_observation_identity(),
                binding.identity().ok(),
                sample["native_worker"]["phase"].as_str().unwrap_or(""),
            );
        }
        sample["stream_current_attachment"] = json!(attachment_current);
        let active = attachment_current
            && sample["active"] == true
            && frame["ended"] == false
            && frame["caught_up"] == true
            && !frame["request_id"].is_null()
            && frame["error"].is_null();
        sample["generating"] = json!(active);
        let state = &frame["state"];
        let mut settled = None;
        if attachment_current && frame["ended"] == true && sample["active"] == true {
            if let (Some(core_binding), Ok(request)) = (
                chat.core_binding.as_ref(),
                serde_json::from_value::<local_ai_core::MessageId>(frame["request_id"].clone()),
            ) {
                if let Ok(evidence) = local_ai_store::EvidenceStore::open_existing(
                    core.join("evidence"),
                    64 * 1024 * 1024,
                ) {
                    if let Ok(history) = crate::native_chat_history::NativeChatHistory::open(
                        &core,
                        core_binding,
                        &evidence,
                    ) {
                        settled = history.settled_message_for_request(request).ok().flatten();
                    }
                }
            }
        }
        sample["settled_message_id"] = json!(settled);
        if attachment_current
            && !active
            && sample["active"] == true
            && frame["ended"] == true
            && settled.is_none()
            && frame["error"].is_null()
        {
            if let Some(text) = state["content"].as_str().filter(|v| !v.is_empty()) {
                sample["reply"] = json!({"id":format!("{}:{}",frame["generation"].as_str().unwrap_or(""),frame["request_id"].as_str().unwrap_or("")),"text":preview(public_partial_answer(text),65536),"created_ms":frame["started_ms"],"awaiting_verified_settlement":true});
            }
        }
        if active {
            sample["current"] = state["counters"].clone();
            if sample["current"].is_object() {
                sample["current"]["source"] = json!("live");
            }
            let request = frame["request_id"].as_str().unwrap_or("");
            let prefix = format!("{}:{request}", frame["generation"].as_str().unwrap_or(""));
            if let Some(text) = state["content"].as_str().filter(|v| !v.is_empty()) {
                sample["reply"] = json!({"id":prefix,"text":preview(public_partial_answer(text),65536),"created_ms":frame["started_ms"]});
            }
            if debug {
                if let Some(text) = state["reasoning"].as_str().filter(|v| !v.is_empty()) {
                    sample["debug_thinking"] = json!({"id":prefix,"text":preview(text,12000),"truncated":text.len()>12000});
                }
            }
            let mut work = Vec::new();
            for tool in state["tools"].as_array().into_iter().flatten() {
                let name = tool["name"].as_str().unwrap_or("");
                if !known_preview_tool(name)
                    || name.contains("credential")
                    || name.contains("secret")
                    || name.contains("vault")
                {
                    continue;
                }
                let args = tool["arguments"].as_str().unwrap_or("");
                let operation = preview_file_operation(args);
                let sanitized = crate::native_activity::safe_live_arguments(args);
                let label = if name == "file" {
                    operation
                        .as_deref()
                        .map(|op| format!("file.{op}"))
                        .unwrap_or_else(|| name.into())
                } else {
                    name.into()
                };
                work.push(json!({"id":format!("{prefix}:{}",tool["index"]),"tool":label,"model_tool":name,"text":preview(&sanitized,16000),"truncated":sanitized.len()>16000,"sanitized":true,"state":"Generating arguments · execution not started","provisional":true}));
            }
            if !work.is_empty() {
                if let Some(process) = sample["work"]
                    .as_array()
                    .filter(|_| sample["process_unsettled"] == true)
                {
                    work.extend(process.iter().cloned());
                }
                sample["work"] = json!(work);
            }
        }
        (200, sample)
    }
    pub(in crate::service) fn activity_stream_download(
        &self,
        route: &str,
    ) -> Result<GeneratedFileDownload, Reply> {
        let Some(Ok(Address::Stream(id, ordinal, name))) = address(route) else {
            return Err(fail(404, "Unknown retained stream"));
        };
        let activity = self
            .verified_chat_activity(id)?
            .ok_or_else(|| fail(404, "No retained activity"))?;
        let (bytes,extension) = if name == "image" {
            activity.recorded_chat_capture(ordinal)
        } else if name == "browser-capture" {
            activity.recorded_browser_capture(ordinal).map(|bytes|(bytes,"png"))
        } else {
            activity.recorded_stream(ordinal, name).map(|bytes|(bytes,"log"))
        }.map_err(|_| fail(422, "Retained media could not be verified"))?;
        Ok(GeneratedFileDownload {
            sha256: Sha256Digest::hash(&bytes),
            bytes,
            name: format!("{ordinal}-{name}.{extension}"),
        })
    }
}
fn live_attachment_is_current(
    current: Option<Sha256Digest>,
    pointer: Option<Sha256Digest>,
    phase: &str,
) -> bool {
    current.is_some() && current == pointer && phase == "working"
}
// Provisional content is not the verified final public transcript. Native
// templates can temporarily emit private protocol text in content deltas.
fn public_partial_answer(text: &str) -> &str {
    const MARKERS: [&str; 3] = ["<think", "<tool_call", "<|"];
    for (at, _) in text.match_indices('<') {
        let tail = &text[at..];
        if MARKERS.iter().any(|marker| {
            tail.get(..marker.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(marker))
        }) {
            return &text[..at];
        }
    }
    if let Some(at) = text.rfind('<') {
        let tail = &text[at..];
        if tail.len() <= 12
            && !tail.contains('>')
            && MARKERS
                .iter()
                .any(|marker| marker.starts_with(&tail.to_ascii_lowercase()))
        {
            return &text[..at];
        }
    }
    text
}
// Read only a fully decoded operation string from the bounded JSON prefix.
// The remaining arguments can be incomplete; this labels a provisional preview,
// never validates or executes a tool proposal.
fn preview_file_operation(text: &str) -> Option<String> {
    struct Operation<'a>(&'a mut Option<String>);
    impl<'de> serde::de::Visitor<'de> for Operation<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("tool argument object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                if key == "operation" {
                    *self.0 = Some(map.next_value::<String>()?);
                    return Ok(());
                }
                map.next_value::<serde::de::IgnoredAny>()?;
            }
            Ok(())
        }
    }
    let mut end = text.len().min(8192);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut result = None;
    let mut parser = serde_json::Deserializer::from_str(&text[..end]);
    let _ = serde::Deserializer::deserialize_map(&mut parser, Operation(&mut result));
    result.filter(|v| matches!(v.as_str(), "write" | "patch" | "read" | "list" | "search"))
}
fn known_preview_tool(name: &str) -> bool {
    [
        "file",
        "process",
        "terminal",
        "research",
        "project",
        "skill",
        "memory",
        "goal",
        "catalog",
        "communication",
        "document",
        "browser",
        "desktop",
        "artifact",
        "archive",
        "image",
        "media",
        "workspace",
        "checklist",
    ]
    .iter()
    .any(|family| {
        name == *family
            || name
                .strip_prefix(family)
                .is_some_and(|suffix| suffix.starts_with('.'))
    })
}
fn preview(text: &str, limit: usize) -> &str {
    let mut start = text.len().saturating_sub(limit);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unfinished_old_stream_never_projects_for_preparing_recovering_or_new_worker() {
        let old = Sha256Digest::hash(b"old-attachment");
        let fresh = Sha256Digest::hash(b"fresh-attachment");
        for phase in ["preparing", "recovering", "stopped", "waiting_owner"] {
            assert!(!live_attachment_is_current(Some(old), Some(old), phase));
        }
        assert!(!live_attachment_is_current(None, Some(old), "working"));
        assert!(!live_attachment_is_current(
            Some(fresh),
            Some(old),
            "working"
        ));
        assert!(live_attachment_is_current(
            Some(fresh),
            Some(fresh),
            "working"
        ));
    }
    #[test]
    fn provisional_public_text_hides_private_markers_and_split_prefixes_only() {
        for text in [
            "answer <thi",
            "answer <think>private",
            "answer <THINK>private</think>public",
            "answer <tool_call>private",
            "answer <TOOL_CA",
            "answer <|im_start|>analysis",
        ] {
            assert_eq!(public_partial_answer(text), "answer ", "{text}");
        }
        for text in ["plain <3", "x < 2", "plain <unknown", "café 🌟"] {
            assert_eq!(public_partial_answer(text), text);
        }
        let before = "public <thi";
        let after = format!("{before}nk>private");
        assert_eq!(public_partial_answer(before), "public ");
        assert_eq!(public_partial_answer(&after), "public ");
    }
    #[test]
    fn merged_file_operation_is_labeled_from_decoded_prefix_without_claiming_execution() {
        assert_eq!(
            preview_file_operation(r#"{"operation":"write","writes":[{"path":"a""#).as_deref(),
            Some("write")
        );
        assert_eq!(
            preview_file_operation(r#"{"operation":"patch","original":"before","updated":"af"#)
                .as_deref(),
            Some("patch")
        );
        assert!(preview_file_operation(r#"{"operation":"wri"#).is_none());
        assert!(preview_file_operation(r#"{"operation":"remove-everything"}"#).is_none());
    }
    #[test]
    fn routes_are_exact_and_never_interpret_identity_as_path() {
        assert_eq!(
            address("/api/chat/C1/activity/1"),
            Some(Ok(Address::Detail("C1", 1)))
        );
        assert!(activity_stream_address("/api/chat/C1/activity/1/stdout"));
        assert!(activity_stream_address("/api/chat/C1/activity/1/browser-capture"));
        assert!(activity_stream_address("/api/chat/C1/activity/1/image"));
        for route in [
            "/api/chat/../activity/1",
            "/api/chat/x/activity/01",
            "/api/chat/x/activity/0",
            "/api/chat/x/activity/1/../../token",
            "/api/chat/x/activity/1/browser-capture?sha256=forged",
            "/api/chat/x/activity/1/browser-capture/foreign",
            "/api/chat/x/live?debug_thinking=1&debug_thinking=0",
            "/api/chat/x%2fy/live",
        ] {
            assert!(matches!(address(route), Some(Err(_))), "{route}");
        }
    }

    #[test]
    #[ignore = "Explicit copied native browser receipt fixture, metadata/read-only API only; no browser or inference"]
    fn actual_browser_capture_native_route_scopes_chat_and_preserves_history() {
        use crate::owner_ui_registry::{NewChat,OwnerUiRegistry,SelectTarget};
        use crate::native_activity::{ActivityScope,NativeActivityStore};
        use local_ai_store::EvidenceStore;
        let config:Value=serde_json::from_slice(&std::fs::read(std::env::var("LOCAL_AI_BROWSER_CAPTURE_FIXTURE").unwrap()).unwrap()).unwrap();
        let root=std::path::PathBuf::from(config["root"].as_str().unwrap()).canonicalize().unwrap();
        let platform=std::path::PathBuf::from(config["platform"].as_str().unwrap()).canonicalize().unwrap();
        let scope:ActivityScope=serde_json::from_value(config["scope"].clone()).unwrap();
        let evidence=EvidenceStore::open_existing(root.join("core/evidence"),32*1024*1024).unwrap();
        let activity=std::sync::Arc::new(NativeActivityStore::open_existing(&root,scope.clone(),&evidence).unwrap());
        let temp=tempfile::tempdir().unwrap();
        for name in ["metadata","control","project"] {local_ai_host::private_fs::create_directory(&temp.path().join(name)).unwrap();}
        let mut registry=OwnerUiRegistry::open(&temp.path().join("metadata").canonicalize().unwrap(),&platform,&scope.host_id).unwrap();
        let target=SelectTarget::General(temp.path().join("project").canonicalize().unwrap());
        let chat=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Actual retained capture CPU route proof".into(),host_id:scope.host_id.clone(),agent_id:scope.agent_id.clone(),target:SelectTarget::General(temp.path().join("project").canonicalize().unwrap()),conversation_id:Some(scope.conversation_id),model:None,created_ms:1_800_000_000_000}).unwrap();
        let foreign=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Unrelated empty chat".into(),host_id:scope.host_id.clone(),agent_id:scope.agent_id.clone(),target,conversation_id:None,model:None,created_ms:1_800_000_000_001}).unwrap();
        let api=OwnerApi::new(registry,scope.host_id.clone(),platform,temp.path().join("control").canonicalize().unwrap());
        api.register_activity(&chat.id,activity).unwrap();
        let ordinal=config["ordinal"].as_u64().unwrap();
        let route=format!("/api/chat/{}/activity/{ordinal}/browser-capture",chat.id);
        let capture=api.activity_stream_download(&route).unwrap();
        let chat_image=api.activity_stream_download(&format!("/api/chat/{}/activity/{ordinal}/image",chat.id)).unwrap();
        assert_eq!(capture.sha256,chat_image.sha256);
        assert_eq!(capture.bytes,chat_image.bytes);
        assert_eq!(json!(capture.sha256),config["screenshot_sha256"]);
        let metadata=api.live_or_receipt("GET",&format!("/api/chat/{}/activity/{ordinal}",chat.id)).unwrap();
        assert_eq!(metadata.0,200);assert_eq!(metadata.1["browser"]["live_video"],false);
        assert!(api.activity_stream_download(&format!("/api/chat/{}/activity/{ordinal}/browser-capture",foreign.id)).is_err());
        // Desktop capture permission is intentionally absent. Historical browser
        // evidence remains readable; this endpoint grants no browser operation.
        assert!(api.activity_stream_download(&route).is_ok());
        api.registry.lock().unwrap().delete_chat(&chat.id,chat.revision).unwrap();
        assert_eq!(api.activity_stream_download(&route).err().unwrap().0,404);
        assert!(evidence.object_path(capture.sha256).exists());
        std::fs::write(config["route_output"].as_str().unwrap(),serde_json::to_vec_pretty(&json!({"capture_sha256":capture.sha256,"bytes":capture.bytes.len(),"native_detail":metadata.1,"cross_chat_rejected":true,"deleted_chat_rejected":true,"retained_history_not_deleted":true,"browser_actions":0,"scope":"Actual copied receipt/native OwnerApi integration, not a live GPU/browser test"})).unwrap()).unwrap();
    }
}
