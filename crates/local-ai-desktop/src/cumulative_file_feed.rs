//! Explicit, bounded, version-checked files for the first turn after compaction.
use crate::context_error::ContextError as CumulativePlatformError;
use crate::context_evidence::read_evidence_json;
use local_ai_core::{CompactionId,ContentPart,ModelMessage,ModelRole,Sha256Digest};
use local_ai_memory::{CompiledRoleSeparatedContext,ContextItem,ContextItemClass,MemoryStore,MessageRole,RoleSeparatedContextCompiler,ExactModelMessageTokenCounter,RoleSeparatedContextPackRequest};
use local_ai_project::{LinuxProjectSource,ProjectIndexLimits};
use local_ai_store::EvidenceStore;
use local_ai_tools::ProjectPath;
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::path::{Path,PathBuf};

pub const PREFIX:&str="PLATFORM_NEXT_TURN_FILES_V1\n";
pub const REQUEST_ITEM:&str="next-turn-file-requests";
pub const ROOT_ITEM:&str="private-file-feed-workspace";
pub const TOKEN_LIMIT:u32=2000;

#[derive(Clone,Debug,Deserialize,Eq,PartialEq,Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub functions:Option<Vec<String>>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub start_line:Option<usize>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub end_line:Option<usize>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub expected_sha256:Option<Sha256Digest>,
    /// Platform-owned cursor, never part of the model request schema.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub continuation:Option<crate::cumulative_file_feed_resume::ByteRange>,
}

pub fn request_schema()->Value {
    // Two complete, disjoint object shapes express the same function/range
    // exclusion without `not`, which the vLLM/XGrammar JSON backend rejects.
    // Keep every field constraint; do not relax the native request contract.
    let common=json!({"path":{"type":"string","minLength":1,"maxLength":4096},
        "expected_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}});
    let mut lines=common.clone();
    lines["start_line"]=json!({"type":"integer","minimum":1});
    lines["end_line"]=json!({"type":"integer","minimum":1});
    let mut functions=common;
    functions["functions"]=json!({"type":"array","minItems":1,"maxItems":8,"uniqueItems":true,
        "items":{"type":"string","minLength":1,"maxLength":256}});
    json!({"type":"array","maxItems":8,"items":{"oneOf":[
        {"type":"object","additionalProperties":false,"required":["path"],"properties":lines},
        {"type":"object","additionalProperties":false,"required":["path","functions"],"properties":functions}
    ]}})
}

pub fn proposal_requests(facts:Option<&crate::cumulative_context_facts::PlatformFileFacts>,text:&str)->Value {
    // This function is called through the memory-maintenance sibling adapter;
    // model requests override earlier explicit read-save selections, including [].
    let value:Value=serde_json::from_str(text).unwrap_or(Value::Null);
    if let Some(requests)=value.get("next_turn_files") {return requests.clone()}
    let mut requests=facts.map(|facts|facts.pending_next_turn_files.clone()).unwrap_or_default();
    for (path,fact) in facts.iter().flat_map(|facts|facts.files.iter()) {
        if let Some(save)=fact.save_for_next_turn {
            requests.retain(|request|request.path!=*path);
            if !save {continue}
        }
        if fact.save_for_next_turn!=Some(true) {continue}
        let range=fact.saved_range;
        requests.push(Request {path:path.clone(),functions:fact.saved_functions.clone(),start_line:range.map(|r|r.0 as usize),end_line:range.map(|r|r.1 as usize),expected_sha256:fact.saved_sha256,continuation:None});
    }
    json!(requests)
}

pub fn delivered(context:&CompiledRoleSeparatedContext)->Vec<Value> {
    let mut result=Vec::new();
    for message in &context.messages {
        if message.role!=ModelRole::System {continue}
        for part in &message.content {
            let ContentPart::Text(text)=part else {continue};
            let Some((_,nodes))=text.split_once("[CONTROLLER_CONTEXT_V1]") else {continue};
            let Some(Ok(nodes))=serde_json::Deserializer::from_str(nodes.trim_start()).into_iter::<Value>().next() else {continue};
            for node in nodes.as_array().into_iter().flatten() {
                let Some(id)=node["stable_id"].as_str() else {continue};
                if !id.starts_with("next-turn-files:") || !context.packed.iter().any(|p|p.stable_id==id){continue}
                if let Some(value)=node["content"].as_str().and_then(|v|serde_json::from_str::<Value>(v).ok()) {result.push(value)}
            }
        }
    }
    result
}

pub fn workspace_item(root:&Path)->ContextItem {
    ContextItem::new(ROOT_ITEM,ContextItemClass::CurrentEvidence,json!({"workspace_root":root}).to_string(),vec!["platform:isolated-runtime-workspace".into()])
}

pub fn group_id(id:CompactionId)->String {format!("next-turn-files:{id}")}

pub fn consumed(memory:&MemoryStore,evidence:&EvidenceStore,revision:&local_ai_memory::CompactionRevision)->Result<bool,CumulativePlatformError> {
    let resumable=revision.blocks.iter().filter_map(|block|block.content.strip_prefix(PREFIX))
        .filter_map(|text|serde_json::from_str::<Value>(text).ok()).any(|value|value["resumable"]==true);
    let mut after=Some(revision.through_seq);
    loop {
        let page=memory.visible_message_page(revision.conversation_id,revision.branch_id,after,500)?;
        for message in &page.messages {
            let value:Value=serde_json::from_str(&message.content).unwrap_or(Value::Null);
            if message.role!=MessageRole::Assistant || value["kind"]!="settled_model_response" {continue}
            let turn=serde_json::from_value(value["model_turn_id"].clone())?;
            let Some(bound)=memory.bound_model_turn_by_id(turn,evidence)? else {continue};
            let context:CompiledRoleSeparatedContext=read_evidence_json(evidence,bound.binding.compiled_context_evidence_sha256)?;
            if context.integrity_sha256!=bound.binding.compiled_context_integrity_sha256 {return Err(CumulativePlatformError::InvalidModelTurn)}
            if context.packed.iter().any(|item|item.stable_id==group_id(revision.compaction_id)) {return Ok(true)}
            if resumable {continue}
            // It is a one-shot post-compaction view. A full next input can
            // omit the optional data; do not inject it into a later work turn.
            return Ok(true)
        }
        after=page.next_after_seq;if after.is_none(){break}
    }
    Ok(false)
}

fn item(id:&str,files:&[Value],skipped:&[Value],requested:usize)->ContextItem {
    ContextItem::new(id,ContextItemClass::CurrentEvidence,json!({"kind":"explicit_next_turn_files_v1","requested":requested,"files":files,"skipped":skipped,"token_ceiling":TOKEN_LIMIT,"not_a_full_repository_view":true}).to_string(),vec![format!("platform:{id}:verified-source")])
        .with_priority(1000)
        // Explicit verified source uses the existing bounded exact-source
        // lane, even when fixed tool schemas exceed the soft input target.
        .with_semantic_key(format!("workspace.explicit_next_turn_files:{id}"))
}

/// Runs only for the first post-compaction input, and only for explicit paths.
/// All private root/request directives are removed before native rendering.
pub fn prepare<C:ExactModelMessageTokenCounter>(pack:&mut RoleSeparatedContextPackRequest,counter:&C)->Result<(),CumulativePlatformError> {
    let root=pack.items.iter().find(|i|i.stable_id==ROOT_ITEM).map(|i|serde_json::from_str::<Value>(&i.content)).transpose()?;
    let requests=pack.items.iter().find(|i|i.stable_id==REQUEST_ITEM).cloned();
    pack.items.retain(|i|i.stable_id!=ROOT_ITEM && i.stable_id!=REQUEST_ITEM);
    let Some(requests)=requests else {return Ok(())};
    let value:Value=serde_json::from_str(&requests.content)?;
    let id=value["group_id"].as_str().ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let raw=value["requests"].as_array().cloned().unwrap_or_default();
    if raw.is_empty(){return Ok(())}
    let count=|messages:&[ModelMessage]|counter.count_message_tokens(messages).map_err(std::io::Error::other);
    let base=RoleSeparatedContextCompiler::new(&count).compile(pack.clone())?;
    // Reserve a little room for the wrapper's role envelope; if fresh owner
    // input already fills the window, defer this optional data without a gate.
    let budget=TOKEN_LIMIT.min(base.maximum_input_tokens.saturating_sub(base.exact_input_tokens).saturating_sub(64));
    if budget<128 {return Ok(())}
    let root=root.and_then(|v|v["workspace_root"].as_str().map(PathBuf::from));
    let source=root.as_ref().map(|r|LinuxProjectSource::open(r,ProjectIndexLimits::default())).transpose()?;
    let mut files=Vec::new();let mut skipped=Vec::new();
    let fits=|files:&[Value],skipped:&[Value]|->Result<bool,CumulativePlatformError>{
        let count=|messages:&[ModelMessage]|counter.count_message_tokens(messages).map_err(std::io::Error::other);
        // Count the incremental full-request cost. Main's counter includes
        // fixed tool/schema/template overhead; charging that again as file
        // content would silently reject even a tiny explicit request.
        let mut candidate=pack.clone();candidate.items.push(item(id,files,skipped,raw.len()));
        let observed=RoleSeparatedContextCompiler::new(count).compile(candidate)?;
        let keeps_existing=base.packed.iter().all(|before|observed.packed.iter().any(|after|after.stable_id==before.stable_id));
        Ok(keeps_existing && observed.packed.iter().any(|entry|entry.stable_id==id)
            && observed.exact_input_tokens.saturating_sub(base.exact_input_tokens)<=budget)
    };
    for request in raw.iter().take(8) {
        let parsed=serde_json::from_value::<Request>(request.clone());
        let req=match parsed {Ok(r)=>r,Err(_)=>{skipped.push(json!({"reason":"invalid_request"}));continue}};
        // Each line bound is optional: start defaults to 1 and end to EOF,
        // still subject to the shared token allowance below. Function names
        // select structural ranges and cannot be combined with line bounds.
        if req.functions.as_ref().is_some_and(|v| v.is_empty() || v.len()>8 || req.start_line.is_some() || req.end_line.is_some()) || ProjectPath::parse(&req.path).is_err() || matches!((req.start_line,req.end_line),(Some(0),_)|(_,Some(0))) || req.start_line.zip(req.end_line).is_some_and(|(a,b)|b<a) {
            skipped.push(json!({"path":req.path,"reason":"invalid_project_path_or_range"}));continue
        }
        let Some(source)=source.as_ref() else {skipped.push(json!({"path":req.path,"reason":"workspace_unavailable"}));continue};
        let digest=source.digest_regular_file(&req.path,1024*1024);
        let Ok(Some((sha,bytes)))=digest else {skipped.push(json!({"path":req.path,"reason":"missing_unreadable_or_too_large"}));continue};
        if req.expected_sha256.is_some_and(|expected|expected!=sha) {skipped.push(json!({"path":req.path,"reason":"version_changed","current_sha256":sha}));continue}
        let Ok(text)=source.read_verified_text(&req.path,sha,1024*1024) else {skipped.push(json!({"path":req.path,"reason":"source_changed_or_not_utf8"}));continue};
        let lines=text.split_inclusive('\n').collect::<Vec<_>>();
        let selections=if let Some(names)=&req.functions {
            let ranges=match local_ai_project::function_source_ranges(&req.path,&text) {
                Ok(ranges)=>ranges,
                Err(error)=>{skipped.push(json!({"path":req.path,"sha256":sha,
                    "reason":error.diagnostic_code(),"message":error.to_string()}));continue}
            };
            let mut selections=Vec::new();
            for name in names {
                let found=ranges.iter().filter(|r|r.qualified_name==name.replace('.',"::") || r.name==*name).collect::<Vec<_>>();
                if let [range]=found.as_slice() {selections.push((range.span.start_line as usize,range.span.end_line as usize,Some(range.qualified_name.clone())))}
                else {skipped.push(json!({"path":req.path,"function":name,"reason":"missing_or_ambiguous_function"}))}
            }
            selections
        } else {vec![(req.start_line.unwrap_or(1),req.end_line.unwrap_or(lines.len()).min(lines.len()),None)]};
        for (start,end,function) in selections {
        let end=end.min(lines.len());
        let selected=if start>lines.len(){String::new()}else{lines[start-1..end].concat()};
        let entry=|body:&str|json!({"path":req.path,"function":function,"sha256":sha,"bytes":bytes,"start_line":start,"end_line":if body.is_empty(){start.saturating_sub(1)}else{start+body.lines().count()-1},"total_lines":lines.len(),"text":body,"truncated":body.len()<selected.len(),"partial_last_line":body.len()<selected.len() && !body.ends_with('\n'),"requested_end_line":req.end_line});
        let mut candidates=files.clone();candidates.push(entry(&selected));
        if fits(&candidates,&skipped)? {files=candidates;continue}
        // UTF-8 boundaries first, then prefer a complete line. Never call a
        // bytes estimate an exact token count; every candidate uses the adapter.
        let offsets=selected.char_indices().map(|(i,_)|i).chain(std::iter::once(selected.len())).collect::<Vec<_>>();
        let mut lo=0;let mut hi=offsets.len();
        while lo+1<hi {let mid=lo+(hi-lo)/2;let mut trial=files.clone();trial.push(entry(&selected[..offsets[mid]]));if fits(&trial,&skipped)?{lo=mid}else{hi=mid}}
        let mut end_byte=offsets.get(lo).copied().unwrap_or(0);
        if let Some(i)=selected[..end_byte].rfind('\n'){end_byte=i+1}
        if end_byte==0 {skipped.push(json!({"path":req.path,"reason":"shared_token_budget"}));continue}
        candidates=files.clone();candidates.push(entry(&selected[..end_byte]));
        if fits(&candidates,&skipped)?{files=candidates}else{skipped.push(json!({"path":req.path,"reason":"shared_token_budget"}))}
    }
        }
    // Diagnostics share the same budget. Keep a bounded indication instead
    // of overflowing it by enumerating many declined paths.
    while !fits(&files,&skipped)? && !skipped.is_empty(){skipped.pop();}
    if fits(&files,&skipped)? {
        pack.items.push(item(id,&files,&skipped,raw.len()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_memory::{ContextTurnKind,DeliveryProfileBinding,ModelDeliveryProfile};
    #[test]
    fn file_request_union_preserves_function_and_range_exclusion() {
        let validator=local_ai_model::ToolSchemaValidator::compile(
            &json!({"type":"object","required":["files"],"properties":{"files":request_schema()}}),
            local_ai_model::ToolSchemaLimits::default()).unwrap();
        for request in [json!({"path":"api.py"}),json!({"path":"api.py","start_line":1}),
            json!({"path":"api.py","end_line":20}),json!({"path":"api.py","start_line":1,"end_line":20}),
            json!({"path":"api.py","functions":["login","reset"],"expected_sha256":"a".repeat(64)})] {
            let result=validator.validate(&json!({"files":[request]}));
            assert!(result.is_ok(),"{request}: {result:?}");
        }
        for request in [json!({}),json!({"path":""}),json!({"path":"api.py","functions":[]}),
            json!({"path":"api.py","functions":["login","login"]}),
            json!({"path":"api.py","functions":["login"],"start_line":1}),
            json!({"path":"api.py","functions":["login"],"end_line":2}),
            json!({"path":"api.py","start_line":0}),json!({"path":"api.py","end_line":"2"}),
            json!({"path":"api.py","expected_sha256":"bad"}),json!({"path":"api.py","extra":true})] {
            assert!(validator.validate(&json!({"files":[request]})).is_err(),"{request}");
        }
    }

    #[test]
    #[ignore = "exports the actual full compaction schema for an explicit live adapter probe"]
    fn export_live_compaction_schema() {
        let path=std::env::var_os("LOCAL_AI_COMPACTION_SCHEMA_OUTPUT").expect("explicit output path");
        std::fs::write(path,serde_json::to_vec_pretty(
            &crate::cumulative_rolling_context::output_constraint().json_schema).unwrap()).unwrap();
    }
    struct Counter;
    impl ExactModelMessageTokenCounter for Counter {
        type Error=std::io::Error;
        fn count_message_tokens(&self,messages:&[ModelMessage])->Result<u32,Self::Error>{
            Ok(messages.iter().map(|m|m.content.iter().map(|c|match c{ContentPart::Text(t)=>t.chars().count() as u32,_=>0}).sum::<u32>()).sum())
        }
    }
    fn pack(root:&Path,requests:Value)->RoleSeparatedContextPackRequest {
        let mut items=vec![workspace_item(root),ContextItem::new(REQUEST_ITEM,ContextItemClass::CurrentEvidence,
            json!({"group_id":"next-turn-files:fixture","requests":requests}).to_string(),vec!["fixture:requests".into()])];
        for (id,class,text) in [("boundary",ContextItemClass::ControllerBoundary,"Fixture boundary"),("time",ContextItemClass::TrustedTime,"Elapsed work only"),("goal",ContextItemClass::ActiveGoal,"Keep existing API"),("step",ContextItemClass::ActiveStepInput,"Inspect next source"),("continue",ContextItemClass::Continuation,"Continue after summary")] {
            items.push(ContextItem::new(id,class,text,vec!["fixture:bound-source".into()]));
        }
        RoleSeparatedContextPackRequest {turn_kind:ContextTurnKind::BackgroundContinuation,delivery_profile:DeliveryProfileBinding {profile:ModelDeliveryProfile::FocusedExecution,revision:1,head_sha256:Sha256Digest::hash(b"profile")},context_window_tokens:32768,reserved_output_tokens:128,items}
    }

    #[test]
    fn function_file_feed_retains_only_selected_complete_bodies_and_version() {
        let root=tempfile::tempdir().unwrap();let text="@decorator\ndef login():\n    def nested():\n        return 1\n    return nested()\n\nUNRELATED = 7\ndef reset():\n    return 2\n";
        std::fs::write(root.path().join("auth.py"),text).unwrap();let sha=Sha256Digest::hash(text.as_bytes());
        let mut p=pack(root.path(),json!([{"path":"auth.py","functions":["login","reset"],"expected_sha256":sha}]));
        prepare(&mut p,&Counter).unwrap();let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p).unwrap();let groups=delivered(&compiled);let files=groups[0]["files"].as_array().unwrap();assert_eq!(files.len(),2);assert_eq!(files[0]["start_line"],1);assert_eq!(files[0]["end_line"],5);assert_eq!(files[0]["sha256"],json!(sha));assert!(files[0]["text"].as_str().unwrap().contains("def nested"));assert!(!files.iter().any(|f|f["text"].as_str().unwrap().contains("UNRELATED")));
        let mut changed=pack(root.path(),json!([{"path":"auth.py","functions":["login"],"expected_sha256":Sha256Digest::hash(b"old")}])) ;prepare(&mut changed,&Counter).unwrap();let compiled=RoleSeparatedContextCompiler::new(Counter).compile(changed).unwrap();assert_eq!(delivered(&compiled)[0]["skipped"][0]["reason"],"version_changed");
    }

    #[test]
    fn function_save_selection_transfers_without_expanding_to_whole_file() {
        let mut facts=crate::cumulative_context_facts::PlatformFileFacts::default();facts.files.insert("auth.py".into(),crate::cumulative_context_facts::FileFact {save_for_next_turn:Some(true),saved_functions:Some(vec!["login".into(),"reset".into()]),saved_sha256:Some(Sha256Digest::hash(b"source")),..Default::default()});
        let requests=proposal_requests(Some(&facts),r#"{"topic":"Work","body":"Continue"}"#);assert_eq!(requests[0]["functions"],json!(["login","reset"]));assert!(requests[0].get("start_line").is_none());assert_eq!(proposal_requests(Some(&facts),r#"{"topic":"Work","body":"Continue","next_turn_files":[]}"#),json!([]));
    }

    #[test]
    fn file_feed_accepts_open_line_bounds_and_rejects_conflicting_selections() {
        let root=tempfile::tempdir().unwrap();
        let text="def ready():\n    return True\n\nLAST = 7\n";
        std::fs::write(root.path().join("api.py"),text).unwrap();
        for (request,expected,start,end) in [
            (json!({"path":"api.py","start_line":1}),text,1,4),
            (json!({"path":"api.py","start_line":2}),"    return True\n\nLAST = 7\n",2,4),
            (json!({"path":"api.py","end_line":2}),"def ready():\n    return True\n",1,2),
            (json!({"path":"api.py","end_line":200}),text,1,4),
        ] {
            let mut p=pack(root.path(),json!([request]));prepare(&mut p,&Counter).unwrap();
            let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p).unwrap();
            let groups=delivered(&compiled);assert_eq!(groups[0]["skipped"],json!([]));
            let file=&groups[0]["files"][0];assert_eq!(file["text"],expected);
            assert_eq!(file["start_line"],start);assert_eq!(file["end_line"],end);
            assert_eq!(file["sha256"],json!(Sha256Digest::hash(text.as_bytes())));
        }
        for request in [
            json!({"path":"api.py","start_line":0}),json!({"path":"api.py","end_line":0}),
            json!({"path":"api.py","start_line":3,"end_line":2}),
            json!({"path":"api.py","functions":["ready"],"start_line":1}),
            json!({"path":"api.py","functions":["ready"],"end_line":2}),
        ] {
            let mut p=pack(root.path(),json!([request]));prepare(&mut p,&Counter).unwrap();
            let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p).unwrap();
            let groups=delivered(&compiled);assert_eq!(groups[0]["files"],json!([]));
            assert_eq!(groups[0]["skipped"][0]["reason"],"invalid_project_path_or_range");
        }
    }

    #[test]
    fn function_file_feed_distinguishes_incomplete_source_from_unsupported_language() {
        let root=tempfile::tempdir().unwrap();
        let broken="def broken():\n    return 'unterminated\n";
        std::fs::write(root.path().join("bad.py"),broken).unwrap();
        std::fs::write(root.path().join("notes.md"),"# Notes\n").unwrap();
        let mut p=pack(root.path(),json!([
            {"path":"bad.py","functions":["broken"]},
            {"path":"notes.md","functions":["broken"]}
        ]));prepare(&mut p,&Counter).unwrap();
        let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p).unwrap();
        let groups=delivered(&compiled);assert_eq!(groups[0]["files"],json!([]));
        let skipped=&groups[0]["skipped"];
        assert_eq!(skipped[0]["reason"],"incomplete_function_source");
        assert_eq!(skipped[0]["sha256"],json!(Sha256Digest::hash(broken.as_bytes())));
        assert!(skipped[0]["message"].as_str().unwrap().contains("broken"));
        assert_eq!(skipped[1]["reason"],"function_language_unsupported");
        assert_eq!(std::fs::read_to_string(root.path().join("bad.py")).unwrap(),broken);
    }

    #[test]
    fn explicit_file_feed_preserves_ranges_digest_and_private_root_boundary() {
        let root=tempfile::tempdir().unwrap();std::fs::write(root.path().join("core.py"),"a\nb\nc\n").unwrap();
        let sha=Sha256Digest::hash(b"a\nb\nc\n");let mut p=pack(root.path(),json!([{"path":"core.py","start_line":2,"end_line":200,"expected_sha256":sha}]));
        prepare(&mut p,&Counter).unwrap();
        assert!(!p.items.iter().any(|i|matches!(i.stable_id.as_str(),ROOT_ITEM|REQUEST_ITEM)));
        let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p).unwrap();let groups=delivered(&compiled);assert_eq!(groups.len(),1);
        let f=&groups[0]["files"][0];assert_eq!(f["text"],"b\nc\n");assert_eq!(f["start_line"],2);assert_eq!(f["end_line"],3);assert_eq!(f["total_lines"],3);assert_eq!(f["sha256"],json!(sha));
        assert!(!serde_json::to_string(&compiled.messages).unwrap().contains(root.path().to_str().unwrap()));
    }
    #[test]
    fn file_feed_rejects_changed_missing_outside_and_symlink_sources() {
        let root=tempfile::tempdir().unwrap();std::fs::write(root.path().join("core.py"),"changed\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd",root.path().join("link")).unwrap();
        #[cfg(windows)]
        let outside = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            std::fs::write(outside.path().join("source"),"outside root").unwrap();
            let output=std::process::Command::new("cmd.exe").args(["/d","/c","mklink","/J"])
                .arg(root.path().join("link")).arg(outside.path()).creation_flags(0x0800_0000).output().unwrap();
            assert!(output.status.success(),"{output:?}");
        }
        let linked = if cfg!(windows) { "link/source" } else { "link" };
        let mut p=pack(root.path(),json!([{"path":"core.py","expected_sha256":Sha256Digest::hash(b"old\n")},{"path":"missing"},{"path":"../escape"},{"path":linked}]));
        prepare(&mut p,&Counter).unwrap();let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p).unwrap();let groups=delivered(&compiled);
        assert_eq!(groups[0]["files"],json!([]));assert_eq!(groups[0]["skipped"].as_array().unwrap().len(),4);assert_eq!(groups[0]["skipped"][0]["reason"],"version_changed");
    }
    #[test]
    fn file_feed_uses_one_shared_token_allowance_and_marks_truncation() {
        let root=tempfile::tempdir().unwrap();std::fs::write(root.path().join("big.py"),"检查值。 keep exact source\n".repeat(5000)).unwrap();std::fs::write(root.path().join("other.py"),"other\n").unwrap();
        let mut p=pack(root.path(),json!([{"path":"big.py"},{"path":"other.py"}]));
        let mut bare=p.clone();bare.items.retain(|i|i.stable_id!=ROOT_ITEM&&i.stable_id!=REQUEST_ITEM);
        let base=RoleSeparatedContextCompiler::new(Counter).compile(bare).unwrap();
        prepare(&mut p,&Counter).unwrap();
        let compiled=RoleSeparatedContextCompiler::new(Counter).compile(p.clone()).unwrap();
        assert!(compiled.exact_input_tokens-base.exact_input_tokens<=TOKEN_LIMIT);
        let entry=p.items.iter().find(|i|i.stable_id.starts_with("next-turn-files:")).unwrap();
        let data:Value=serde_json::from_str(&entry.content).unwrap();assert_eq!(data["files"][0]["truncated"],true);
        assert!(data["files"][0]["text"].as_str().unwrap().ends_with('\n'));assert_eq!(data["requested"],2);
    }
    #[test]
    fn file_feed_accepts_full_request_counter_without_charging_tool_overhead() {
        struct RequestCounter;
        impl ExactModelMessageTokenCounter for RequestCounter {
            type Error=std::io::Error;
            fn count_message_tokens(&self,messages:&[ModelMessage])->Result<u32,Self::Error>{
                // Main counts the full request, including the same frozen tool
                // schemas for every message-layout probe, not just file text.
                Ok(8000+Counter.count_message_tokens(messages)?)
            }
        }
        let root=tempfile::tempdir().unwrap();std::fs::write(root.path().join("api.py"),"def ready(): return True\n").unwrap();
        let mut p=pack(root.path(),json!([{"path":"api.py"}]));
        let mut bare=p.clone();bare.items.retain(|i|i.stable_id!=ROOT_ITEM&&i.stable_id!=REQUEST_ITEM);
        let base=RoleSeparatedContextCompiler::new(RequestCounter).compile(bare).unwrap();
        prepare(&mut p,&RequestCounter).unwrap();
        let compiled=RoleSeparatedContextCompiler::new(RequestCounter).compile(p).unwrap();
        let groups=delivered(&compiled);assert_eq!(groups.len(),1,"explicit request was silently dropped by fixed tool-schema overhead");
        assert_eq!(groups[0]["files"][0]["text"],"def ready(): return True\n");
        assert!(compiled.exact_input_tokens-base.exact_input_tokens<=TOKEN_LIMIT);
        assert!(base.packed.iter().all(|b|compiled.packed.iter().any(|a|a.stable_id==b.stable_id)),"file delivery evicted existing context");
    }
    #[test]
    fn absent_opt_in_never_reintroduces_legacy_file_bodies() {
        let root=tempfile::tempdir().unwrap();let mut p=pack(root.path(),json!([]));prepare(&mut p,&Counter).unwrap();assert!(!p.items.iter().any(|i|i.stable_id.starts_with("next-turn-files:")));
        assert!(!p.items.iter().any(|i|i.stable_id==ROOT_ITEM||i.stable_id==REQUEST_ITEM));
        assert!(crate::cumulative_rolling_context::RollingMemory::parse(r#"{"topic":"x","body":"y","next_turn_files":[]}"#).is_ok());
        assert!(crate::cumulative_rolling_context::RollingMemory::parse(r#"{"topic":"x","body":"y","working_memory":"forged"}"#).is_err());
        let partial=crate::cumulative_rolling_recovery::eof_memory(r#"{"body":"Keep source","topic":"Owner task","next_turn_files":[{"path":"cut"#).unwrap();assert_eq!(partial.body,"Keep source");
    }
}
