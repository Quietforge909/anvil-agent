//! Model-facing reuse of exact tool-result bytes within one visible prompt.
//! Retained observations and the executable tool contract remain untouched.

use local_ai_core::{ContentPart, ModelMessage, ModelRole, Sha256Digest};
use serde_json::Value;
use std::collections::BTreeMap;

const MIN_REUSED_BYTES: usize = 256;
const MARKER: &str = "[exact bytes already visible in tool result ";

/// Project repeated long strings from any tool result to an in-prompt source.
/// The caller must use this only when every projected source exchange survives
/// final history packing; otherwise it must compile the unprojected history.
pub(super) fn project(history: &[ModelMessage]) -> Vec<ModelMessage> {
    let mut projected = history.to_vec();
    let mut seen: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut seen_rows: BTreeMap<(String, usize, String), (String, String)> = BTreeMap::new();
    for message in &mut projected {
        if message.role != ModelRole::Tool {
            continue;
        }
        for part in &mut message.content {
            let ContentPart::ToolResult { call_id, result } = part else {
                continue;
            };
            reuse_numbered_ranges(result, "", &call_id.to_string(), &mut seen_rows);
            replace_duplicates(result, &seen);
            remember_strings(result, "", &call_id.to_string(), &mut seen);
        }
    }
    projected
}


/// Experimental addition to the original exact-result/line filter. References
/// are byte-exact sentences from a fully visible, unchanged earlier string.
/// A changed or missing source never licenses suppression of a new sentence.
pub(super) fn project_sentences(history: &[ModelMessage]) -> Vec<ModelMessage> {
    let mut projected = project(history);
    let mut seen = BTreeMap::<String, (String, String, usize, usize)>::new();
    for message in &mut projected {
        if message.role != ModelRole::Tool { continue; }
        for part in &mut message.content {
            let ContentPart::ToolResult{call_id,result} = part else {continue};
            let mut fresh = Vec::new();
            replace_sentences(result,"",&call_id.to_string(),&seen,&mut fresh);
            // Only complete unchanged strings become sources. A string already
            // shortened by this pass cannot supply shifted byte coordinates.
            for (text,pointer,start,end) in fresh {
                seen.entry(text).or_insert_with(||(call_id.to_string(),pointer,start,end));
            }
        }
    }
    projected
}

const MIN_SENTENCE_BYTES: usize = 128;

/// Conservative terminal-punctuation boundaries, not a claim of full Unicode
/// sentence segmentation. No normalization, word matching or semantic merging.
fn sentence_ranges(text: &str) -> Vec<(usize,usize)> {
    let mut ranges=Vec::new();let mut start=0;
    let chars=text.char_indices().collect::<Vec<_>>();
    for (i,(offset,ch)) in chars.iter().enumerate() {
        if !matches!(ch,'.'|'!'|'?'|'。'|'！'|'？') {continue;}
        let mut end=offset+ch.len_utf8();let mut next=i+1;
        while let Some((at,c))=chars.get(next) {
            if !matches!(c,'"'|'\''|'”'|'’'|')'|']') {break;}
            end=at+c.len_utf8();next+=1;
        }
        if chars.get(next).is_some_and(|(_,c)|!c.is_whitespace()) {continue;}
        let span=&text[start..end];let trimmed=span.trim();
        let from=start+span.len()-span.trim_start().len();
        if trimmed.len()>=MIN_SENTENCE_BYTES {ranges.push((from,from+trimmed.len()));}
        start=end;
    }
    ranges
}

fn prose_candidate(text:&str)->bool {
    if text.len()<MIN_SENTENCE_BYTES || text.contains("already visible in tool result")
        || text.contains("```") || text.contains("~~~") {return false;}
    for line in text.lines() {
        let line=line.trim_start();
        let line=line.split_once(": ").filter(|(n,_)|!n.is_empty()&&n.bytes().all(|b|b.is_ascii_digit()))
            .map_or(line,|(_,rest)|rest);
        if matches!(line.chars().next(),Some('{'|'['|'<')) || line.contains(" = ")
            || ["def ","async def ","class ","import ","from ","return ","fn ","pub ","let ","const ","function ","export ","Traceback ","diff --git ","@@ "]
                .iter().any(|prefix|line.starts_with(prefix)) {return false;}
    }
    true
}

fn replace_sentences(
    value:&mut Value,pointer:&str,call:&str,
    seen:&BTreeMap<String,(String,String,usize,usize)>,
    fresh:&mut Vec<(String,String,usize,usize)>,
) {
    match value {
        Value::String(text) if prose_candidate(text)=>{
            let ranges=sentence_ranges(text);let mut rendered=String::new();let mut cursor=0;let mut changed=false;
            for (start,end) in &ranges {
                rendered.push_str(&text[cursor..*start]);
                let sentence=&text[*start..*end];
                let replacement=seen.get(sentence).filter(|(source,_,_,_)|source!=call)
                    .map(|(source,path,from,to)|format!("[exact sentence already visible in tool result {source} at {path}; original bytes {from}-{to}]"));
                if let Some(reference)=replacement.filter(|r|r.len()<sentence.len()) {
                    rendered.push_str(&reference);changed=true;
                } else {rendered.push_str(sentence);}
                cursor=*end;
            }
            rendered.push_str(&text[cursor..]);
            if changed {*text=rendered;} else {
                for (start,end) in ranges {fresh.push((text[start..end].into(),pointer.into(),start,end));}
            }
        },
        Value::Object(values)=>for (key,child) in values {replace_sentences(child,&child_pointer(pointer,key),call,seen,fresh);},
        Value::Array(values)=>for (index,child) in values.iter_mut().enumerate(){replace_sentences(child,&child_pointer(pointer,&index.to_string()),call,seen,fresh);},
        _=>{},
    }
}

/// A numbered row includes its source line number and rendered bytes. An
/// earlier row is reusable even after another line in the file changed, but
/// never at a different path or line number.
fn reuse_numbered_ranges(
    value: &mut Value,
    pointer: &str,
    call_id: &str,
    seen: &mut BTreeMap<(String, usize, String), (String, String)>,
) {
    match value {
        Value::Object(object) => {
            let selected = (|| {
                let path = object.get("path")?.as_str()?.to_owned();
                object.get("sha256")?.as_str()?;
                let start = usize::try_from(object.get("start_line")?.as_u64()?).ok()?;
                let end = usize::try_from(object.get("end_line")?.as_u64()?).ok()?;
                let text = object.get("numbered_text")?.as_str()?;
                if start == 0 || end < start || text.is_empty() {
                    return None;
                }
                let rows: Vec<&str> = text.split_inclusive('\n').collect();
                if rows.len() != end - start + 1 || rows.iter().any(|row| !row.ends_with('\n')) {
                    return None;
                }
                for (offset, row) in rows.iter().enumerate() {
                    if !row.starts_with(&format!("{}: ", start + offset)) {
                        return None;
                    }
                }
                Some((
                    path,
                    start,
                    rows.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                ))
            })();
            if let Some((path, start, rows)) = selected {
                let mut rendered = String::new();
                let mut run: Option<(usize, usize, String, String)> = None;
                let flush = |rendered: &mut String, run: Option<(usize, usize, String, String)>| {
                    if let Some((first, last, source_call, source_pointer)) = run {
                        rendered.push_str(&format!(
                            "[exact lines {first}-{last} already visible in tool result {source_call} at {source_pointer}; numbered rows matched byte for byte]\n"
                        ));
                    }
                };
                for (offset, row) in rows.iter().enumerate() {
                    let line = start + offset;
                    let key = (path.clone(), line, row.clone());
                    if let Some((source_call, source_pointer)) = seen.get(&key) {
                        if let Some((_, last, prior_call, prior_pointer)) = &mut run
                            && *last + 1 == line
                            && prior_call == source_call
                            && prior_pointer == source_pointer
                        {
                            *last = line;
                        } else {
                            flush(&mut rendered, run.take());
                            run = Some((line, line, source_call.clone(), source_pointer.clone()));
                        }
                    } else {
                        flush(&mut rendered, run.take());
                        rendered.push_str(row);
                    }
                    seen.entry(key).or_insert_with(|| {
                        (call_id.to_owned(), child_pointer(pointer, "numbered_text"))
                    });
                }
                flush(&mut rendered, run);
                let original_bytes = rows.iter().map(String::len).sum::<usize>();
                if rendered.len() < original_bytes {
                    object.insert("numbered_text".into(), Value::String(rendered));
                    object.insert(
                        "numbered_text_reuses_visible_lines".into(),
                        Value::Bool(true),
                    );
                }
            }
            for (key, child) in object.iter_mut() {
                reuse_numbered_ranges(child, &child_pointer(pointer, key), call_id, seen);
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter_mut().enumerate() {
                reuse_numbered_ranges(
                    child,
                    &child_pointer(pointer, &index.to_string()),
                    call_id,
                    seen,
                );
            }
        }
        _ => {}
    }
}

fn child_pointer(parent: &str, key: &str) -> String {
    format!("{parent}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn replace_duplicates(value: &mut Value, seen: &BTreeMap<String, (String, String)>) {
    match value {
        Value::String(text) if text.len() >= MIN_REUSED_BYTES => {
            if let Some((call_id, pointer)) = seen.get(text) {
                let reference = format!(
                    "{MARKER}{call_id} at {pointer}; {} bytes; sha256 {}]",
                    text.len(),
                    Sha256Digest::hash(text.as_bytes())
                );
                if reference.len() < text.len() {
                    *text = reference;
                }
            }
        }
        Value::Array(values) => {
            for child in values {
                replace_duplicates(child, seen);
            }
        }
        Value::Object(values) => {
            for (key, child) in values.iter_mut() {
                if key != "numbered_text" {
                    replace_duplicates(child, seen);
                }
            }
        }
        _ => {}
    }
}

fn remember_strings(
    value: &Value,
    pointer: &str,
    call_id: &str,
    seen: &mut BTreeMap<String, (String, String)>,
) {
    match value {
        Value::String(text) if text.len() >= MIN_REUSED_BYTES && !text.starts_with(MARKER) => {
            seen.entry(text.clone())
                .or_insert_with(|| (call_id.to_owned(), pointer.to_owned()));
        }
        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                remember_strings(
                    child,
                    &child_pointer(pointer, &index.to_string()),
                    call_id,
                    seen,
                );
            }
        }
        Value::Object(values) => {
            for (key, child) in values {
                if key != "numbered_text" {
                    remember_strings(child, &child_pointer(pointer, key), call_id, seen);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::project;
    use local_ai_core::{ContentPart, MessageId, ModelMessage, ModelRole};
    use serde_json::json;

    fn result(call_id: MessageId, text: String) -> ModelMessage {
        ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id,
                result: json!({"output": {"text": text}, "status": "passed"}),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        }
    }

    fn text(message: &ModelMessage) -> &str {
        match &message.content[0] {
            ContentPart::ToolResult { result, .. } => result["output"]["text"].as_str().unwrap(),
            _ => panic!("expected tool result"),
        }
    }

    #[test]
    fn reuses_only_exact_bytes_from_earlier_visible_result() {
        let first = MessageId::new();
        let body = "source line\n".repeat(40);
        let changed = format!("{body}!");
        let history = vec![
            result(first, body.clone()),
            result(MessageId::new(), body.clone()),
            result(MessageId::new(), changed.clone()),
        ];
        let projected = project(&history);
        assert_eq!(text(&projected[0]), body);
        assert!(text(&projected[1]).contains(&first.to_string()));
        assert!(text(&projected[1]).contains("/output/text"));
        assert_eq!(text(&projected[2]), changed);
        assert_eq!(text(&history[1]), body);
        assert_eq!(text(&project(&history[1..2])[0]), body);
    }

    #[test]
    fn overlapping_numbered_reads_reuse_only_matching_path_lines_and_bytes() {
        let row = "x".repeat(180);
        let first = format!("10: {row}\n11: {row}\n12: {row}\n");
        let second = format!("11: {row}\n12: {row}\n13: new source\n");
        let read = |path: &str, start: usize, end: usize, numbered: String| ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: MessageId::new(),
                result: json!({"status":"passed","output":{
                    "path":path,"sha256":"file-digest","start_line":start,
                    "end_line":end,"numbered_text":numbered
                }}),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        let history = vec![
            read("src/a.rs", 10, 12, first),
            read("src/a.rs", 11, 13, second.clone()),
            read("src/b.rs", 11, 13, second.clone()),
            read(
                "src/a.rs",
                11,
                13,
                format!("11: {row}\n12: {}\n13: new source\n", "changed".repeat(30)),
            ),
        ];
        let projected = project(&history);
        let numbered = |message: &ModelMessage| match &message.content[0] {
            ContentPart::ToolResult { result, .. } => result["output"]["numbered_text"]
                .as_str()
                .unwrap()
                .to_owned(),
            _ => panic!("expected tool result"),
        };
        let middle = numbered(&projected[1]);
        assert!(middle.contains("exact lines 11-12 already visible"));
        assert!(middle.contains("13: new source\n"));
        assert_eq!(numbered(&projected[2]), second);
        assert!(numbered(&projected[3]).contains("12: changed"));
        assert_eq!(numbered(&history[1]), second);
    }

    #[test]
    fn line_ending_or_coordinate_change_cannot_be_reused() {
        let crlf = "value = 7\r\n".repeat(40);
        let lf = "value = 7\n".repeat(40);
        let projected = project(&[
            result(MessageId::new(), crlf.clone()),
            result(MessageId::new(), lf.clone()),
        ]);
        assert_eq!(text(&projected[1]), lf);

        let row = "x".repeat(300);
        let numbered = |line: usize| ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: MessageId::new(),
                result: json!({"status":"passed","output":{
                    "path":"src/a.rs","sha256":"revision",
                    "start_line":line,"end_line":line,
                    "numbered_text":format!("{line}: {row}\n")
                }}),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        let shifted = project(&[numbered(40), numbered(41)]);
        let ContentPart::ToolResult { result, .. } = &shifted[1].content[0] else {
            panic!("expected tool result");
        };
        assert_eq!(result["output"]["numbered_text"], format!("41: {row}\n"));
    }

    #[test]
    fn patch_preview_reuses_unchanged_context_but_shows_edited_line() {
        let row = "context".repeat(45);
        let before = ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: MessageId::new(),
                result: json!({"status":"passed","output":{
                    "path":"src/main.rs","sha256":"before-hash",
                    "start_line":20,"end_line":22,
                    "numbered_text":format!("20: {row}\n21: {row}\n22: old value\n")
                }}),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        let after = ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: MessageId::new(),
                result: json!({"status":"passed","output":{
                    "previews":[{"path":"src/main.rs","sha256":"after-hash",
                        "start_line":20,"end_line":22,
                        "numbered_text":format!("20: {row}\n21: {row}\n22: fixed value\n")}]}
                }),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        let projected = project(&[before, after]);
        let ContentPart::ToolResult { result, .. } = &projected[1].content[0] else {
            panic!("expected patch result");
        };
        let preview = result["output"]["previews"][0]["numbered_text"]
            .as_str()
            .unwrap();
        assert!(preview.contains("exact lines 20-21 already visible"));
        assert!(preview.contains("22: fixed value\n"));
        assert!(!preview.contains("22: old value"));
    }
}


#[cfg(test)]
mod sentence_candidate_tests {
    use super::*;
    use local_ai_core::MessageId;
    use serde_json::json;
    fn result(text:String)->ModelMessage {ModelMessage{role:ModelRole::Tool,content:vec![ContentPart::ToolResult{call_id:MessageId::new(),result:json!({"output":{"text":text},"status":"passed"})}],reasoning_content:None,tool_calls:vec![]}}
    fn text(m:&ModelMessage)->&str {match &m.content[0]{ContentPart::ToolResult{result,..}=>result["output"]["text"].as_str().unwrap(),_=>panic!("tool")}}
    fn long(tag:&str)->String {format!("{tag} {}.","Keep the full applicability scope, original source identity, explicit uncertainty, observation date and exact evidence reference attached to this statement so a later reader can interpret it correctly" )}
    fn expand(text:&str,raw:&[ModelMessage],visible:&[ModelMessage])->String {
        let marker="[exact sentence already visible in tool result ";let mut rest=text;let mut out=String::new();
        while let Some((prefix,tail))=rest.split_once(marker) {
            out.push_str(prefix);let (descriptor,suffix)=tail.split_once(']').unwrap();
            let (call,tail)=descriptor.split_once(" at ").unwrap();let (pointer,bytes)=tail.split_once("; original bytes ").unwrap();let (a,b)=bytes.split_once('-').unwrap();let (a,b):(usize,usize)=(a.parse().unwrap(),b.parse().unwrap());
            let find=|history:&[ModelMessage]|history.iter().flat_map(|m|&m.content).find_map(|p|match p{ContentPart::ToolResult{call_id,result} if call_id.to_string()==call=>Some(result.pointer(pointer).unwrap().as_str().unwrap().to_owned()),_=>None}).unwrap();
            let raw_source=find(raw);let visible_source=find(visible);assert_eq!(raw_source,visible_source,"source byte coordinates changed");out.push_str(&raw_source[a..b]);rest=suffix;
        }
        out.push_str(rest);out
    }
    #[test]
    fn sentence_references_round_trip_exactly_and_preserve_changed_numbers_and_negation() {
        let shared=long("Shared background");let old=format!("{shared} Release threshold is 1.25 meters. Offline access is permitted.");let new=format!("{shared} Release threshold is 1.50 meters. Offline access is not permitted.");let h=vec![result(old),result(new.clone())];
        let original=project(&h);assert_eq!(text(&original[1]),new);
        let candidate=project_sentences(&h);assert!(text(&candidate[1]).contains("exact sentence already visible"));assert!(text(&candidate[1]).contains("1.50 meters"));assert!(text(&candidate[1]).contains("not permitted"));assert_eq!(expand(text(&candidate[1]),&h,&candidate),new);assert_eq!(text(&h[1]),new);
        let reread=project_sentences(&h[1..]);assert_eq!(text(&reread[0]),new,"missing earlier source must restore full text");
    }
    #[test]
    fn source_anchors_stay_literal_and_do_not_chain_into_rewritten_strings() {
        let a=long("Alpha");let b=long("Beta");let h=vec![result(format!("{a} Original.")),result(format!("{a} {b}")),result(format!("Different. {b}"))];let p=project_sentences(&h);
        assert!(text(&p[1]).contains("exact sentence already visible"));assert_eq!(text(&p[2]),text(&h[2]));assert_eq!(expand(text(&p[1]),&h,&p),text(&h[1]));
    }
    #[test]
    fn unicode_quotes_and_crlf_keep_exact_source_coordinates() {
        let a=format!("{} 日本語の終端。",long("Quoted café ☕"));let h=vec![result(format!("{a}\r\nOld detail.")),result(format!("{a}\r\nNew detail."))];let p=project_sentences(&h);assert_eq!(expand(text(&p[1]),&h,&p),text(&h[1]));assert!(text(&p[1]).contains("\r\nNew detail."));
    }
    #[test]
    fn code_fences_structured_data_and_short_sentences_keep_original_behavior() {
        let a=long("A string inside code");
        for (first,second) in [(format!("```python\nprint({a:?})\nold=1\n```"),format!("```python\nprint({a:?})\nnew=2\n```")),(format!("def run():\n    print({a:?})\n    return 1"),format!("def run():\n    print({a:?})\n    return 2")),(format!("{{\"text\":{a:?},\"v\":1}}"),format!("{{\"text\":{a:?},\"v\":2}}")),("It works. Old.".into(),"It works. New.".into())] {
            let h=vec![result(first),result(second)];assert_eq!(project_sentences(&h),project(&h));
        }
    }
    #[test]
    fn native_roles_and_live_tool_schemas_are_outside_sentence_filtering() {
        let a=long("Owner instruction");let msg=|role|ModelMessage{role,content:vec![ContentPart::Text(a.clone())],reasoning_content:None,tool_calls:vec![]};let h=vec![msg(ModelRole::System),msg(ModelRole::User),msg(ModelRole::Assistant),result(a)];assert_eq!(project_sentences(&h),h);
    }
}
