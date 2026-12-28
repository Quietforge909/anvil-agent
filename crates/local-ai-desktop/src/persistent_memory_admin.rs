//! Authenticated connector administration. Model calls never enter this API.
use crate::persistent_memory::{Kind, Mode, Scope, Store};
use serde_json::{Value, json};
use std::path::Path;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn operate(root: &Path, input: &Value, now: i64) -> Result<Value> {
    let mut store = Store::open(root)?;
    operate_store(&mut store, input, now)
}

/// Native owner controls use the exact reference policy selected for agents,
/// independently of any legacy process environment.
pub fn operate_selected(root: &Path, short_references: bool, input: &Value, now: i64) -> Result<Value> {
    let mut store = Store::open_with_short_references(root, short_references)?;
    operate_store(&mut store, input, now)
}

fn operate_store(store: &mut Store, input: &Value, now: i64) -> Result<Value> {
    let project = input["project"].as_str().unwrap_or("General");
    if project.trim().is_empty() || project.len() > 192 || project.chars().any(char::is_control) {
        return Err("Invalid project identity".into());
    }
    let kind: Kind =
        serde_json::from_value(input.get("kind").cloned().unwrap_or(json!("personal")))?;
    let scope = Scope {
        project: project.into(),
        chat: "owner-settings".into(),
        source: json!({"authority":"owner-settings"}),
    };
    let action = input["action"].as_str().unwrap_or("list");
    if action == "import_legacy" {
        let legacy = input["root"]
            .as_str()
            .ok_or("Legacy memory root required")?;
        if store.has_marker("legacy-import")? {
            return Ok(json!({"status":"already_imported"}));
        }
        let old = crate::desktop_memory::operate(
            Path::new(legacy),
            crate::desktop_memory::Operation::List,
            now,
        )?;
        let old = serde_json::to_value(old)?;
        for e in old.as_array().ok_or("Invalid legacy memory export")? {
            let scope = Scope {
                source: json!({"authority":"owner-settings","legacy_id":e["id"],"legacy_revision":e["revision"]}),
                ..scope.clone()
            };
            store.write(
                &scope,
                &format!("legacy:{}:{}", e["id"], e["revision"]),
                Kind::Personal,
                Mode::Add,
                None,
                e["text"].as_str().ok_or("Invalid legacy text")?,
                &[],
                now,
            )?;
        }
        store.set_marker("legacy-import")?;
        return Ok(json!({"status":"imported","entries":old.as_array().map_or(0,Vec::len)}));
    }
    if action == "search" {
        let (entries, status) = crate::persistent_memory_recall::recall(
            &store,
            &scope,
            input["query"].as_str().unwrap_or(""),
            Some(&kind),
        )?;
        let entries=entries.iter().map(|entry| {let mut view=serde_json::to_value(entry)?;
            view["id"]=json!(store.public_id(entry)?);Ok(view)}).collect::<Result<Vec<_>>>()?;
        return Ok(json!({"saved":entries,"lookup":status}));
    }
    if action == "save" || action == "edit" || action == "forget" {
        let id = input["id"].as_str();
        if action != "save" {
            let old = store
                .read(&scope, id.ok_or("Record ID required")?)?
                .ok_or("Record is no longer active")?;
            if input["revision"].as_i64() != Some(old.revision) {
                return Err("This record changed. Reload before editing.".into());
            }
            if old.kind != kind {
                return Err("Record category changed".into());
            }
        }
        let sources: Vec<String> =
            serde_json::from_value(input.get("sources").cloned().unwrap_or(json!([])))?;
        let request = input["request_id"]
            .as_str()
            .map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_owned);
        store.write(
            &scope,
            &format!("owner:{request}"),
            kind.clone(),
            match action {
                "save" => Mode::Add,
                "edit" => Mode::Replace,
                _ => Mode::Retire,
            },
            id,
            input["text"].as_str().unwrap_or(""),
            &sources,
            now,
        )?;
    } else if action != "list" {
        return Err("Choose list, search, save, edit or forget".into());
    }
    let saved=store.list(project,Some(&kind),false)?.into_iter().map(|e|Ok(json!({"id":store.public_id(&e)?,"revision":e.revision,"text":e.text,"kind":e.kind,"project":e.project,"sources":e.sources,"source":e.source,"saved_at_ms":e.updated_ms}))).collect::<Result<Vec<_>>>()?;
    Ok(
        json!({"saved":saved,"suggestions":[],"project":project,"kind":kind,"core_bytes":crate::persistent_memory::CORE_BYTES,"recall_bytes":crate::persistent_memory_recall::RECALL_BYTES}),
    )
}
