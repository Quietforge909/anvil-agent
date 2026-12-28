//! Owner skill inventory and draft controls use the exact startup selection.
//! Browser requests never select a catalog, publication root, or qualification.
use super::OwnerApi;
use crate::{
    cumulative_skills::{
        SkillCatalog,
        builder::{self, OwnerRequest},
    },
    native_chat_startup::{NativeChatStartupAgent, NativeStartupSkills},
    owner_ui_registry::RecordState,
    skill_runtime_binding::SkillRuntimeResources,
};
use local_ai_core::Sha256Digest;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[path = "skill_comparisons.rs"]
pub mod comparisons;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fork {
    chat_id: String,
    name: String,
    version: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publish {
    chat_id: String,
    name: String,
    revision: Sha256Digest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Compare {
    chat_id: String,
    name: String,
    revision: Sha256Digest,
    cases: Vec<comparisons::NativeSkillComparisonCase>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeComparison {
    id: String,
}

type Reply = (u16, Value);
fn failure(code: u16, message: &str) -> Reply {
    (code, json!({"error":message}))
}

fn resources(agent: &NativeChatStartupAgent) -> std::io::Result<Option<SkillRuntimeResources>> {
    match &agent.resources.skills {
        NativeStartupSkills::Disabled => Ok(None),
        NativeStartupSkills::Selected {
            library,
            published,
            alias_root,
            staged,
            extend_instructions,
        } => SkillRuntimeResources::select(
            library,
            None,
            Some(published),
            *staged,
            *extend_instructions,
        )
        .and_then(|r| r.with_alias_root(alias_root))
        .map(Some),
    }
}

impl OwnerApi {
    pub(super) fn skills_available(&self) -> bool {
        self.runtime_roster().is_some_and(|roster| {
            roster
                .agents
                .get(&roster.default_agent_id)
                .is_some_and(|agent| resources(agent).is_ok_and(|r| r.is_some()))
        })
    }

    pub(in crate::service) fn skills_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> Reply {
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        let mut operation = None;
        let mut chat_id = None;
        let mut comparison = None;
        let inventory;
        if path == "/api/skills" {
            if method != "GET" {
                return failure(405, "Use GET for the skill inventory");
            }
            if !query.is_empty() {
                return failure(400, "The skill inventory has no query fields");
            }
            inventory = true;
        } else if let Some(rest) = path.strip_prefix("/api/chat/") {
            if method != "GET" {
                return failure(405, "Use GET for chat skills");
            }
            let Some((id, suffix)) = rest.split_once('/') else {
                return failure(404, "Unknown skills route");
            };
            if id.is_empty() || id.contains('%') {
                return failure(400, "Invalid chat identity");
            }
            chat_id = Some(id.to_owned());
            inventory = suffix == "skills";
            match suffix {
                "skills" if query.is_empty() => (),
                "skill-drafts" => match draft_query(query) {
                    Ok(Some(name)) => operation = Some(OwnerRequest::Inspect { name }),
                    Ok(None) => operation = Some(OwnerRequest::List),
                    Err(()) => return failure(400, "Use one skill name for draft inspection"),
                },
                _ => return failure(404, "Unknown skills route"),
            }
        } else {
            if method != "POST" {
                return failure(405, "Use POST for skill changes");
            }
            if !query.is_empty() {
                return failure(400, "Use a JSON body for skill changes");
            }
            inventory = false;
            match path {
                "/api/skill-drafts/fork" => {
                    let Ok(request) = serde_json::from_slice::<Fork>(body) else {
                        return failure(422, "Invalid skill fork request");
                    };
                    chat_id = Some(request.chat_id);
                    operation = Some(OwnerRequest::Fork {
                        name: request.name,
                        version: request.version,
                    });
                }
                "/api/skill-drafts/publish" => {
                    let Ok(request) = serde_json::from_slice::<Publish>(body) else {
                        return failure(422, "Invalid skill publication request");
                    };
                    chat_id = Some(request.chat_id);
                    operation = Some(OwnerRequest::Publish {
                        name: request.name,
                        revision: request.revision,
                    });
                }
                "/api/skill-drafts/compare" => {
                    let Ok(request) = serde_json::from_slice::<Compare>(body) else {
                        return failure(422, "Invalid skill comparison request");
                    };
                    chat_id = Some(request.chat_id.clone());
                    comparison = Some(request);
                }
                "/api/skill-drafts/compare/resume" => {
                    let Ok(request) = serde_json::from_slice::<ResumeComparison>(body) else {
                        return failure(422, "Invalid skill comparison resume request");
                    };
                    let Some(service) = self.skill_comparisons.lock().ok().and_then(|s| s.clone())
                    else {
                        return failure(
                            503,
                            "Native paired skill comparison execution is not attached",
                        );
                    };
                    return match service.resume(&request.id) {
                        Ok(value) => (202, value),
                        Err(error) => failure(422, &error.to_string()),
                    };
                }
                _ => return failure(404, "Unknown skills route"),
            }
        }
        // Keep retirement and model selection stable across exact-revision writes.
        let Ok(_gate) = self.ingress_gate.lock() else {
            return failure(503, "Chat lifecycle unavailable");
        };
        let Some(roster) = self.runtime_roster() else {
            return failure(503, "Native agent selections are not attached");
        };
        let mut chat_root: Option<PathBuf> = None;
        let agent = if let Some(id) = chat_id.as_deref() {
            let Ok(registry) = self.registry.lock() else {
                return failure(503, "Chat metadata unavailable");
            };
            let Ok(chat) = registry.chat(id) else {
                return failure(404, "Chat unavailable");
            };
            if chat.state == RecordState::Deleted || chat.host_id != self.host_id {
                return failure(404, "Chat unavailable");
            }
            let Some(agent) = roster.agents.get(&chat.agent_id) else {
                return failure(409, "This chat's native agent is not attached");
            };
            if chat.model.as_ref() != Some(&agent.model) {
                return failure(409, "This chat's exact model selection is not attached");
            }
            chat_root = registry.chat_resource_root(id).ok();
            agent
        } else {
            let Some(agent) = roster.agents.get(&roster.default_agent_id) else {
                return failure(503, "Default native agent unavailable");
            };
            agent
        };
        let selected = match resources(agent) {
            Ok(Some(r)) => r,
            Ok(None) if inventory => {
                return (
                    200,
                    json!({"runner":null,"skills":[],"catalog_available":false}),
                );
            }
            Ok(None) => return failure(503, "Skills are disabled for this native agent"),
            Err(_) => return failure(503, "Selected native skill resources could not be verified"),
        };
        let drafts = chat_root.as_ref().map(|r| r.join("skill-drafts"));
        if inventory {
            return match skill_inventory(
                &selected,
                drafts.as_deref(),
                &agent.runtime_manifest.sha256.to_string(),
            ) {
                Ok(value) => (200, value),
                Err(_) => (
                    200,
                    json!({"runner":agent.runtime_manifest.sha256,"skills":[],"catalog_available":false}),
                ),
            };
        }
        let Some(root) = chat_root else {
            return failure(404, "Chat custody unavailable");
        };
        let drafts = root.join("skill-drafts");
        if method == "POST"
            && super::chat_control::prepare_chat_root(&self.platform_root, &root).is_err()
        {
            return failure(409, "Chat custody could not be verified");
        }
        if root.exists() && local_ai_host::filesystem::Root::open(&root).is_err()
            || drafts.exists() && local_ai_host::filesystem::Root::open(&drafts).is_err()
        {
            return failure(409, "Chat skill custody could not be verified");
        }
        if let Some(request) = comparison {
            let Some(service) = self.skill_comparisons.lock().ok().and_then(|s| s.clone()) else {
                return failure(
                    503,
                    "Native paired skill comparison execution is not attached; no comparison was queued",
                );
            };
            return match service.queue(
                request.chat_id,
                drafts,
                selected.library().to_path_buf(),
                selected
                    .published()
                    .expect("selected publication root")
                    .to_path_buf(),
                agent.clone(),
                request.name,
                request.revision,
                request.cases,
            ) {
                Ok(value) => (202, value),
                Err(error) => failure(422, &error.to_string()),
            };
        }
        let Some(operation) = operation else {
            return failure(422, "Choose a skill operation");
        };
        let inspected = matches!(operation, OwnerRequest::Inspect { .. });
        match builder::owner_request(
            &drafts,
            selected.published().expect("selected publication root"),
            selected.library(),
            operation,
        ) {
            Ok(mut value) => {
                if inspected {
                    let original = value
                        .as_object_mut()
                        .and_then(|v| v.remove("original"))
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    value["diff"] = json!(draft_diff(
                        &original,
                        value["text"].as_str().unwrap_or_default(),
                        !value["baseline"].is_null()
                    ));
                    if !value["baseline"].is_null() {
                        value["comparison"] =
                            match self.skill_comparisons.lock().ok().and_then(|s| s.clone()) {
                                Some(service) => {
                                    match serde_json::from_value(value["revision"].clone())
                                        .ok()
                                        .and_then(|revision| {
                                            service
                                                .find(
                                                    chat_id.as_deref().unwrap_or_default(),
                                                    value["name"].as_str().unwrap_or_default(),
                                                    revision,
                                                )
                                                .ok()
                                                .flatten()
                                        }) {
                                        Some(comparison) => comparison,
                                        None => Value::Null,
                                    }
                                }
                                None => Value::Null,
                            };
                    }
                }
                (200, value)
            }
            Err(error) => failure(422, &error.to_string()),
        }
    }
}

fn skill_inventory(
    selected: &SkillRuntimeResources,
    drafts: Option<&Path>,
    runner: &str,
) -> Result<Value, crate::cumulative_skills::SkillError> {
    let mut catalog = SkillCatalog::open(selected.library())?;
    if let Some(drafts) = drafts {
        catalog.extend_from(&drafts.join("chat-skills"))?;
    }
    if let Some(published) = selected.published() {
        catalog.extend_from(published)?;
    }
    let mut rows = BTreeMap::<String, Value>::new();
    for package in catalog.library.packages {
        let row = rows
            .entry(package.name.clone())
            .or_insert_with(|| json!({"name":package.name,"versions":[]}));
        row["versions"]
            .as_array_mut()
            .expect("version array")
            .push(json!(package.version));
        row["default_version"] = json!(package.version);
        row["description"] = json!(package.description);
        row["revisable"] = json!(
            package.source == "model-authored-workflow" && !package.version.starts_with("draft-")
        );
    }
    Ok(
        json!({"runner":runner,"skills":rows.into_values().collect::<Vec<_>>(),"catalog_available":true}),
    )
}

fn draft_query(query: &str) -> Result<Option<String>, ()> {
    if query.is_empty() {
        return Ok(None);
    }
    if query.len() > 512 || query.contains('&') {
        return Err(());
    }
    let (key, value) = query.split_once('=').ok_or(())?;
    if key != "name" {
        return Err(());
    }
    let mut bytes = Vec::new();
    let mut chars = value.bytes();
    while let Some(byte) = chars.next() {
        bytes.push(match byte {
            b'%' => {
                let hex = |b: u8| (b as char).to_digit(16).ok_or(());
                (hex(chars.next().ok_or(())?)? * 16 + hex(chars.next().ok_or(())?)?) as u8
            }
            b'+' => b' ',
            byte => byte,
        });
    }
    let name = String::from_utf8(bytes).map_err(|_| ())?;
    if name.is_empty()
        || name.len() > 64
        || !name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
    {
        return Err(());
    }
    Ok(Some(name))
}

fn draft_diff(original: &str, text: &str, baseline: bool) -> String {
    if original.lines().eq(text.lines()) {
        return String::new();
    }
    let original: Vec<_> = original.lines().collect();
    let text: Vec<_> = text.lines().collect();
    // Bound memory/time linearly even for large JSON drafts. Preserve unchanged
    // outer context while displaying all edited lines in a single valid hunk.
    let prefix = original
        .iter()
        .zip(&text)
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = original[prefix..]
        .iter()
        .rev()
        .zip(text[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let start = prefix.saturating_sub(3);
    let context = suffix.min(3);
    let old_count = original.len() - suffix + context - start;
    let new_count = text.len() - suffix + context - start;
    let mut result = format!(
        "--- {}\n+++ Draft\n@@ -{},{} +{},{} @@",
        if baseline {
            "Installed version"
        } else {
            "Template"
        },
        if old_count == 0 { 0 } else { start + 1 },
        old_count,
        if new_count == 0 { 0 } else { start + 1 },
        new_count,
    );
    for line in &original[start..prefix] {
        result.push_str(&format!("\n {line}"));
    }
    for line in &original[prefix..original.len() - suffix] {
        result.push_str(&format!("\n-{line}"));
    }
    for line in &text[prefix..text.len() - suffix] {
        result.push_str(&format!("\n+{line}"));
    }
    for line in &original[original.len() - suffix..original.len() - suffix + context] {
        result.push_str(&format!("\n {line}"));
    }
    result
}

#[cfg(test)]
#[path = "native_skills_ui.rs"]
mod tests;
