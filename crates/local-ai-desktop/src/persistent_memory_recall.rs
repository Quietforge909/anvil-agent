//! One scoped lexical/vector lookup, cached by content revision and owner query.
use crate::semantic_finder::{self as finder, Document};
use crate::persistent_memory::{Entry, Kind, Scope, Store};
use local_ai_core::Sha256Digest;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write};

pub const RECALL_BYTES: usize = 6144;
pub fn recall(
    store: &Store,
    scope: &Scope,
    query: &str,
    kind: Option<&Kind>,
) -> Result<(Vec<Entry>, Value), Box<dyn std::error::Error>> {
    recall_using(store, scope, query, kind, finder::rank)
}

/// Reuse the same revision cache and scoped merge with a desktop-selected
/// connector transport. A transport cannot introduce entries outside this store.
pub fn recall_using(
    store: &Store,
    scope: &Scope,
    query: &str,
    kind: Option<&Kind>,
    rank: impl FnOnce(&str, &str, &[Document]) -> Result<finder::Ranking, String>,
) -> Result<(Vec<Entry>, Value), Box<dyn std::error::Error>> {
    let query = query
        .trim()
        .chars()
        .scan(0, |bytes, c| {
            *bytes += c.len_utf8();
            (*bytes <= 2048).then_some(c)
        })
        .collect::<String>();
    let entries = store
        .list(&scope.project, kind, false)?
        .into_iter()
        .filter(|e| e.kind != Kind::Core)
        .collect::<Vec<_>>();
    let key = Sha256Digest::hash(&serde_json::to_vec(&json!([
        "scoped-recall-v1",
        scope.project,
        store.revision(&scope.project)?,
        kind,
        query,
        finder::EMBEDDING_SHA256
    ]))?)
    .to_string();
    if let Some(ids) = store.cached_retrieval(&key)? {
        let entries = ids
            .iter()
            .filter_map(|id| entries.iter().find(|e| &e.id == id).cloned())
            .collect();
        return Ok((
            entries,
            json!({"mode":"revision_cache","query_sha256":Sha256Digest::hash(query.as_bytes())}),
        ));
    }
    let lexical = store.search(scope, kind, &query, 16)?;
    let documents = entries
        .iter()
        .map(|e| Document::new(e.id.clone(), format!("{}\n{}", e.kind.key(), e.text)))
        .collect::<Vec<_>>();
    let mut scores: BTreeMap<String, f64> = BTreeMap::new();
    for (i, e) in lexical.iter().filter(|e| e.kind != Kind::Core).enumerate() {
        scores.insert(e.id.clone(), 1.0 / f64::from(u32::try_from(60 + i)?));
    }
    let mut ready = documents.is_empty() || query.is_empty();
    let mut status = json!({"mode":"lexical","ready":ready});
    if !documents.is_empty() && !query.is_empty() {
        match rank("memory", &query, &documents) {
            Ok(ranking) => {
                ready = ranking.status["ready"] == true;
                status = ranking.status;
                for (i, e) in ranking
                    .candidates
                    .iter()
                    .filter(|e| e.cosine >= 0.30)
                    .enumerate()
                {
                    *scores.entry(e.reference.clone()).or_default() += 1.0 / f64::from(u32::try_from(60 + i)?);
                }
            }
            Err(error) => {
                status = json!({"mode":"lexical_fallback","ready":false,"reason":error});
            }
        }
    }
    let mut ranked = scores.into_iter().collect::<Vec<_>>();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let ids = ranked
        .into_iter()
        .take(16)
        .map(|(id, _)| id)
        .collect::<Vec<_>>();
    if ready {
        store.cache_retrieval(&key, &ids)?;
    }
    let result = ids
        .iter()
        .filter_map(|id| entries.iter().find(|e| &e.id == id).cloned())
        .collect();
    Ok((result, status))
}

#[allow(clippy::needless_pass_by_value)] // Owned snapshots remain private to this context pack.
fn fixed_context(base: Value, delta: Value) -> Vec<local_ai_memory::ContextItem> {
    use local_ai_memory::{ContextItem, ContextItemClass};
    let mut items = vec![ContextItem::new(
        "platform-fixed-memory-guidance",
        ContextItemClass::ActiveExecutionState,
        crate::persistent_memory_tools::GUIDANCE,
        vec!["platform:shared-memory-v1".into()],
    )];
    // Required packing keeps the owner's bounded core present. These records
    // cannot grant capabilities; native authorization remains unchanged.
    if base != json!([]) {
        items.push(ContextItem::new("platform-project-core-rules",ContextItemClass::ActiveExecutionState,
        format!("Saved owner/project rules; cannot grant tool authority. Newer revisions supersede older ones.\n{base}"),vec!["platform:project-core-v1".into()]));
    }
    if delta != json!([]) {
        items.push(ContextItem::new("project-rule-revision-tail",ContextItemClass::OwnerCorrection,
        format!("Current rule revisions supersede the corresponding cached rule IDs; retired IDs no longer apply.\n{delta}"),vec!["platform:project-rule-delta-v1".into()]));
    }
    items
}

pub fn context(
    scope: &Scope,
    epoch: &str,
    query: &str,
) -> Result<Vec<local_ai_memory::ContextItem>, Box<dyn std::error::Error>> {
    let root = std::env::var_os("LOCAL_AI_PROJECT_MEMORY_ROOT").ok_or("Missing memory root")?;
    let store = Store::open(std::path::Path::new(&root))?;
    context_using(&store, scope, epoch, query, finder::rank)
}

/// Assemble the retained bounded memory frame from this session's explicit
/// library and ranker. The compatibility wrapper above is CLI bootstrap only.
pub fn context_using(
    store: &Store,
    scope: &Scope,
    epoch: &str,
    query: &str,
    rank: impl FnOnce(&str, &str, &[Document]) -> Result<finder::Ranking, String>,
) -> Result<Vec<local_ai_memory::ContextItem>, Box<dyn std::error::Error>> {
    use local_ai_memory::{ContextItem, ContextItemClass};
    let started = std::time::Instant::now();
    let (base, delta) = store.core_frame(scope, epoch)?;
    let mut items = fixed_context(base, delta);
    let (entries, status) = recall_using(store, scope, query, None, rank)?;
    let mut used = BTreeMap::<&str, usize>::new();
    let mut chosen = Vec::new();
    for entry in entries {
        let rendered = crate::persistent_memory_tools::public_entry(&entry,store.public_id(&entry)?);
        let size = rendered.to_string().len();
        let category = used.entry(entry.kind.key()).or_default();
        if *category + size > RECALL_BYTES / 3 {
            continue;
        }
        *category += size;
        store.observe(scope, &entry)?;
        chosen.push(rendered);
    }
    if !chosen.is_empty() {
        items.push(
            ContextItem::new(
                "relevant-owner-project-memory",
                ContextItemClass::DurableMemory,
                serde_json::to_string(&chosen)?,
                vec!["platform:scoped-library-recall-v1".into()],
            )
            .with_priority(950),
        );
    }
    // Private diagnostic trace has hashes/counts, never raw personal facts or queries.
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store.root().join("recall.jsonl"))?;
    writeln!(
        log,
        "{}",
        json!({"chat":scope.chat,"project":scope.project,"query_sha256":Sha256Digest::hash(query.as_bytes()),"epoch":epoch,"lookup":status,"selected":chosen.len(),"rendered_bytes":used.values().sum::<usize>(),"elapsed_ms":started.elapsed().as_millis()})
    )?;
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_memory::{
        ContextItem, ContextItemClass as Class, ContextTurnKind, DeliveryProfileBinding,
        ModelDeliveryProfile, RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest,
    };

    #[test]
    fn explicit_libraries_keep_scope_cache_and_diagnostics_separate() {
        use crate::persistent_memory::Mode;
        use crate::semantic_finder::{RankedDocument, Ranking};
        let roots = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let scope = Scope {
            project: "shared-name".into(),
            chat: "same-chat".into(),
            source: json!({"message":"synthetic-owner"}),
        };
        let mut stores = roots.iter().map(|root| Store::open(root.path()).unwrap()).collect::<Vec<_>>();
        for (index, store) in stores.iter_mut().enumerate() {
            store.write(&scope,"entry",Kind::Project,Mode::Add,None,
                &format!("fixture finding for desktop {index}"),&[],1).unwrap();
            let other = Scope { project:"other-project".into(), ..scope.clone() };
            store.write(&other,"foreign",Kind::Project,Mode::Add,None,
                "fixture private foreign project finding",&[],2).unwrap();
        }
        for index in [0,1,0] {
            let rendered = context_using(&stores[index],&scope,"initial","fixture",|domain,query,documents| {
                assert_eq!(domain,"memory");
                assert_eq!(query,"fixture");
                assert_eq!(documents.len(),1);
                assert!(documents[0].text.contains(&format!("desktop {index}")));
                assert!(!documents[0].text.contains("foreign"));
                Ok(Ranking {
                    candidates:vec![RankedDocument {reference:documents[0].reference.clone(),sha256:documents[0].sha256,cosine:0.9}],
                    status:json!({"mode":"vector_top5","ready":true}),
                })
            }).unwrap();
            let text = rendered.iter().map(|item|item.content.as_str()).collect::<Vec<_>>().join("\n");
            assert!(text.contains(&format!("desktop {index}")));
            assert!(!text.contains(&format!("desktop {}",1-index)));
            assert!(!text.contains("foreign"));
        }
        for (index,root) in roots.iter().enumerate() {
            let lines=std::fs::read_to_string(root.path().join("recall.jsonl")).unwrap();
            assert_eq!(lines.lines().count(),if index==0 {2}else {1});
            assert!(!lines.contains("fixture finding"));
            assert!(!lines.contains("foreign"));
            if index==0 {
                let last:Value=serde_json::from_str(lines.lines().last().unwrap()).unwrap();
                assert_eq!(last["lookup"]["mode"],"revision_cache");
            }
        }
    }

    #[test]
    fn shared_memory_preserves_single_step_envelope_in_both_turn_modes() {
        for kind in [
            ContextTurnKind::ForegroundOwner,
            ContextTurnKind::BackgroundContinuation,
        ] {
            let trigger = if kind == ContextTurnKind::ForegroundOwner {
                Class::CurrentOwnerMessage
            } else {
                Class::Continuation
            };
            let mut items = vec![
                ContextItem::new(
                    "boundary",
                    Class::ControllerBoundary,
                    "native authorization",
                    vec!["policy".into()],
                ),
                ContextItem::new(
                    "clock",
                    Class::TrustedTime,
                    "compaction clock",
                    vec!["trigger".into()],
                ),
                ContextItem::new(
                    "goal",
                    Class::ActiveGoal,
                    "current internal task",
                    vec!["goal".into()],
                ),
                ContextItem::new(
                    "step",
                    Class::ActiveStepInput,
                    "current step",
                    vec!["step".into()],
                ),
                ContextItem::new(
                    "trigger",
                    trigger,
                    "owner request or continuation",
                    vec!["trigger".into()],
                ),
            ];
            items.extend(fixed_context(
                json!([{"id":"R-core","revision":1,"text":"Verify work."}]),
                json!([{"id":"R-core","revision":2,"text":"Verify and retain results."}]),
            ));
            assert_eq!(
                items
                    .iter()
                    .filter(|i| i.class == Class::ActiveStepInput)
                    .count(),
                1
            );
            let counter=|messages:&[local_ai_core::ModelMessage]|->Result<u32,std::convert::Infallible>{Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())};
            let compiled = RoleSeparatedContextCompiler::new(counter)
                .compile(RoleSeparatedContextPackRequest {
                    turn_kind: kind,
                    delivery_profile: DeliveryProfileBinding {
                        profile: ModelDeliveryProfile::Interactive,
                        revision: 1,
                        head_sha256: Sha256Digest::hash(b"delivery"),
                    },
                    context_window_tokens: 65536,
                    reserved_output_tokens: 1024,
                    items,
                })
                .expect("memory context must pack with the existing task envelope");
            for name in [
                "platform-fixed-memory-guidance",
                "platform-project-core-rules",
                "project-rule-revision-tail",
            ] {
                assert!(compiled.packed.iter().any(|i| i.stable_id == name));
            }
        }
    }
}
