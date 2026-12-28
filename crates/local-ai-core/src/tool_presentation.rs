//! Immutable per-session presentation settings. These switches confer no authority.
//!
//! A scoped caller never inherits presentation switches from another process/session.
//! Unscoped historical callers retain their original environment behavior.
use crate::Sha256Digest;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell, collections::BTreeMap, env::VarError, ffi::OsString, marker::PhantomData,
    rc::Rc, sync::Arc,
};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SchemaMode {
    Current,
    Single,
    Requested,
}
impl SchemaMode {
    fn wire(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Single => "single",
            Self::Requested => "requested",
        }
    }
}

/// Only presentation keys belong here. Paths, secrets, permissions, goal authority,
/// model routing and network settings must be explicitly bound by their owners.
pub const ENV_KEYS: &[&str] = &[
    "LOCAL_AI_TOOL_SCHEMA_MODE",
    "LOCAL_AI_TOOL_MEMORY_MODE",
    "LOCAL_AI_TOOL_GUIDE_FORMAT",
    "LOCAL_AI_CONTEXT_REUSE_MODE",
    "LOCAL_AI_LIVE_CACHE_LAYOUT",
    "LOCAL_AI_COMPLETE_TOOL_OVERVIEW",
    "LOCAL_AI_SIMPLE_FILE_DRAFTS",
    "LOCAL_AI_SHORT_REFERENCES",
    "LOCAL_AI_STABLE_STATE_FRAMES",
    "LOCAL_AI_IMMUTABLE_HISTORY_CAPSULES",
    "LOCAL_AI_COMPACT_CONTINUATION_RECEIPT",
    "LOCAL_AI_STABLE_COMPUTE_GUIDANCE",
    "LOCAL_AI_DIRECT_CATALOG_LOAD",
    "LOCAL_AI_AUTO_LOAD_ON_MISS",
    "LOCAL_AI_AUTO_EXECUTE_ON_LOAD",
    "LOCAL_AI_TOOL_SLOT_REPLACEMENT",
    "LOCAL_AI_TOOL_SLOT_LIMIT",
    "LOCAL_AI_RETAIN_LOADED_TOOL",
    "LOCAL_AI_UNLOAD_SUCCESS",
    "LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS",
    "LOCAL_AI_TOOL_ARGUMENT_STYLE",
    "LOCAL_AI_GATE4_CHECKLIST_ENABLED",
    "LOCAL_AI_CACHE_STATE_LAYOUT",
    "LOCAL_AI_COMPACT_TOOL_SCHEMAS",
    "LOCAL_AI_TOOL_CALL_SYNTAX",
    "LOCAL_AI_TOOL_WORDING_PROFILE",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
enum Setting {
    Flag(bool),
    Choice(String),
    Count(u8),
    Domains(Vec<String>),
}
impl Setting {
    fn wire(&self) -> String {
        match self {
            Self::Flag(value) => if *value { "1" } else { "0" }.into(),
            Self::Choice(value) => value.clone(),
            Self::Count(value) => value.to_string(),
            Self::Domains(value) => value.join(","),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolPresentationIdentity {
    pub id: String,
    pub source_sha256: Sha256Digest,
    pub settings_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolPresentationSettings {
    identity: ToolPresentationIdentity,
    // Private and validated: arbitrary environment values cannot enter a scope.
    values: BTreeMap<String, Setting>,
}

#[derive(Debug, Error)]
pub enum ToolPresentationError {
    #[error("Invalid presentation profile: {0}")]
    Invalid(&'static str),
    #[error("Invalid presentation value for {0}")]
    Value(String),
    #[error("Presentation profile identity changed")]
    Identity,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl ToolPresentationSettings {
    /// Uses the exact accepted original-compact defaults; explicitly supplied values
    /// may vary presentation in a retained comparison. Schema selection is explicit.
    pub fn from_behavior_manifest(
        raw: &[u8],
        schema: SchemaMode,
    ) -> Result<Self, ToolPresentationError> {
        let accepted: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../config/prompt-cache/stable-history-v1.json"
        ))?;
        let supplied: serde_json::Value = serde_json::from_slice(raw)?;
        let id = supplied
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty() && v.len() <= 128 && !v.chars().any(char::is_control))
            .ok_or(ToolPresentationError::Invalid("profile id"))?
            .to_owned();
        let mut values = BTreeMap::new();
        for document in [&accepted, &supplied] {
            let environment = document
                .get("environment")
                .and_then(|v| v.as_object())
                .ok_or(ToolPresentationError::Invalid("environment"))?;
            for (key, value) in environment {
                if !ENV_KEYS.contains(&key.as_str()) {
                    continue;
                }
                // Schema selection is a separate, explicit admission decision.
                if key == "LOCAL_AI_TOOL_SCHEMA_MODE" {
                    continue;
                }
                let value = value
                    .as_str()
                    .ok_or_else(|| ToolPresentationError::Value(key.clone()))?;
                values.insert(key.clone(), parse_setting(key, value)?);
            }
            if let Some(wire) = document.get("wire_projection") {
                for (field, key) in [
                    (
                        "deduplicate_continuation_receipt",
                        "LOCAL_AI_COMPACT_CONTINUATION_RECEIPT",
                    ),
                    (
                        "stable_compute_guidance",
                        "LOCAL_AI_STABLE_COMPUTE_GUIDANCE",
                    ),
                ] {
                    if let Some(value) = wire.get(field) {
                        values.insert(
                            key.into(),
                            Setting::Flag(
                                value
                                    .as_bool()
                                    .ok_or(ToolPresentationError::Invalid("wire switch"))?,
                            ),
                        );
                    }
                }
                if let Some(value) = wire.get("history_capsule_policy") {
                    if value.as_str() != Some("immutable-v1") {
                        return Err(ToolPresentationError::Invalid("history capsule policy"));
                    }
                    values.insert(
                        "LOCAL_AI_IMMUTABLE_HISTORY_CAPSULES".into(),
                        Setting::Flag(true),
                    );
                }
            }
        }
        values.insert(
            "LOCAL_AI_TOOL_SCHEMA_MODE".into(),
            Setting::Choice(schema.wire().into()),
        );
        let identity = ToolPresentationIdentity {
            id,
            source_sha256: Sha256Digest::hash(raw),
            settings_sha256: Sha256Digest::hash(&serde_json::to_vec(&values)?),
        };
        Ok(Self { identity, values })
    }
    pub fn identity(&self) -> &ToolPresentationIdentity {
        &self.identity
    }
    pub fn verify_source(&self, raw: &[u8]) -> Result<(), ToolPresentationError> {
        if Sha256Digest::hash(raw) != self.identity.source_sha256
            || Sha256Digest::hash(&serde_json::to_vec(&self.values)?)
                != self.identity.settings_sha256
        {
            return Err(ToolPresentationError::Identity);
        }
        Ok(())
    }
    pub fn enter(self: &Arc<Self>) -> Scope {
        enter(Some(Arc::clone(self)))
    }
    pub fn child_environment(&self) -> BTreeMap<OsString, OsString> {
        self.values
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v.wire())))
            .collect()
    }
}

fn parse_setting(key: &str, value: &str) -> Result<Setting, ToolPresentationError> {
    let choice = match key {
        "LOCAL_AI_TOOL_MEMORY_MODE" => Some(&["permanent"][..]),
        "LOCAL_AI_TOOL_GUIDE_FORMAT" => Some(&["compact", "full"][..]),
        "LOCAL_AI_CONTEXT_REUSE_MODE" => Some(&["stable", "off"][..]),
        "LOCAL_AI_LIVE_CACHE_LAYOUT" => Some(&["combined", "guide", "off"][..]),
        "LOCAL_AI_TOOL_SLOT_REPLACEMENT" => Some(&["lru", "explicit"][..]),
        "LOCAL_AI_UNLOAD_SUCCESS" => Some(&["selective", "all", "retain"][..]),
        "LOCAL_AI_TOOL_ARGUMENT_STYLE" => Some(&["named", "numbered", "readable"][..]),
        "LOCAL_AI_CACHE_STATE_LAYOUT" => Some(&["tail", "original"][..]),
        "LOCAL_AI_TOOL_CALL_SYNTAX" => Some(&["bare-pilot", "json"][..]),
        "LOCAL_AI_TOOL_WORDING_PROFILE" => Some(&["clean-wording-draft-v1", "original"][..]),
        _ => None,
    };
    if let Some(choices) = choice {
        return choices
            .contains(&value)
            .then(|| Setting::Choice(value.into()))
            .ok_or_else(|| ToolPresentationError::Value(key.into()));
    }
    if key == "LOCAL_AI_TOOL_SLOT_LIMIT" || key == "LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS" {
        let count = value.parse::<u8>().ok().filter(|n| {
            if key == "LOCAL_AI_TOOL_SLOT_LIMIT" {
                (1..=3).contains(n)
            } else {
                [1, 5].contains(n)
            }
        });
        return count
            .map(Setting::Count)
            .ok_or_else(|| ToolPresentationError::Value(key.into()));
    }
    if key == "LOCAL_AI_SHORT_REFERENCES" {
        let domains: Vec<_> = value.split(',').map(str::trim).map(str::to_owned).collect();
        let allowed = [
            "memory",
            "communication",
            "file-drafts",
            "research-sources",
            "research-notes",
            "artifacts",
            "skill-revisions",
            "credentials",
        ];
        if domains.iter().any(|v| !allowed.contains(&v.as_str())) {
            return Err(ToolPresentationError::Value(key.into()));
        }
        return Ok(Setting::Domains(domains));
    }
    match value {
        "1" => Ok(Setting::Flag(true)),
        "0" => Ok(Setting::Flag(false)),
        _ => Err(ToolPresentationError::Value(key.into())),
    }
}

thread_local! { static CURRENT: RefCell<Option<Arc<ToolPresentationSettings>>> = const { RefCell::new(None) }; }

/// A stack-bound scope, deliberately neither Send nor Sync.
pub struct Scope {
    previous: Option<Arc<ToolPresentationSettings>>,
    _thread_bound: PhantomData<Rc<()>>,
}
fn enter(settings: Option<Arc<ToolPresentationSettings>>) -> Scope {
    let previous = CURRENT.with(|current| current.replace(settings));
    Scope {
        previous,
        _thread_bound: PhantomData,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            current.replace(self.previous.take());
        });
    }
}

/// Capture before spawning any worker that renders tools/context, then run inside
/// that worker. Even a captured legacy scope clears an unrelated prior worker scope.
#[derive(Clone, Default)]
pub struct CapturedScope(Option<Arc<ToolPresentationSettings>>);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(CURRENT.with(|current| current.borrow().clone()))
    }
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = enter(self.0.clone());
        work()
    }
    pub fn identity(&self) -> Option<ToolPresentationIdentity> {
        self.0.as_ref().map(|v| v.identity.clone())
    }
}

pub fn var(key: &str) -> Result<String, VarError> {
    CURRENT.with(|current| match current.borrow().as_ref() {
        Some(settings) if ENV_KEYS.contains(&key) => settings
            .values
            .get(key)
            .map(Setting::wire)
            .ok_or(VarError::NotPresent),
        _ => std::env::var(key),
    })
}
pub fn var_os(key: &str) -> Option<OsString> {
    CURRENT.with(|current| match current.borrow().as_ref() {
        Some(settings) if ENV_KEYS.contains(&key) => {
            settings.values.get(key).map(|v| OsString::from(v.wire()))
        }
        _ => std::env::var_os(key),
    })
}
pub fn child_environment() -> Option<BTreeMap<OsString, OsString>> {
    CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .map(|settings| settings.child_environment())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settings(overview: bool) -> Arc<ToolPresentationSettings> {
        Arc::new(ToolPresentationSettings::from_behavior_manifest(
            &serde_json::to_vec(&serde_json::json!({"id":"test", "environment": {"LOCAL_AI_COMPLETE_TOOL_OVERVIEW": if overview { "1" } else { "0" }}})).unwrap(), SchemaMode::Requested).unwrap())
    }
    #[test]
    fn accepted_defaults_and_identity_are_explicit() {
        let raw = include_bytes!("../../../config/prompt-cache/stable-history-v1.json");
        let settings = Arc::new(
            ToolPresentationSettings::from_behavior_manifest(raw, SchemaMode::Requested).unwrap(),
        );
        settings.verify_source(raw).unwrap();
        assert!(settings.verify_source(b"changed").is_err());
        let _scope = settings.enter();
        assert_eq!(var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref(), Ok("requested"));
        assert_eq!(var("LOCAL_AI_TOOL_GUIDE_FORMAT").as_deref(), Ok("compact"));
        assert_eq!(
            var("LOCAL_AI_IMMUTABLE_HISTORY_CAPSULES").as_deref(),
            Ok("1")
        );
        assert_eq!(
            var("LOCAL_AI_TOOL_WORDING_PROFILE"),
            Err(VarError::NotPresent)
        );
        assert_eq!(child_environment().unwrap(), settings.child_environment());
    }
    #[test]
    fn nested_and_panicking_scopes_restore_exact_prior_binding() {
        let before = CapturedScope::capture().identity();
        let yes = settings(true);
        let no = settings(false);
        {
            let _outer = yes.enter();
            assert!(
                std::panic::catch_unwind(|| {
                    let _inner = no.enter();
                    assert_eq!(var("LOCAL_AI_COMPLETE_TOOL_OVERVIEW").as_deref(), Ok("0"));
                    panic!("fixture");
                })
                .is_err()
            );
            assert_eq!(var("LOCAL_AI_COMPLETE_TOOL_OVERVIEW").as_deref(), Ok("1"));
        }
        assert_eq!(CapturedScope::capture().identity(), before);
    }
    #[test]
    fn concurrent_conflicting_sessions_and_captured_workers_are_isolated() {
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [true, false]
            .into_iter()
            .map(|value| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let settings = settings(value);
                    let _scope = settings.enter();
                    let captured = CapturedScope::capture();
                    barrier.wait();
                    let expected = if value { "1" } else { "0" };
                    for _ in 0..100 {
                        assert_eq!(
                            var("LOCAL_AI_COMPLETE_TOOL_OVERVIEW").as_deref(),
                            Ok(expected)
                        );
                    }
                    std::thread::spawn(move || {
                        captured.run(|| {
                            assert_eq!(
                                var("LOCAL_AI_COMPLETE_TOOL_OVERVIEW").as_deref(),
                                Ok(expected)
                            );
                            assert_eq!(
                                var("LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS"),
                                Err(VarError::NotPresent)
                            );
                        })
                    })
                    .join()
                    .unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }
    #[test]
    fn scoped_defaults_ignore_conflicting_inherited_environment() {
        const MARKER: &str = "LOCAL_AI_PRESENTATION_FIXTURE_CHILD";
        if std::env::var_os(MARKER).is_some() {
            assert_eq!(
                std::env::var("LOCAL_AI_TOOL_WORDING_PROFILE").as_deref(),
                Ok("clean-wording-draft-v1")
            );
            let settings = settings(true);
            let _scope = settings.enter();
            assert_eq!(var("LOCAL_AI_TOOL_GUIDE_FORMAT").as_deref(), Ok("compact"));
            assert_eq!(
                var("LOCAL_AI_TOOL_WORDING_PROFILE"),
                Err(VarError::NotPresent)
            );
            assert_eq!(var_os("LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS"), None);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tool_presentation::tests::scoped_defaults_ignore_conflicting_inherited_environment", "--nocapture"])
            .env(MARKER, "1")
            .env("LOCAL_AI_TOOL_GUIDE_FORMAT", "full")
            .env("LOCAL_AI_TOOL_WORDING_PROFILE", "clean-wording-draft-v1")
            .env("LOCAL_AI_FIXED_HELPER_RECOMMENDATIONS", "5")
            .output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    #[test]
    fn legacy_lookup_preserved_and_invalid_values_rejected() {
        assert_eq!(
            var("LOCAL_AI_TOOL_GUIDE_FORMAT"),
            std::env::var("LOCAL_AI_TOOL_GUIDE_FORMAT")
        );
        assert_eq!(
            var_os("LOCAL_AI_TOOL_GUIDE_FORMAT"),
            std::env::var_os("LOCAL_AI_TOOL_GUIDE_FORMAT")
        );
        assert!(
            ToolPresentationSettings::from_behavior_manifest(
                br#"{"id":"bad","environment":{"LOCAL_AI_TOOL_SLOT_LIMIT":"99"}}"#,
                SchemaMode::Requested
            )
            .is_err()
        );
        assert!(
            ToolPresentationSettings::from_behavior_manifest(
                br#"{"id":"bad","environment":{"LOCAL_AI_TOOL_GUIDE_FORMAT":"compact-optimized"}}"#,
                SchemaMode::Requested
            )
            .is_err()
        );
    }
}
