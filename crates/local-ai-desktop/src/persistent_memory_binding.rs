//! Explicit memory execution selection, separate from presentation and inference.
use crate::{
    cumulative_context::{MemoryRanker, PersistentMemoryBinding},
    persistent_memory::{Kind, Mode, Scope as MemoryScope, Store},
    semantic_finder,
};
use serde_json::Value;
use std::{cell::Cell, marker::PhantomData, path::Path, rc::Rc};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

enum SelectedStore<'a> {
    Borrowed(&'a Store),
    Legacy(Store),
}
pub(crate) struct BoundLibrary<'a> {
    store: SelectedStore<'a>,
    pub(crate) project: String,
    rank: Option<&'a MemoryRanker<'a>>,
}
impl<'a> BoundLibrary<'a> {
    pub(crate) fn select(
        binding: PersistentMemoryBinding<'a>,
        fallback_project: &str,
    ) -> Result<Self> {
        let selection = match binding {
            PersistentMemoryBinding::Disabled => {
                return Err("Persistent memory is disabled for this session".into());
            }
            PersistentMemoryBinding::Selected {
                store,
                project,
                rank,
            } => Self {
                store: SelectedStore::Borrowed(store),
                project: project.to_owned(),
                rank: Some(rank),
            },
            PersistentMemoryBinding::LegacyEnvironment => {
                let root = std::env::var_os("LOCAL_AI_PROJECT_MEMORY_ROOT")
                    .ok_or("Memory store unavailable")?;
                Self {
                    store: SelectedStore::Legacy(Store::open(Path::new(&root))?),
                    project: std::env::var("LOCAL_AI_MEMORY_PROJECT")
                        .unwrap_or_else(|_| fallback_project.to_owned()),
                    rank: None,
                }
            }
        };
        if selection.project.is_empty() || selection.project.len() > 192 {
            return Err("Missing or invalid selected project memory scope".into());
        }
        Ok(selection)
    }
    pub(crate) fn store(&self) -> &Store {
        match &self.store {
            SelectedStore::Borrowed(store) => store,
            SelectedStore::Legacy(store) => store,
        }
    }
    pub(crate) fn recall(
        &self,
        scope: &MemoryScope,
        query: &str,
        kind: Option<&Kind>,
    ) -> Result<(Vec<crate::persistent_memory::Entry>, Value)> {
        if scope.project != self.project {
            return Err("Memory scope differs from the selected library project".into());
        }
        crate::persistent_memory_recall::recall_using(
            self.store(),
            scope,
            query,
            kind,
            |domain, query, documents| match self.rank {
                Some(rank) => rank(domain, query, documents),
                None => semantic_finder::rank(domain, query, documents),
            },
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write(
        &self,
        scope: &MemoryScope,
        request: &str,
        kind: Kind,
        mode: Mode,
        id: Option<&str>,
        text: &str,
        sources: &[String],
        now: i64,
    ) -> Result<Value> {
        if scope.project != self.project {
            return Err("Memory scope differs from the selected library project".into());
        }
        self.store()
            .write_selected(scope, request, kind, mode, id, text, sources, now)
    }
}

// Free schema/availability helpers need only this boolean, never an ambient path
// or a pointer with a session lifetime. Actual execution uses BoundLibrary above.
thread_local! { static AVAILABILITY: Cell<Option<bool>> = const { Cell::new(None) }; }
pub(crate) struct AvailabilityScope {
    previous: Option<bool>,
    _thread_bound: PhantomData<Rc<()>>,
}
fn enter_value(value: Option<bool>) -> AvailabilityScope {
    let previous = AVAILABILITY.with(|current| current.replace(value));
    AvailabilityScope {
        previous,
        _thread_bound: PhantomData,
    }
}
impl Drop for AvailabilityScope {
    fn drop(&mut self) {
        AVAILABILITY.with(|current| current.set(self.previous));
    }
}
pub(crate) fn enter(binding: PersistentMemoryBinding<'_>) -> AvailabilityScope {
    enter_value(match binding {
        PersistentMemoryBinding::LegacyEnvironment => None,
        PersistentMemoryBinding::Disabled => Some(false),
        PersistentMemoryBinding::Selected { .. } => Some(true),
    })
}
pub(crate) fn enabled() -> Option<bool> {
    AVAILABILITY.with(Cell::get)
}
#[derive(Clone, Copy)]
pub(crate) struct CapturedAvailability(Option<bool>);
impl CapturedAvailability {
    pub(crate) fn capture() -> Self {
        Self(enabled())
    }
    pub(crate) fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = enter_value(self.0);
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    fn memory_scope(project: &str, chat: &str) -> MemoryScope {
        MemoryScope {
            project: project.into(),
            chat: chat.into(),
            source: json!({"fixture":"native-selected-library"}),
        }
    }
    fn library(root: &Path) -> Store {
        let root = root.canonicalize().unwrap();
        Store::open(&root).unwrap()
    }
    #[test]
    fn selected_sessions_write_update_and_recall_only_their_actual_libraries() {
        let handles: Vec<_> = ["alpha", "bravo"]
            .into_iter()
            .map(|name| {
                std::thread::spawn(move || {
                    let temp = tempfile::tempdir().unwrap();
                    let store = Store::open_with_short_references(
                        &temp.path().canonicalize().unwrap(),
                        true,
                    )
                    .unwrap();
                    let ranked = Arc::new(AtomicUsize::new(0));
                    let calls = ranked.clone();
                    let rank = move |_: &str, _: &str, _: &[semantic_finder::Document]| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Err("explicit fixture lexical fallback".into())
                    };
                    let binding = PersistentMemoryBinding::Selected {
                        store: &store,
                        project: name,
                        rank: &rank,
                    };
                    let selected = BoundLibrary::select(binding, "wrong-legacy-project").unwrap();
                    assert!(std::ptr::eq(selected.store(), &store));
                    assert_eq!(selected.project, name);
                    let scope = memory_scope(name, &format!("chat-{name}"));
                    let saved = selected
                        .store()
                        .present_response(
                            &scope,
                            selected
                                .write(
                                    &scope,
                                    "add",
                                    Kind::Project,
                                    Mode::Add,
                                    None,
                                    &format!("{name} turbine threshold 17"),
                                    &[],
                                    1,
                                )
                                .unwrap(),
                        )
                        .unwrap();
                    let id = saved["id"].as_str().unwrap().to_owned();
                    assert_eq!(id, "R1");
                    let current = selected.store().read(&scope, &id).unwrap().unwrap();
                    assert_eq!(current.revision, 1);
                    let changed = selected
                        .write(
                            &scope,
                            "update",
                            Kind::Project,
                            Mode::Replace,
                            Some(&id),
                            &format!("{name} turbine threshold 29"),
                            &[],
                            2,
                        )
                        .unwrap();
                    assert_eq!(changed["revision"], 2);
                    let (entries, _) = selected
                        .recall(&scope, "turbine", Some(&Kind::Project))
                        .unwrap();
                    assert_eq!(entries.len(), 1);
                    assert!(entries[0].text.contains(name));
                    assert!(entries[0].text.contains("29"));
                    assert!(ranked.load(Ordering::SeqCst) > 0);
                    assert!(
                        selected
                            .recall(&memory_scope("other", "other-chat"), "turbine", None)
                            .is_err()
                    );
                    drop(selected);
                    drop(store);
                    let reopened = Store::open_with_short_references(
                        &temp.path().canonicalize().unwrap(),
                        true,
                    )
                    .unwrap();
                    assert_eq!(
                        reopened
                            .list(name, Some(&Kind::Project), false)
                            .unwrap()
                            .len(),
                        1
                    );
                    assert_eq!(reopened.read(&scope, &id).unwrap().unwrap().revision, 2);
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }
    #[test]
    fn disabled_selection_and_nested_availability_never_fall_back() {
        assert!(BoundLibrary::select(PersistentMemoryBinding::Disabled, "General").is_err());
        let before = enabled();
        {
            let _scope = enter(PersistentMemoryBinding::Disabled);
            assert!(!crate::persistent_memory_tools::enabled());
            assert!(crate::persistent_memory_tools::definition("memory.personal").is_none());
            let captured = CapturedAvailability::capture();
            std::thread::spawn(move || {
                captured.run(|| assert!(!crate::persistent_memory_tools::enabled()))
            })
            .join()
            .unwrap();
            assert!(
                std::panic::catch_unwind(|| {
                    let _nested = enter_value(Some(true));
                    assert!(crate::persistent_memory_tools::enabled());
                    panic!("fixture");
                })
                .is_err()
            );
            assert!(!crate::persistent_memory_tools::enabled());
        }
        assert_eq!(enabled(), before);
    }
    #[test]
    fn legacy_selection_retains_original_environment_contract_without_global_mutation() {
        const CHILD: &str = "LOCAL_AI_MEMORY_BINDING_FIXTURE_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let _scope = enter(PersistentMemoryBinding::LegacyEnvironment);
            assert!(crate::persistent_memory_tools::enabled());
            {
                let _disabled = enter(PersistentMemoryBinding::Disabled);
                assert!(!crate::persistent_memory_tools::enabled());
                assert!(
                    BoundLibrary::select(PersistentMemoryBinding::Disabled, "General").is_err()
                );
            }
            assert!(crate::persistent_memory_tools::enabled());
            let selected =
                BoundLibrary::select(PersistentMemoryBinding::LegacyEnvironment, "wrong-default")
                    .unwrap();
            assert_eq!(selected.store().root(), Path::new(&root));
            assert_eq!(selected.project, "legacy-project");
            let scope = memory_scope("legacy-project", "legacy-chat");
            selected
                .write(
                    &scope,
                    "legacy-write",
                    Kind::Personal,
                    Mode::Add,
                    None,
                    "Owner prefers concise graphs",
                    &[],
                    1,
                )
                .unwrap();
            assert_eq!(
                selected
                    .store()
                    .list("legacy-project", Some(&Kind::Personal), false)
                    .unwrap()
                    .len(),
                1
            );
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let result=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","persistent_memory_binding::tests::legacy_selection_retains_original_environment_contract_without_global_mutation"])
            .env(CHILD,&path).env("LOCAL_AI_PROJECT_MEMORY_ROOT",&path).env("LOCAL_AI_PROJECT_MEMORY","1").env("LOCAL_AI_MEMORY_PROJECT","legacy-project").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
}

/// Alias storage belongs to the already selected owner library, never a process-wide path.
pub(crate) fn document_references(binding:PersistentMemoryBinding<'_>)->local_ai_research::DocumentReferenceBinding {
    match binding {
        PersistentMemoryBinding::LegacyEnvironment=>local_ai_research::DocumentReferenceBinding::LegacyEnvironment,
        PersistentMemoryBinding::Disabled=>local_ai_research::DocumentReferenceBinding::Disabled,
        PersistentMemoryBinding::Selected{store,..}=>local_ai_research::DocumentReferenceBinding::Selected(store.root().to_path_buf()),
    }
}
