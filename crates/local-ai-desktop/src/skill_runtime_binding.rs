//! Explicit skill resources selected by the execution desktop, not inference.
//!
//! The scoped bridge serves existing schema/context functions without changing
//! process environment. Only a native worker holding a validated binding may
//! enter it. Legacy callers outside a scope keep their original selection.
use local_ai_host::{filesystem::Root, private_fs};
use std::{
    cell::RefCell,
    io,
    marker::PhantomData,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SkillRuntimeResources {
    library: PathBuf,
    drafts: Option<PathBuf>,
    published: Option<PathBuf>,
    alias_root: Option<PathBuf>,
    staged: bool,
    extend_instructions: bool,
}

impl SkillRuntimeResources {
    /// Select existing directories only. Provisioning and owner publication are
    /// separate operations; selection never creates or rewrites a skill.
    pub fn select(
        library: &Path,
        drafts: Option<&Path>,
        published: Option<&Path>,
        staged: bool,
        extend_instructions: bool,
    ) -> io::Result<Self> {
        let value = Self {
            library: directory(library, false)?,
            drafts: drafts.map(|p| directory(p, true)).transpose()?,
            published: published.map(|p| directory(p, true)).transpose()?,
            alias_root: None,
            staged,
            extend_instructions,
        };
        if value.drafts.as_ref().is_some_and(|p| p == &value.library)
            || value
                .published
                .as_ref()
                .is_some_and(|p| p == &value.library)
            || value.drafts.is_some() && value.drafts == value.published
        {
            return Err(invalid(
                "Skill library, chat drafts and published resources must be distinct",
            ));
        }
        Ok(value)
    }

    pub fn with_alias_root(mut self, root: &Path) -> io::Result<Self> {
        self.alias_root = Some(directory(root, true)?);
        Ok(self)
    }

    pub fn verify(&self) -> io::Result<()> {
        directory(&self.library, false)?;
        if let Some(path) = &self.drafts {
            directory(path, true)?;
        }
        if let Some(path) = &self.published {
            directory(path, true)?;
        }
        if let Some(path) = &self.alias_root {
            directory(path, true)?;
        }
        Ok(())
    }
    pub fn library(&self) -> &Path {
        &self.library
    }
    pub fn drafts(&self) -> Option<&Path> {
        self.drafts.as_deref()
    }
    pub fn published(&self) -> Option<&Path> {
        self.published.as_deref()
    }
    pub fn staged(&self) -> bool {
        self.staged
    }
    pub fn extend_instructions(&self) -> bool {
        self.extend_instructions
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn directory(path: &Path, private: bool) -> io::Result<PathBuf> {
    if !path.is_absolute()
        || !local_ai_host::is_canonical_path(path)?
        || !path.is_dir()
        || private && !private_fs::is_owner_private(path)?
    {
        return Err(invalid(
            "Select an existing canonical skill directory with appropriate custody",
        ));
    }
    Root::open(path).map_err(io::Error::other)?;
    Ok(path.to_path_buf())
}

/// Explicit disabled selection never inherits an old process's skill paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SkillRuntimeBinding {
    Disabled,
    Selected(Arc<SkillRuntimeResources>),
}

thread_local! {
    static CURRENT: RefCell<Option<SkillRuntimeBinding>> = const { RefCell::new(None) };
}

/// Thread-bound by construction. Nested callbacks and unwinding restore the
/// previous selection; different native chat workers cannot overwrite it.
pub struct Scope {
    previous: Option<SkillRuntimeBinding>,
    _thread_bound: PhantomData<Rc<()>>,
}
impl SkillRuntimeBinding {
    /// Selection identity only. Exact package revisions remain in the existing
    /// catalog/activation evidence; changing a package does not relabel it.
    pub fn identity(&self) -> local_ai_core::Sha256Digest {
        let value = match self {
            Self::Disabled => serde_json::json!({"version":1,"kind":"disabled"}),
            Self::Selected(resources) => serde_json::json!({"version":1,"kind":"selected",
                "library":resources.library,"drafts":resources.drafts,
                "published":resources.published,"alias_root":resources.alias_root,
                "staged":resources.staged,"extend_instructions":resources.extend_instructions}),
        };
        local_ai_core::Sha256Digest::hash(&serde_json::to_vec(&value).expect("typed skill selection"))
    }
    pub fn enter(&self) -> io::Result<Scope> {
        if let Self::Selected(resources) = self {
            resources.verify()?;
        }
        let previous = CURRENT.with(|slot| slot.replace(Some(self.clone())));
        Ok(Scope {
            previous,
            _thread_bound: PhantomData,
        })
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|slot| slot.replace(self.previous.take()));
    }
}

/// None denotes a historical caller, not an absent native capability.
pub fn current() -> Option<SkillRuntimeBinding> {
    CURRENT.with(|slot| slot.borrow().clone())
}

#[derive(Clone)]
pub struct CapturedScope(Option<SkillRuntimeBinding>, crate::cumulative_skills::SchemaSelection);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(current(), crate::cumulative_skills::schema_selection())
    }
    pub fn run<T>(&self, operation: impl FnOnce() -> T) -> T {
        let _schema = crate::cumulative_skills::SchemaScope::selected(self.1);
        let previous = CURRENT.with(|slot| slot.replace(self.0.clone()));
        let _scope = Scope {
            previous,
            _thread_bound: PhantomData,
        };
        operation()
    }
}

pub fn library() -> Option<PathBuf> {
    match current() {
        Some(SkillRuntimeBinding::Selected(value)) => Some(value.library.clone()),
        Some(SkillRuntimeBinding::Disabled) => None,
        None => std::env::var_os("LOCAL_AI_SKILL_LIBRARY").map(PathBuf::from),
    }
}
pub fn drafts() -> Option<PathBuf> {
    match current() {
        Some(SkillRuntimeBinding::Selected(value)) => value.drafts.clone(),
        Some(SkillRuntimeBinding::Disabled) => None,
        None => std::env::var_os("LOCAL_AI_DESKTOP_SKILL_DRAFTS").map(PathBuf::from),
    }
}
pub fn published() -> Option<PathBuf> {
    match current() {
        Some(SkillRuntimeBinding::Selected(value)) => value.published.clone(),
        Some(SkillRuntimeBinding::Disabled) => None,
        None => std::env::var_os("LOCAL_AI_DESKTOP_PUBLISHED_SKILLS").map(PathBuf::from),
    }
}
pub fn alias_root() -> Option<PathBuf> {
    match current() {
        Some(SkillRuntimeBinding::Selected(value)) => value.alias_root.clone(),
        Some(SkillRuntimeBinding::Disabled) => None,
        None => std::env::var_os("LOCAL_AI_PROJECT_MEMORY_ROOT").map(PathBuf::from),
    }
}
pub fn staged() -> bool {
    match current() {
        Some(SkillRuntimeBinding::Selected(value)) => value.staged,
        Some(SkillRuntimeBinding::Disabled) => false,
        None => std::env::var("LOCAL_AI_STAGED_SKILLS").as_deref() == Ok("1"),
    }
}
pub fn extend_instructions() -> bool {
    match current() {
        Some(SkillRuntimeBinding::Selected(value)) => value.extend_instructions,
        Some(SkillRuntimeBinding::Disabled) => true,
        None => std::env::var("LOCAL_AI_SKILL_INSTRUCTION_DELIVERY").as_deref() != Ok("replace"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cumulative_skills::{self, SkillCatalog, builder::DraftStore};
    use std::sync::Barrier;

    fn private(path: &Path) -> PathBuf {
        private_fs::create_directory(path).unwrap();
        path.canonicalize().unwrap()
    }

    #[test]
    fn concurrent_chats_keep_real_skill_drafts_and_schemas_separate() {
        let temp = tempfile::tempdir().unwrap();
        let library = private(&temp.path().join("library"));
        std::fs::write(
            library.join("catalog.json"),
            br#"{"version":1,"packages":[]}"#,
        )
        .unwrap();
        let aliases = private(&temp.path().join("aliases"));
        let presentation = Arc::new(
            local_ai_core::tool_presentation::ToolPresentationSettings::from_behavior_manifest(
                include_bytes!("../../../config/prompt-cache/stable-history-v1.json"),
                local_ai_core::tool_presentation::SchemaMode::Requested,
            )
            .unwrap(),
        );
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = [true, false].into_iter().enumerate().map(|(n, staged)| {
            let library = library.clone();
            let drafts = private(&temp.path().join(format!("drafts-{n}")));
            let barrier = barrier.clone();
            let aliases = aliases.clone();
            let presentation = presentation.clone();
            std::thread::spawn(move || {
                let _presentation = presentation.enter();
                let resources = Arc::new(SkillRuntimeResources::select(
                    &library, Some(&drafts), None, staged, true,
                ).unwrap().with_alias_root(&aliases).unwrap());
                let _scope = SkillRuntimeBinding::Selected(resources).enter().unwrap();
                barrier.wait();
                let captured = CapturedScope::capture();
                let worker_library = std::thread::spawn(move || captured.run(super::library)).join().unwrap();
                assert_eq!(worker_library.as_ref(), Some(&library));
                assert!(cumulative_skills::enabled());
                assert!(cumulative_skills::builder::enabled());
                assert_eq!(cumulative_skills::workflow::enabled(), staged);
                let catalog = SkillCatalog::open(&super::library().unwrap()).unwrap();
                let selected_drafts = super::drafts().unwrap();
                let store = DraftStore::new(&selected_drafts);
                let purpose = format!("Repeatable procedure belonging to native chat {n}");
                let mut created = store.create(&catalog, "same-name".into(), purpose.clone(), None).unwrap();
                let refs = cumulative_skills::builder::revision_references::RevisionReferences::for_arguments(
                    &serde_json::json!({"operation":"create"}),
                ).unwrap().unwrap();
                let exact = created["revision"].clone();
                refs.present(&mut created).unwrap();
                assert!(created["revision"].as_str().unwrap().starts_with('r'));
                let mut update = serde_json::json!({"operation":"update", "name":"same-name", "revision":created["revision"]});
                refs.normalize(&mut update).unwrap();
                assert_eq!(update["revision"], exact);
                let read = store.read_lines("same-name", None, None).unwrap();
                assert!(read.to_string().contains(&purpose));
                assert!(!read.to_string().contains(&format!("native chat {}", 1-n)));
                let schema = cumulative_skills::definition().input_schema;
                assert!(!schema["properties"]["operation"]["enum"].as_array().unwrap()
                    .contains(&serde_json::json!("save")), "Available drafts do not expose builder operations before loading the skill");
                barrier.wait();
                (drafts, purpose)
            })
        }).collect();
        for handle in handles {
            let (drafts, purpose) = handle.join().unwrap();
            let record = std::fs::read_to_string(drafts.join("same-name.json")).unwrap();
            assert!(record.contains(&purpose));
        }
        assert!(current().is_none());
    }

    #[test]
    fn disabled_nested_and_unwound_scope_never_selects_another_chat() {
        let temp = tempfile::tempdir().unwrap();
        let library = private(&temp.path().join("library"));
        let resources =
            Arc::new(SkillRuntimeResources::select(&library, None, None, true, true).unwrap());
        let _scope = SkillRuntimeBinding::Selected(resources).enter().unwrap();
        assert_eq!(super::library(), Some(library.clone()));
        let caught = std::panic::catch_unwind(|| {
            let _disabled = SkillRuntimeBinding::Disabled.enter().unwrap();
            assert!(!cumulative_skills::enabled());
            assert!(!cumulative_skills::builder::enabled());
            assert!(!cumulative_skills::workflow::enabled());
            assert!(super::library().is_none());
            assert!(super::drafts().is_none());
            assert!(super::published().is_none());
            panic!("exercise scope restoration");
        });
        assert!(caught.is_err());
        assert_eq!(super::library(), Some(library));
    }

    #[test]
    fn selecting_missing_or_overlapping_resources_has_no_effects() {
        let temp = tempfile::tempdir().unwrap();
        let library = private(&temp.path().join("library"));
        let absent = temp.path().join("absent");
        assert!(SkillRuntimeResources::select(&library, Some(&absent), None, true, true).is_err());
        assert!(!absent.exists());
        assert!(SkillRuntimeResources::select(&library, Some(&library), None, true, true).is_err());
        assert!(std::fs::read_dir(&library).unwrap().next().is_none());
    }
}
