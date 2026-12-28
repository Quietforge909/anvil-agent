//! Owner-selected thinking defaults and shares, independent of model routing.
use crate::owner_ui_registry::OwnerThinkingEffort;
use local_ai_core::{
    ReasoningEffort, Sha256Digest,
    tool_interface::{ThinkingShares, ToolThinkingChoice},
};
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    marker::PhantomData,
    path::Path,
    rc::Rc,
};

/// Execution-desktop preference only. It changes no retained request or model
/// profile; ordinary fresh turns read it at their existing safe boundary.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeHostThinkingBudget {
    pub version: u16,
    pub execution_host_id: String,
    pub revision: u64,
    pub percentages: ThinkingShares,
}
impl NativeHostThinkingBudget {
    pub fn identity(&self) -> Sha256Digest {
        Sha256Digest::hash(&serde_json::to_vec(self).expect("typed budget is serializable"))
    }
    fn validate(&self, host: &str) -> io::Result<()> {
        if self.version != 1
            || self.execution_host_id != host
            || self.revision == 0
            || host.is_empty()
            || host.len() > 128
            || host.chars().any(char::is_control)
            || !self.percentages.valid()
        {
            return Err(io::Error::other(
                "The saved thinking budget does not match this desktop",
            ));
        }
        Ok(())
    }
}
/// Observed choice used before a fresh foreground step, retained with native
/// worker status. Pending inference remains bound to its original Core intent.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeThinkingBudgetSelection {
    pub source: String,
    pub revision: Option<u64>,
    pub percentages: ThinkingShares,
    pub identity: Sha256Digest,
    pub policy_sha256: Sha256Digest,
}
impl NativeThinkingBudgetSelection {
    pub fn profile(policy: NativeThinkingPolicy) -> Self {
        Self {
            source: "profile_default".into(),
            revision: None,
            percentages: policy.shares(),
            identity: policy.identity(),
            policy_sha256: policy.identity(),
        }
    }
    pub fn saved(budget: &NativeHostThinkingBudget, policy: NativeThinkingPolicy) -> Self {
        Self {
            source: "desktop_owner".into(),
            revision: Some(budget.revision),
            percentages: budget.percentages,
            identity: budget.identity(),
            policy_sha256: policy.identity(),
        }
    }
}
pub(crate) fn policy_at_boundary(
    base: NativeThinkingPolicy,
    platform_root: &Path,
    host: &str,
    pending: bool,
) -> io::Result<(NativeThinkingPolicy, Option<NativeHostThinkingBudget>)> {
    if pending {
        return Ok((base, None));
    }
    let budget = load_host_budget(platform_root, host)?;
    let policy = match &budget {
        Some(budget) => NativeThinkingPolicy::new(base.preference(), budget.percentages)
            .map_err(io::Error::other)?,
        None => base,
    };
    Ok((policy, budget))
}
pub fn load_host_budget(
    platform_root: &Path,
    host: &str,
) -> io::Result<Option<NativeHostThinkingBudget>> {
    let parent = platform_root.join("owner");
    let metadata = match std::fs::symlink_metadata(&parent) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.is_symlink() || !metadata.is_dir() || !private_fs::is_owner_private(&parent)? {
        return Err(io::Error::other(
            "Thinking preferences require private desktop custody",
        ));
    }
    let root = Root::open(&parent)?;
    let (file, before) = match root.open_read("thinking-budget.json") {
        Ok(value) => value,
        Err(local_ai_host::filesystem::OpenError::Io(error))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(io::Error::other(error)),
    };
    if before.links != 1
        || before.size <= 0
        || before.size > 4096
        || !private_fs::is_owner_private(&parent.join("thinking-budget.json"))?
    {
        return Err(io::Error::other(
            "The saved thinking budget has invalid custody or size",
        ));
    }
    let mut bytes = Vec::new();
    let mut file = file;
    Read::by_ref(&mut file).take(4097).read_to_end(&mut bytes)?;
    if file_state(&file)? != before {
        return Err(io::Error::other(
            "The saved thinking budget changed during observation",
        ));
    }
    let budget: NativeHostThinkingBudget = serde_json::from_slice(&bytes)?;
    budget.validate(host)?;
    Ok(Some(budget))
}
pub(crate) fn save_host_budget(
    platform_root: &Path,
    host: &str,
    percentages: ThinkingShares,
) -> io::Result<NativeHostThinkingBudget> {
    let previous = load_host_budget(platform_root, host)?;
    if let Some(previous) = &previous
        && previous.percentages == percentages
    {
        return Ok(previous.clone());
    }
    let budget = NativeHostThinkingBudget {
        version: 1,
        execution_host_id: host.into(),
        revision: previous.map_or(Ok(1), |old| {
            old.revision
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Thinking preference revision exhausted"))
        })?,
        percentages,
    };
    budget.validate(host)?;
    let owner = platform_root.join("owner");
    match private_fs::create_directory(&owner) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    };
    if std::fs::symlink_metadata(&owner)?.is_symlink() || !private_fs::is_owner_private(&owner)? {
        return Err(io::Error::other("Thinking preference custody changed"));
    }
    let root = Root::open(&owner)?;
    let name = format!(".thinking-{}.json", uuid::Uuid::new_v4());
    let mut file = root
        .create_private_child(&name, false)
        .map_err(io::Error::other)?;
    file.write_all(&serde_json::to_vec_pretty(&budget)?)?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    root.replace_child(&name, "thinking-budget.json")
        .map_err(io::Error::other)?;
    #[cfg(not(windows))]
    std::fs::rename(
        root.path().join(&name),
        root.path().join("thinking-budget.json"),
    )?;
    private_fs::sync_directory(root.path())?;
    Ok(budget)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct NativeThinkingPolicy {
    preference: Option<OwnerThinkingEffort>,
    shares: ThinkingShares,
}
impl NativeThinkingPolicy {
    pub fn inherited() -> Self {
        Self {
            preference: None,
            shares: Default::default(),
        }
    }
    pub fn new(
        preference: Option<OwnerThinkingEffort>,
        shares: ThinkingShares,
    ) -> Result<Self, String> {
        if !shares.valid() {
            return Err("Use 1..90 percent with medium <= high <= max".into());
        }
        Ok(Self { preference, shares })
    }
    pub fn preference(&self) -> Option<OwnerThinkingEffort> {
        self.preference
    }
    pub fn shares(&self) -> ThinkingShares {
        self.shares
    }
    pub(crate) fn choice(&self, owner_effort: ReasoningEffort) -> ToolThinkingChoice {
        match self.preference {
            None => owner_effort.into(),
            Some(OwnerThinkingEffort::Medium) => ToolThinkingChoice::Medium,
            Some(OwnerThinkingEffort::High) => ToolThinkingChoice::High,
            Some(OwnerThinkingEffort::XHigh) => ToolThinkingChoice::Max,
        }
    }
    pub fn identity(&self) -> Sha256Digest {
        Sha256Digest::hash(
            &serde_json::to_vec(
                &serde_json::json!({"schema":"local-ai.native-thinking-policy.v1","policy":self}),
            )
            .expect("fixed policy is serializable"),
        )
    }
}
thread_local! {static SELECTED:Cell<Option<NativeThinkingPolicy>>=const {Cell::new(None)};}
pub struct Scope {
    prior: Option<NativeThinkingPolicy>,
    _thread: PhantomData<Rc<()>>,
}
pub fn enter(policy: Option<NativeThinkingPolicy>) -> Scope {
    let prior = SELECTED.with(|slot| slot.replace(policy));
    Scope {
        prior,
        _thread: PhantomData,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        SELECTED.with(|slot| slot.set(self.prior));
    }
}
pub fn current() -> Option<NativeThinkingPolicy> {
    SELECTED.with(Cell::get)
}
pub(crate) fn shares() -> Result<ThinkingShares, String> {
    match current() {
        Some(policy) => Ok(policy.shares()),
        None => ThinkingShares::from_owner_contract(),
    }
}
#[derive(Clone, Copy)]
pub struct CapturedScope(Option<NativeThinkingPolicy>);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(current())
    }
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = enter(self.0);
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typed_owner_choices_shares_and_restoring_scopes_are_explicit() {
        let before = current();
        let inherited = NativeThinkingPolicy::inherited();
        for effort in [
            ReasoningEffort::Low,
            ReasoningEffort::High,
            ReasoningEffort::Max,
        ] {
            assert_eq!(inherited.choice(effort), ToolThinkingChoice::from(effort));
        }
        let max = NativeThinkingPolicy::new(Some(OwnerThinkingEffort::XHigh), Default::default())
            .unwrap();
        {
            let _scope = enter(Some(max));
            assert_eq!(shares().unwrap(), ThinkingShares::default());
            {
                let medium = NativeThinkingPolicy::new(
                    Some(OwnerThinkingEffort::Medium),
                    ThinkingShares {
                        medium: 15,
                        high: 25,
                        max: 45,
                    },
                )
                .unwrap();
                let _scope = enter(Some(medium));
                assert_eq!(
                    current().unwrap().choice(ReasoningEffort::Max),
                    ToolThinkingChoice::Medium
                );
                assert_eq!(shares().unwrap().medium, 15);
                assert_ne!(max.identity(), medium.identity());
            }
            assert_eq!(current(), Some(max));
        }
        assert_eq!(current(), before);
        assert!(
            NativeThinkingPolicy::new(
                None,
                ThinkingShares {
                    medium: 40,
                    high: 20,
                    max: 50
                }
            )
            .is_err()
        );
    }
    #[test]
    fn simultaneous_worker_captures_keep_owner_defaults_and_shares_isolated() {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut workers = Vec::new();
        for preference in [OwnerThinkingEffort::Medium, OwnerThinkingEffort::XHigh] {
            let policy = NativeThinkingPolicy::new(Some(preference), Default::default()).unwrap();
            let captured = {
                let _scope = enter(Some(policy));
                CapturedScope::capture()
            };
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                assert_eq!(current(), None);
                captured.run(|| {
                    barrier.wait();
                    for _ in 0..100 {
                        assert_eq!(current(), Some(policy));
                        assert_eq!(shares().unwrap(), policy.shares());
                    }
                });
                assert_eq!(current(), None);
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    }
}
