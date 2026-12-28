//! Explicit native behavior flags, separate from presentation, paths and goals.
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use std::{cell::Cell, marker::PhantomData, rc::Rc};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSessionPolicy {
    pub active_notes: bool,
    pub research_notes: bool,
    pub shared_context_pool: bool,
    pub deferred_compaction: bool,
}
impl NativeSessionPolicy {
    /// Exact four flags from the accepted retained Daisy session; this does not
    /// authorize a goal, select a project/library, or change model allocation.
    pub const fn accepted() -> Self {
        Self {
            active_notes: true,
            research_notes: true,
            shared_context_pool: true,
            deferred_compaction: false,
        }
    }
    pub fn identity(&self) -> Sha256Digest {
        Sha256Digest::hash(
            &serde_json::to_vec(&serde_json::json!({
                "schema":"local-ai.native-session-policy.v1","policy":self
            }))
            .expect("fixed policy identity is serializable"),
        )
    }
}
thread_local! {static SELECTED:Cell<Option<NativeSessionPolicy>>=const {Cell::new(None)};}
pub struct Scope {
    prior: Option<NativeSessionPolicy>,
    _thread: PhantomData<Rc<()>>,
}
pub fn enter(policy: Option<NativeSessionPolicy>) -> Scope {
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
pub fn current() -> Option<NativeSessionPolicy> {
    SELECTED.with(Cell::get)
}
pub fn active_notes() -> Option<bool> {
    current().map(|v| v.active_notes)
}
pub fn research_notes() -> Option<bool> {
    current().map(|v| v.research_notes)
}
pub fn shared_context_pool() -> Option<bool> {
    current().map(|v| v.shared_context_pool)
}
pub fn deferred_compaction() -> Option<bool> {
    current().map(|v| v.deferred_compaction)
}
#[derive(Clone, Copy)]
pub struct CapturedScope(Option<NativeSessionPolicy>);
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
    fn accepted_native_flags_wire_into_existing_note_and_pool_capabilities() {
        let before = current();
        let policy = NativeSessionPolicy::accepted();
        {
            let _scope = enter(Some(policy));
            assert!(crate::cumulative_research_notes::enabled());
            assert!(crate::cumulative_rolling_context::shared_pool_enabled());
            assert_eq!(deferred_compaction(), Some(false));
            {
                let disabled = NativeSessionPolicy {
                    active_notes: false,
                    research_notes: false,
                    shared_context_pool: false,
                    deferred_compaction: true,
                };
                let _scope = enter(Some(disabled));
                assert!(!crate::cumulative_research_notes::enabled());
                assert!(!crate::cumulative_rolling_context::shared_pool_enabled());
                assert_eq!(deferred_compaction(), Some(true));
                assert_ne!(policy.identity(), disabled.identity());
            }
            assert_eq!(current(), Some(policy));
        }
        assert_eq!(current(), before);
    }
    #[test]
    fn simultaneous_cpu_captures_keep_each_selected_policy_and_restore() {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut workers = Vec::new();
        for enabled in [true, false] {
            let policy = NativeSessionPolicy {
                active_notes: enabled,
                research_notes: enabled,
                shared_context_pool: enabled,
                deferred_compaction: !enabled,
            };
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
                        assert_eq!(crate::cumulative_research_notes::enabled(), enabled);
                        assert_eq!(
                            crate::cumulative_rolling_context::shared_pool_enabled(),
                            enabled
                        );
                        assert_eq!(deferred_compaction(), Some(!enabled));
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
