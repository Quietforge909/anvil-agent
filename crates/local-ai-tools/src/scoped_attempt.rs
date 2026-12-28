//! Exact controller attempt identity for bounded nested adapters. This carries
//! no filesystem/network permissions. Each caller must still verify its typed
//! runtime, project and execution-authority evidence before launching anything.
use local_ai_core::{ActionAttemptId, ActionId, Sha256Digest, TaskId, WorkbenchId};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, marker::PhantomData, rc::Rc};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedAttemptIdentity {
    pub version: u16,
    pub action_attempt_id: ActionAttemptId,
    pub action_id: ActionId,
    pub task_id: TaskId,
    pub workbench_id: WorkbenchId,
    pub tool: String,
    pub arguments_sha256: Sha256Digest,
}
#[derive(Debug, thiserror::Error)]
#[error("Nested adapter identity does not match a valid prepared tool attempt")]
pub struct ScopedAttemptError;
impl ScopedAttemptIdentity {
    pub fn validate(&self) -> Result<(), ScopedAttemptError> {
        if self.version != 1
            || !self.action_attempt_id.is_v7()
            || !self.action_id.is_v7()
            || !self.task_id.is_v7()
            || !self.workbench_id.is_v7()
            || crate::ToolName::parse(self.tool.clone()).is_err()
            || self.arguments_sha256 == Sha256Digest::hash(b"")
        {
            return Err(ScopedAttemptError);
        }
        Ok(())
    }
    /// Repeated recovery of the same exact nested operation has the same ID;
    /// another attempt or request cannot inherit its completion/lease receipt.
    pub fn child_id(
        &self,
        capability: &str,
        request_sha256: Sha256Digest,
    ) -> Result<Sha256Digest, ScopedAttemptError> {
        self.validate()?;
        if capability.is_empty()
            || capability.len() > 128
            || !capability
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(ScopedAttemptError);
        }
        let bytes = serde_json::to_vec(&(1u16, self, capability, request_sha256))
            .map_err(|_| ScopedAttemptError)?;
        Ok(Sha256Digest::hash(&bytes))
    }
}
struct Frame {
    token: uuid::Uuid,
    identity: ScopedAttemptIdentity,
}
thread_local! {static STACK:RefCell<Vec<Frame>>=const{RefCell::new(Vec::new())};}
pub fn current() -> Option<ScopedAttemptIdentity> {
    STACK.with(|s| s.borrow().last().map(|f| f.identity.clone()))
}
pub struct ScopedAttemptGuard {
    token: uuid::Uuid,
    _thread: PhantomData<Rc<()>>,
}
pub fn enter(identity: ScopedAttemptIdentity) -> Result<ScopedAttemptGuard, ScopedAttemptError> {
    identity.validate()?;
    let token = uuid::Uuid::now_v7();
    STACK.with(|s| s.borrow_mut().push(Frame { token, identity }));
    Ok(ScopedAttemptGuard {
        token,
        _thread: PhantomData,
    })
}
impl Drop for ScopedAttemptGuard {
    fn drop(&mut self) {
        STACK.with(|s| {
            let mut stack = s.borrow_mut();
            if stack.last().is_some_and(|f| f.token == self.token) {
                stack.pop();
            }
            // Out-of-order destruction cannot leave a foreign attempt active.
            else {
                stack.clear();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> ScopedAttemptIdentity {
        ScopedAttemptIdentity {
            version: 1,
            action_attempt_id: ActionAttemptId::new(),
            action_id: ActionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
            tool: "research.select".into(),
            arguments_sha256: Sha256Digest::hash(b"exact owner tool arguments"),
        }
    }
    #[test]
    fn nested_identity_restores_after_unwind_and_does_not_leak_to_other_threads() {
        let first = identity();
        let second = identity();
        let _outer = enter(first.clone()).unwrap();
        std::panic::catch_unwind(|| {
            let _inner = enter(second.clone()).unwrap();
            assert_eq!(current(), Some(second));
            panic!("injected nested adapter failure")
        })
        .unwrap_err();
        assert_eq!(current(), Some(first.clone()));
        std::thread::spawn(move || {
            assert!(current().is_none());
            let _captured = enter(first.clone()).unwrap();
            assert_eq!(current(), Some(first));
        })
        .join()
        .unwrap();
        assert!(current().is_some());
    }
    #[test]
    fn recovery_id_is_exact_and_different_attempts_cannot_share_it() {
        let first = identity();
        let request = Sha256Digest::hash(b"fixed child request");
        let id = first.child_id("pdf.text", request).unwrap();
        assert_eq!(id, first.clone().child_id("pdf.text", request).unwrap());
        let mut next = first.clone();
        next.action_attempt_id = ActionAttemptId::new();
        assert_ne!(id, next.child_id("pdf.text", request).unwrap());
        assert_ne!(
            id,
            first
                .child_id("pdf.text", Sha256Digest::hash(b"changed child request"))
                .unwrap()
        );
        assert!(first.child_id("../not-a-capability", request).is_err());
        let mut invalid = first;
        invalid.action_attempt_id = ActionAttemptId::from_uuid(uuid::Uuid::nil());
        assert!(enter(invalid).is_err());
    }
    #[test]
    fn out_of_order_drop_clears_context_instead_of_reactivating_wrong_attempt() {
        let outer = enter(identity()).unwrap();
        let inner = enter(identity()).unwrap();
        drop(outer);
        assert!(current().is_none());
        drop(inner);
        assert!(current().is_none());
    }
}
