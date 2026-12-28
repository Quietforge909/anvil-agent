use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::{Uuid, Version};

macro_rules! durable_id {
    ($name:ident) => {
        #[derive(
            Clone,
            Copy,
            Debug,
            Deserialize,
            Eq,
            Hash,
            JsonSchema,
            Ord,
            PartialEq,
            PartialOrd,
            Serialize,
        )]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generate a time-ordered `UUIDv7` identity.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            #[must_use]
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }

            #[must_use]
            pub fn as_bytes(&self) -> &[u8; 16] {
                self.0.as_bytes()
            }

            #[must_use]
            pub fn is_v7(self) -> bool {
                self.0.get_version() == Some(Version::SortRand)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

durable_id!(ActionId);
durable_id!(ActionAttemptId);
durable_id!(AttachmentId);
durable_id!(BranchId);
durable_id!(BrowserSessionId);
durable_id!(CapsuleId);
durable_id!(CausalReplanId);
durable_id!(CodingCampaignId);
durable_id!(CheckpointId);
durable_id!(CompactionBlockId);
durable_id!(CompactionId);
durable_id!(CompletionAuditId);
durable_id!(CompletionCandidateId);
durable_id!(CompletionVerificationId);
durable_id!(ConversationId);
durable_id!(CorrelationId);
durable_id!(CredentialHandleId);
durable_id!(CredentialId);
durable_id!(CurationLeaseId);
durable_id!(DispositionId);
durable_id!(DraftId);
durable_id!(EventId);
durable_id!(FailureObservationId);
durable_id!(GoalId);
durable_id!(IdempotencyKey);
durable_id!(InboxEntryId);
durable_id!(JobId);
durable_id!(KnowledgeId);
durable_id!(MemoryId);
durable_id!(MemoryTopicId);
durable_id!(MessageId);
durable_id!(ModelTurnId);
durable_id!(NotificationId);
durable_id!(OwnerId);
durable_id!(PlanId);
durable_id!(PlanNodeId);
durable_id!(ProfileId);
durable_id!(ProjectId);
durable_id!(RepairAttemptId);
durable_id!(RepairProblemId);
durable_id!(SessionId);
durable_id!(StageIssueId);
durable_id!(TaskId);
durable_id!(TerminalSessionId);
durable_id!(WorkerId);
durable_id!(WorkerLeaseId);
durable_id!(WorkingContextArtifactId);
durable_id!(WorkspaceGrantId);
durable_id!(WorkbenchId);

#[cfg(test)]
mod tests {
    use super::{CredentialId, EventId, SessionId, WorkbenchId};
    use std::collections::HashSet;

    #[test]
    fn generated_ids_are_v7_and_unique() {
        let ids: Vec<EventId> = (0..10_000).map(|_| EventId::new()).collect();
        assert!(ids.iter().copied().all(EventId::is_v7));
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
        assert!(CredentialId::new().is_v7());
        assert!(WorkbenchId::new().is_v7());
    }

    #[test]
    fn serde_uses_uuid_text() {
        let id = SessionId::new();
        let encoded = serde_json::to_string(&id).expect("encode session id");
        let decoded: SessionId = serde_json::from_str(&encoded).expect("decode session id");
        assert_eq!(decoded, id);
        assert_eq!(encoded.len(), 38);
    }
}
