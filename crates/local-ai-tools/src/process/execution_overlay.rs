//! Controller-owned draft execution overlay identity shared by native runtimes.
//! Field order and serialization match the original desktop overlay receipt.
use local_ai_core::{ActionAttemptId,Sha256Digest};
use local_ai_store::DraftRecord;
use serde::{Deserialize,Serialize};
use std::path::PathBuf;

pub const DRAFT_EXECUTION_OVERLAY_RECEIPT: &str = "draft-overlay.json";

#[derive(Clone,Debug,Deserialize,Eq,PartialEq,Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftExecutionOverlayReceipt {
    pub version:u8,
    pub action_attempt_id:ActionAttemptId,
    pub project_snapshot_sha256:Sha256Digest,
    pub workspace_revision:Sha256Digest,
    pub drafts:Vec<DraftRecord>,
    pub overlay_identity_sha256:Sha256Digest,
    pub workspace_root:PathBuf,
    pub created_at_ms:i64,
}
