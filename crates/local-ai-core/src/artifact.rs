use crate::{ActionId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadRequested {
    pub action_id: ActionId,
    pub requested_url: String,
    pub max_bytes: u64,
    pub expected_sha256: Option<Sha256Digest>,
    pub purpose: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadProgressed {
    pub action_id: ActionId,
    pub requested_url: String,
    pub staging_id: String,
    pub observed_bytes: u64,
    pub expected_total_bytes: Option<u64>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub recorded_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadCompleted {
    pub action_id: ActionId,
    pub requested_url: String,
    pub final_url: String,
    pub redirect_chain: Vec<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub declared_bytes: Option<u64>,
    pub observed_bytes: u64,
    pub sha256: Sha256Digest,
    pub media_type: Option<String>,
    pub retrieved_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    ObservedSha256,
    PublisherChecksum,
    TufMetadata,
    SigstoreBundle,
    SlsaProvenance,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Passed,
    Failed,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactVerification {
    pub action_id: ActionId,
    pub artifact_sha256: Sha256Digest,
    pub method: VerificationMethod,
    pub status: VerificationStatus,
    pub verifier_identity: String,
    pub verified_at_ms: i64,
    pub evidence_sha256: Option<Sha256Digest>,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "event", content = "data")]
pub enum ArtifactLifecycle {
    DownloadRequested(DownloadRequested),
    DownloadProgressed(DownloadProgressed),
    DownloadCompleted(DownloadCompleted),
    ArtifactVerified(ArtifactVerification),
    ArtifactRejected(ArtifactVerification),
    ArtifactPromoted {
        action_id: ActionId,
        artifact_sha256: Sha256Digest,
        destination: String,
        verification_receipt_sha256: Sha256Digest,
    },
}

#[cfg(test)]
mod tests {
    use super::{ArtifactLifecycle, DownloadRequested};
    use crate::ActionId;

    #[test]
    fn lifecycle_has_a_stable_tagged_json_shape() {
        let event = ArtifactLifecycle::DownloadRequested(DownloadRequested {
            action_id: ActionId::new(),
            requested_url: "https://example.test/model".to_owned(),
            max_bytes: 10,
            expected_sha256: None,
            purpose: "fixture".to_owned(),
        });
        let value = serde_json::to_value(event).expect("serialize lifecycle event");
        assert_eq!(value["event"], "download_requested");
        assert_eq!(value["data"]["max_bytes"], 10);
    }
}
