use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, EgressPolicy, Locality, Sha256Digest,
};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::fmt;
use thiserror::Error;

#[derive(Clone, Debug, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ToolName(String);

impl ToolName {
    pub fn parse(value: impl Into<String>) -> Result<Self, ToolIdentityError> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            return Err(ToolIdentityError::InvalidNameLength);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(ToolIdentityError::InvalidNameCharacter);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ToolName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ToolVersion(String);

impl ToolVersion {
    pub fn parse(value: impl Into<String>) -> Result<Self, ToolIdentityError> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            return Err(ToolIdentityError::InvalidVersionLength);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
        {
            return Err(ToolIdentityError::InvalidVersionCharacter);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ToolVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    ReadOnly,
    WorkspaceMutation,
    MachineMutation,
    ExternalMutation,
    ProcessControl,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolHealthState {
    Available,
    Degraded,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolHealth {
    pub state: ToolHealthState,
    pub checked_at_ms: i64,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QualificationState {
    Candidate,
    Qualified,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResourceCost {
    pub expected_memory_mib: Option<u64>,
    pub expected_duration_ms: Option<u64>,
    pub supports_background: bool,
}

/// Compact descriptor used for tool search. Full schemas stay in the catalog
/// until a specific exact tool revision is resolved.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDescriptor {
    pub name: ToolName,
    pub version: ToolVersion,
    pub title: String,
    pub summary: String,
    pub keywords: Vec<String>,
    pub effects: Vec<EffectClass>,
    pub locality: Locality,
    pub egress_policy: EgressPolicy,
    pub required_capabilities: Vec<CapabilityName>,
    pub resource_cost: ToolResourceCost,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub runtime_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRegistration {
    pub descriptor: ToolDescriptor,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogTool {
    pub descriptor: ToolDescriptor,
    pub input_schema_sha256: Sha256Digest,
    pub output_schema_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedToolAttempt {
    pub action_id: ActionId,
    pub catalog_revision: u64,
    /// Content-addressed identity of the complete live runtime behind this
    /// attempt. Component-only and historical pins intentionally omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile_evidence_sha256: Option<Sha256Digest>,
    pub tool: CatalogTool,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    pub arguments_sha256: Sha256Digest,
    pub required_grants: Vec<CapabilityGrant>,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    pub requested_outcome: String,
    pub required_capabilities: Vec<CapabilityName>,
    pub reason: String,
    pub plan_node_id: Option<String>,
}

impl ToolRequest {
    pub fn validate(&self) -> Result<(), ToolIdentityError> {
        if self.requested_outcome.trim().is_empty() || self.requested_outcome.len() > 2_048 {
            return Err(ToolIdentityError::InvalidRequestedOutcome);
        }
        if self.reason.trim().is_empty() || self.reason.len() > 4_096 {
            return Err(ToolIdentityError::InvalidRequestReason);
        }
        if self.required_capabilities.len() > 64 {
            return Err(ToolIdentityError::TooManyCapabilities);
        }
        if self
            .plan_node_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 256)
        {
            return Err(ToolIdentityError::InvalidPlanNode);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ToolIdentityError {
    #[error("tool name must contain 1..=128 bytes")]
    InvalidNameLength,
    #[error("tool name contains a non-canonical character")]
    InvalidNameCharacter,
    #[error("tool version must contain 1..=128 bytes")]
    InvalidVersionLength,
    #[error("tool version contains a non-canonical character")]
    InvalidVersionCharacter,
    #[error("tool request outcome must contain 1..=2048 bytes")]
    InvalidRequestedOutcome,
    #[error("tool request reason must contain 1..=4096 bytes")]
    InvalidRequestReason,
    #[error("tool request has too many required capabilities")]
    TooManyCapabilities,
    #[error("plan node identity must contain 1..=256 bytes when supplied")]
    InvalidPlanNode,
}
