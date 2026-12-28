use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::error::Error;
use thiserror::Error;

const INVENTORY_JSON: &str = r#"{
  "schema_version": 1,
  "authority": "anvil-agent public capability inventory",
  "retained_base_commit": "0000000000000000000000000000000000000000",
  "required_for_all_main_tests": true,
  "accepted_capabilities_remain_registered": true,
  "runtime_activation_policy": "controller-owned-on-demand-v1",
  "capabilities": [
    {
      "id": "memory.core",
      "owner_decisions": [],
      "requirement": "Controller-owned durable memory with admission gates, attempt quarantine, and scoped retrieval.",
      "implementation": ["crates/local-ai-memory/src/lib.rs"],
      "focused_proof": ["crates/local-ai-memory/src/types.rs"],
      "component_deterministic": "passed",
      "cumulative_entrypoint": "passed",
      "live_host": "pending",
      "live_model": "pending",
      "remaining_gate": "Wire memory tools into the public bridge."
    },
    {
      "id": "tools.confined",
      "owner_decisions": [],
      "requirement": "Workspace-confined file, process, git, search, and web tools with SSRF and path guards.",
      "implementation": ["crates/local-ai-tools/src/lib.rs"],
      "focused_proof": ["crates/local-ai-desktop/src/service/owner/local_bridge_tools.rs"],
      "component_deterministic": "passed",
      "cumulative_entrypoint": "passed",
      "live_host": "pending",
      "live_model": "pending",
      "remaining_gate": "Complete live-host and live-model verification."
    }
  ]
}"#;
const REQUIRED_RUNTIME_ACTIVATION_POLICY: &str = "controller-owned-on-demand-v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionStatus {
    Passed,
    Pending,
    NotBound,
    NotApplicable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityAdmission {
    pub id: String,
    pub owner_decisions: Vec<u8>,
    pub requirement: String,
    pub implementation: Vec<String>,
    pub focused_proof: Vec<String>,
    pub component_deterministic: AdmissionStatus,
    pub cumulative_entrypoint: AdmissionStatus,
    pub live_host: AdmissionStatus,
    pub live_model: AdmissionStatus,
    pub remaining_gate: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeCapabilityInventory {
    pub schema_version: u16,
    pub authority: String,
    pub retained_base_commit: String,
    pub required_for_all_main_tests: bool,
    pub accepted_capabilities_remain_registered: bool,
    pub runtime_activation_policy: String,
    pub capabilities: Vec<CapabilityAdmission>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAdmissionReport {
    pub schema_version: u16,
    pub status: CumulativeAdmissionState,
    pub ready_for_main_tests: bool,
    pub capability_count: usize,
    pub disconnected_capabilities: Vec<String>,
    pub pending_live_host_capabilities: Vec<String>,
    pub pending_live_model_capabilities: Vec<String>,
    pub inventory: CumulativeCapabilityInventory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeAdmissionState {
    Ready,
    Blocked,
}

#[derive(Debug, Error)]
pub enum CumulativeInventoryError {
    #[error("embedded cumulative capability inventory is invalid JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("unsupported cumulative capability inventory schema version {0}")]
    UnsupportedSchema(u16),
    #[error("cumulative capability inventory authority is empty")]
    EmptyAuthority,
    #[error("cumulative capability inventory retained base commit is not a full SHA-1")]
    InvalidBaseCommit,
    #[error("cumulative capability inventory is not mandatory for main tests")]
    MainTestAdmissionDisabled,
    #[error("accepted cumulative capabilities may be removed from the registered surface")]
    AcceptedCapabilityRegistrationDisabled,
    #[error("unsupported cumulative runtime activation policy: {0}")]
    UnsupportedRuntimeActivationPolicy(String),
    #[error("cumulative capability inventory is empty")]
    EmptyInventory,
    #[error("cumulative capability id is invalid: {0}")]
    InvalidCapabilityId(String),
    #[error("cumulative capability ids are not strictly sorted: {previous} then {current}")]
    UnsortedCapabilityIds { previous: String, current: String },
    #[error("duplicate cumulative capability id: {0}")]
    DuplicateCapabilityId(String),
    #[error("capability {0} has no requirement")]
    MissingRequirement(String),
    #[error("capability {0} has no implementation source")]
    MissingImplementation(String),
    #[error("capability {0} has no focused proof")]
    MissingFocusedProof(String),
    #[error("capability {0} has not passed deterministic component qualification")]
    ComponentNotQualified(String),
    #[error("capability {0} has no remaining gate")]
    MissingRemainingGate(String),
}

#[derive(Debug, Error)]
pub enum CumulativeMainTestAdmissionError {
    #[error(transparent)]
    Inventory(#[from] CumulativeInventoryError),
    #[error(
        "cumulative platform main-test admission is blocked: {disconnected} disconnected, {host_pending} live-host pending, {model_pending} live-model pending"
    )]
    Blocked {
        disconnected: usize,
        host_pending: usize,
        model_pending: usize,
    },
}

pub fn cumulative_capability_inventory()
-> Result<CumulativeCapabilityInventory, CumulativeInventoryError> {
    let inventory: CumulativeCapabilityInventory = serde_json::from_str(INVENTORY_JSON)?;
    validate_inventory(&inventory)?;
    Ok(inventory)
}

pub fn cumulative_admission_report() -> Result<CumulativeAdmissionReport, CumulativeInventoryError>
{
    let inventory = cumulative_capability_inventory()?;
    let disconnected_capabilities = matching_capabilities(&inventory, |capability| {
        capability.cumulative_entrypoint != AdmissionStatus::Passed
    });
    let pending_live_host_capabilities = matching_capabilities(&inventory, |capability| {
        capability.live_host == AdmissionStatus::Pending
    });
    let pending_live_model_capabilities = matching_capabilities(&inventory, |capability| {
        capability.live_model == AdmissionStatus::Pending
    });
    let ready_for_main_tests = disconnected_capabilities.is_empty()
        && pending_live_host_capabilities.is_empty()
        && pending_live_model_capabilities.is_empty();
    Ok(CumulativeAdmissionReport {
        schema_version: inventory.schema_version,
        status: if ready_for_main_tests {
            CumulativeAdmissionState::Ready
        } else {
            CumulativeAdmissionState::Blocked
        },
        ready_for_main_tests,
        capability_count: inventory.capabilities.len(),
        disconnected_capabilities,
        pending_live_host_capabilities,
        pending_live_model_capabilities,
        inventory,
    })
}

pub fn print_cumulative_admission_report() -> Result<(), Box<dyn Error>> {
    println!(
        "{}",
        serde_json::to_string(&cumulative_admission_report()?)?
    );
    Ok(())
}

pub fn require_cumulative_main_test_admission()
-> Result<CumulativeAdmissionReport, CumulativeMainTestAdmissionError> {
    let report = cumulative_admission_report()?;
    if !report.ready_for_main_tests {
        return Err(CumulativeMainTestAdmissionError::Blocked {
            disconnected: report.disconnected_capabilities.len(),
            host_pending: report.pending_live_host_capabilities.len(),
            model_pending: report.pending_live_model_capabilities.len(),
        });
    }
    Ok(report)
}

pub fn print_cumulative_main_test_admission() -> Result<(), Box<dyn Error>> {
    println!(
        "{}",
        serde_json::to_string(&require_cumulative_main_test_admission()?)?
    );
    Ok(())
}

fn matching_capabilities(
    inventory: &CumulativeCapabilityInventory,
    predicate: impl Fn(&CapabilityAdmission) -> bool,
) -> Vec<String> {
    inventory
        .capabilities
        .iter()
        .filter(|capability| predicate(capability))
        .map(|capability| capability.id.clone())
        .collect()
}

fn validate_inventory(
    inventory: &CumulativeCapabilityInventory,
) -> Result<(), CumulativeInventoryError> {
    if inventory.schema_version != 1 {
        return Err(CumulativeInventoryError::UnsupportedSchema(
            inventory.schema_version,
        ));
    }
    if inventory.authority.trim().is_empty() {
        return Err(CumulativeInventoryError::EmptyAuthority);
    }
    if inventory.retained_base_commit.len() != 40
        || !inventory
            .retained_base_commit
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(CumulativeInventoryError::InvalidBaseCommit);
    }
    if !inventory.required_for_all_main_tests {
        return Err(CumulativeInventoryError::MainTestAdmissionDisabled);
    }
    if !inventory.accepted_capabilities_remain_registered {
        return Err(CumulativeInventoryError::AcceptedCapabilityRegistrationDisabled);
    }
    if inventory.runtime_activation_policy != REQUIRED_RUNTIME_ACTIVATION_POLICY {
        return Err(
            CumulativeInventoryError::UnsupportedRuntimeActivationPolicy(
                inventory.runtime_activation_policy.clone(),
            ),
        );
    }
    if inventory.capabilities.is_empty() {
        return Err(CumulativeInventoryError::EmptyInventory);
    }

    let mut seen = BTreeSet::new();
    let mut previous: Option<&str> = None;
    for capability in &inventory.capabilities {
        if !valid_capability_id(&capability.id) {
            return Err(CumulativeInventoryError::InvalidCapabilityId(
                capability.id.clone(),
            ));
        }
        if let Some(previous) = previous
            && previous >= capability.id.as_str()
        {
            return Err(CumulativeInventoryError::UnsortedCapabilityIds {
                previous: previous.to_owned(),
                current: capability.id.clone(),
            });
        }
        previous = Some(&capability.id);
        if !seen.insert(capability.id.as_str()) {
            return Err(CumulativeInventoryError::DuplicateCapabilityId(
                capability.id.clone(),
            ));
        }
        if capability.requirement.trim().is_empty() {
            return Err(CumulativeInventoryError::MissingRequirement(
                capability.id.clone(),
            ));
        }
        if capability.implementation.is_empty()
            || capability
                .implementation
                .iter()
                .any(|source| source.trim().is_empty())
        {
            return Err(CumulativeInventoryError::MissingImplementation(
                capability.id.clone(),
            ));
        }
        if capability.focused_proof.is_empty()
            || capability
                .focused_proof
                .iter()
                .any(|proof| proof.trim().is_empty())
        {
            return Err(CumulativeInventoryError::MissingFocusedProof(
                capability.id.clone(),
            ));
        }
        if capability.component_deterministic != AdmissionStatus::Passed {
            return Err(CumulativeInventoryError::ComponentNotQualified(
                capability.id.clone(),
            ));
        }
        if capability.remaining_gate.trim().is_empty() {
            return Err(CumulativeInventoryError::MissingRemainingGate(
                capability.id.clone(),
            ));
        }
    }
    Ok(())
}

fn valid_capability_id(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::{
        AdmissionStatus, CumulativeAdmissionState, CumulativeMainTestAdmissionError,
        cumulative_admission_report, require_cumulative_main_test_admission,
    };

    #[test]
    fn embedded_inventory_is_connected_and_blocks_unqualified_main_tests() {
        let report = cumulative_admission_report().expect("valid embedded inventory");
        assert_eq!(report.capability_count, 2);
        assert_eq!(report.status, CumulativeAdmissionState::Blocked);
        assert!(!report.ready_for_main_tests);
        assert!(report.disconnected_capabilities.is_empty());
        assert!(report.inventory.accepted_capabilities_remain_registered);
        assert_eq!(
            report.inventory.runtime_activation_policy,
            "controller-owned-on-demand-v1"
        );
        assert!(
            report
                .inventory
                .capabilities
                .iter()
                .all(|capability| capability.component_deterministic == AdmissionStatus::Passed)
        );
    }

    #[test]
    fn connected_but_live_unqualified_platform_cannot_obtain_main_test_admission() {
        let error = require_cumulative_main_test_admission().expect_err("admission must fail");
        assert!(matches!(
            error,
            CumulativeMainTestAdmissionError::Blocked {
                disconnected: 0,
                host_pending: 2,
                model_pending: 2,
            }
        ));
    }
}
