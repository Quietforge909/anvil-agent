//! Owner-default device checks and registered leases keep distinct evidence.
use crate::{
    native_agent_authority::{NativeAgentAuthority, NativeAgentInspection, NativeAgentLease, NativeAgentLeaseReceipt, NativeAgentSelection},
    native_owner_default_authority::{NativeOwnerDefaultAuthority, NativeOwnerDefaultReceipt, NativeOwnerDefaultSelection},
    owner_ui_registry::{ChatRecord, ModelProfileReference},
};
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};
#[path="native_qualification_authority.rs"]
pub(crate) mod qualification;
pub use qualification::{NativeQualificationAuthority,NativeQualificationLease,NativeQualificationReceipt};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag="kind", rename_all="snake_case", deny_unknown_fields)]
pub enum NativeLaunchSelection {
    /// Exact owner Setup/Validate/Capacity job; never an enabled slot or proof.
    Qualification {permit:crate::native_runtime_profile::NativeSupportingEvidence},
    Registered { registry_root: PathBuf, agent_id: String, expected_config_hash: Sha256Digest },
    /// Historical unbound form never grants default-device access.
    OwnerDefault,
    OwnerDefaultBound { selection: NativeOwnerDefaultSelection },
}
impl From<NativeAgentSelection> for NativeLaunchSelection {
    fn from(value: NativeAgentSelection) -> Self {
        match value {
            NativeAgentSelection::Registered { registry_root, agent_id, expected_config_hash } =>
                Self::Registered { registry_root, agent_id, expected_config_hash },
            NativeAgentSelection::OwnerDefault => Self::OwnerDefault,
        }
    }
}
#[derive(Clone)]
pub enum NativeLaunchAuthority {
    Qualification(NativeQualificationAuthority),
    Registered(NativeAgentAuthority),
    OwnerDefault(NativeOwnerDefaultAuthority),
}
impl From<NativeAgentAuthority> for NativeLaunchAuthority {
    fn from(value: NativeAgentAuthority) -> Self { Self::Registered(value) }
}
/// Eligibility source is explicit; a default-device observation is not a
/// registered slot or a fabricated successful model qualification.
pub enum NativeLaunchInspection {
    Qualification(NativeQualificationReceipt),
    Registered(NativeAgentInspection),
    OwnerDefault(NativeOwnerDefaultReceipt),
}
impl NativeLaunchInspection {
    pub fn id(&self) -> &str { match self { Self::Registered(row)=>&row.id, Self::OwnerDefault(row)=>&row.agent_id,Self::Qualification(row)=>&row.agent_id } }
    pub fn role(&self) -> &str { match self { Self::Registered(row)=>&row.role, Self::OwnerDefault(_)|Self::Qualification(_)=>"unassigned" } }
    pub fn enabled(&self) -> bool { match self { Self::Registered(row)=>row.enabled, Self::OwnerDefault(_)=>true,Self::Qualification(_)=>false } }
}
fn error(value: impl std::fmt::Display) -> io::Error { io::Error::other(value.to_string()) }
impl NativeLaunchAuthority {
    pub(crate) fn verify_artifact_binding(&self,runtime:&crate::native_runtime_profile::NativeSupportingEvidence,recipe:&crate::native_runtime_profile::NativeSupportingEvidence,behavior:Sha256Digest)->io::Result<()> {
        match self {Self::Qualification(authority)=>authority.verify_artifacts(runtime,recipe,behavior),_=>Ok(())}
    }
    pub fn select(selection: NativeLaunchSelection, host: String, agent: String, connection: String, model: ModelProfileReference) -> io::Result<Self> {
        let authority = match selection {
            NativeLaunchSelection::Qualification{permit}=>Self::Qualification(NativeQualificationAuthority::select(permit,&host,&agent,&connection,&model)?),
            NativeLaunchSelection::Registered { registry_root, agent_id, expected_config_hash } => {
                if agent_id != agent { return Err(error("Selected slot belongs to another agent")); }
                Self::Registered(NativeAgentAuthority::select(
                    NativeAgentSelection::Registered { registry_root, agent_id, expected_config_hash },
                    host, connection, model).map_err(error)?)
            }
            NativeLaunchSelection::OwnerDefault => return Err(error("Unbound owner-default authority is unsupported; select the actual inference device and connector")),
            NativeLaunchSelection::OwnerDefaultBound { selection } => {
                if selection.execution_host_id != host || selection.agent_id != agent
                    || selection.connection_id != connection || selection.model != model {
                    return Err(error("Owner-default selection differs from the retained chat startup binding"));
                }
                Self::OwnerDefault(NativeOwnerDefaultAuthority::select(selection).map_err(error)?)
            }
        };
        authority.inspect()?;
        Ok(authority)
    }
    pub fn inspect(&self) -> io::Result<NativeLaunchInspection> {
        match self {
            Self::Qualification(authority)=>authority.receipt().map(NativeLaunchInspection::Qualification),
            Self::Registered(authority)=>authority.inspect().map(NativeLaunchInspection::Registered).map_err(error),
            Self::OwnerDefault(authority)=>authority.snapshot_receipt().map(NativeLaunchInspection::OwnerDefault).map_err(error),
        }
    }
    pub fn inspect_for_chat(&self, chat: &ChatRecord, pending_stop: bool) -> io::Result<NativeLaunchInspection> {
        match self {
            Self::Qualification(authority)=>authority.inspect_for_chat(chat,pending_stop).map(NativeLaunchInspection::Qualification),
            Self::Registered(authority)=>authority.inspect_for_chat(chat,pending_stop).map(NativeLaunchInspection::Registered).map_err(error),
            Self::OwnerDefault(authority)=>authority.check_chat(chat,pending_stop).map(NativeLaunchInspection::OwnerDefault).map_err(error),
        }
    }
    pub fn acquire(&self, chat: &ChatRecord, pending_stop: bool) -> io::Result<NativeLaunchLease> {
        match self {
            Self::Qualification(authority)=>authority.acquire(chat,pending_stop).map(NativeLaunchLease::Qualification),
            Self::Registered(authority)=>authority.acquire(chat,pending_stop).map(NativeLaunchLease::Registered).map_err(error),
            Self::OwnerDefault(authority)=>Ok(NativeLaunchLease::OwnerDefault {
                receipt: authority.check_chat(chat,pending_stop).map_err(error)?, authority: authority.clone(),
            }),
        }
    }
}
/// Only Registered owns a lease. OwnerDefault retains a device-check receipt;
/// ending that worker never inserts, releases or rewrites an agent lease.
pub enum NativeLaunchLease {
    Qualification(NativeQualificationLease),
    Registered(NativeAgentLease),
    OwnerDefault { authority: NativeOwnerDefaultAuthority, receipt: NativeOwnerDefaultReceipt },
}
impl NativeLaunchLease {
    pub fn registered_receipt(&self) -> Option<&NativeAgentLeaseReceipt> {
        match self { Self::Registered(held)=>Some(held.receipt()), Self::OwnerDefault{..}|Self::Qualification(_)=>None }
    }
    pub fn owner_default_receipt(&self) -> Option<&NativeOwnerDefaultReceipt> {
        match self { Self::Registered(_)|Self::Qualification(_)=>None, Self::OwnerDefault{receipt,..}=>Some(receipt) }
    }
    pub fn qualification_receipt(&self)->Option<&NativeQualificationReceipt>{match self{Self::Qualification(held)=>Some(held.receipt()),_=>None}}
    pub fn recheck(&self, chat: &ChatRecord, pending_stop: bool) -> io::Result<()> {
        match self {
            Self::Qualification(held)=>held.recheck(chat,pending_stop),
            Self::Registered(held)=>held.recheck(chat,pending_stop).map_err(error),
            Self::OwnerDefault{authority,..}=>authority.recheck(chat,pending_stop).map(|_|()).map_err(error),
        }
    }
    pub fn release_on_terminal(self) -> io::Result<()> {
        match self { Self::Registered(held)=>held.release_on_terminal().map(|_|()).map_err(error), Self::OwnerDefault{..}=>Ok(()),Self::Qualification(held)=>held.release() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{connectors, native_owner_default_authority::NativeInferenceDevice,
        owner_ui_registry::{NewChat,OwnerUiRegistry,SelectTarget}};
    #[test]
    fn owner_default_launch_retains_device_evidence_without_fabricating_a_registered_lease() {
        let temp=tempfile::tempdir().unwrap();
        let root=temp.path().canonicalize().unwrap();
        let app=root.join("app");let metadata=root.join("metadata");let project=root.join("project");
        let connector_root=root.join("connectors");let agents=root.join("absent-agents");
        for path in [&app,&metadata,&project] { local_ai_host::private_fs::create_directory(path).unwrap(); }
        connectors::execute(&connector_root,&serde_json::to_vec(&serde_json::json!({"action":"key_save",
            "id":"synthetic-key","name":"Nonsecret component key","public_key":"ssh-ed25519 synthetic-fixture",
            "fingerprint":"SHA256:synthetic-fixture","credential_id":"synthetic-credential-reference"})).unwrap()).unwrap();
        connectors::execute(&connector_root,&serde_json::to_vec(&serde_json::json!({"action":"save","connector":{
            "id":"pod","name":"Owner default pod","kind":"ssh","role":"unassigned",
            "configuration":{"user":"root","host":"owner-pod.example","port":2199,"gpu":"0","key_id":"synthetic-key"}}})).unwrap()).unwrap();
        let model=ModelProfileReference{profile_id:"explicit-component-model".into(),context_tokens:65536,
            manifest_sha256:Some(Sha256Digest::hash(b"component-only model selection"))};
        let mut owner=OwnerUiRegistry::open(&metadata,&app,"H1").unwrap();
        let chat=owner.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Owner default component".into(),
            host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(project),conversation_id:None,
            model:Some(model.clone()),created_ms:1}).unwrap();
        let selection=NativeLaunchSelection::OwnerDefaultBound{selection:NativeOwnerDefaultSelection{
            agent_registry_root:agents.clone(),connector_registry_root:connector_root,
            target:NativeInferenceDevice::Remote{host:"owner-pod.example".into(),port:2199,gpu:"0".into()},
            execution_host_id:"H1".into(),agent_id:"D1".into(),connection_id:"pod".into(),model:model.clone()}};
        let authority=NativeLaunchAuthority::select(selection,"H1".into(),"D1".into(),"pod".into(),model.clone()).unwrap();
        assert!(matches!(authority.inspect_for_chat(&chat,false).unwrap(),NativeLaunchInspection::OwnerDefault(_)));
        let held=authority.acquire(&chat,false).unwrap();
        assert!(held.registered_receipt().is_none());
        assert_eq!(held.owner_default_receipt().unwrap().chat_id.as_deref(),Some(chat.id.as_str()));
        assert!(held.owner_default_receipt().unwrap().agent_registry_snapshot_sha256.is_none());
        held.recheck(&chat,false).unwrap();
        let mut wrong=chat.clone();wrong.model.as_mut().unwrap().context_tokens=32768;
        assert!(held.recheck(&wrong,false).is_err());
        held.release_on_terminal().unwrap();
        assert!(!agents.exists(),"owner-default must never initialize or release a registered agent lease");
        assert!(!app.join("tool-runtime").exists(),"authority checks never create a Core or run inference");
        assert!(NativeLaunchAuthority::select(NativeLaunchSelection::OwnerDefault,"H1".into(),"D1".into(),"pod".into(),model).is_err());
    }
}
