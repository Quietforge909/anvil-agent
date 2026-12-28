//! Immutable internal inputs for scoped native program execution. These types
//! are not model tool schemas. The common supervisor verifies desktop/Core
//! evidence and accepted resource bindings before granting or spawning anything.
use super::{PinnedExecutable, PinnedRuntimeTree};
use crate::scoped_attempt::{self, ScopedAttemptIdentity};
use local_ai_core::{ConversationId, EgressPolicy, OwnerId, Sha256Digest, TaskId, WorkbenchId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedAuthority {
    pub version: u16,
    pub execution_host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    pub conversation_id: ConversationId,
    pub owner_id: Option<OwnerId>,
    pub task_id: Option<TaskId>,
    pub workbench_id: Option<WorkbenchId>,
    pub project_root: PathBuf,
    pub desktop_binding_evidence_sha256: Sha256Digest,
    pub runtime_profile_evidence_sha256: Sha256Digest,
}
/// Actual owner ingress has no fabricated controller task/attempt. The native
/// owner adapter verifies this receipt against its uploaded-payload custody.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedOwnerIngress {
    pub version: u16,
    pub execution_host_id: String,
    pub chat_id: String,
    pub conversation_id: ConversationId,
    pub request_id: String,
    pub upload_id: String,
    pub upload_receipt_sha256: Sha256Digest,
    pub payload_sha256: Sha256Digest,
}
/// Verified worker/resource episode, used only for admitted eager service startup.
/// The supervisor resolves every digest against retained controller evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedRuntimeService {
    pub version: u16,
    pub execution_host_id: String,
    pub conversation_id: ConversationId,
    pub task_id: TaskId,
    pub workbench_id: WorkbenchId,
    pub worker_lease_id: local_ai_core::WorkerLeaseId,
    pub worker_id: local_ai_core::WorkerId,
    pub lease_generation: u64,
    pub worker_lease_integrity_sha256: Sha256Digest,
    pub runtime_profile_evidence_sha256: Sha256Digest,
    pub service_name: String,
    pub service_profile_sha256: Sha256Digest,
    pub startup_intent_evidence_sha256: Sha256Digest,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "identity",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ScopedInvocationOrigin {
    ModelAttempt(ScopedAttemptIdentity),
    OwnerIngress(ScopedOwnerIngress),
    RuntimeService(ScopedRuntimeService),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedCapability {
    PdfText,
    YoutubeSearch,
    YoutubeMetadata,
    McpStdio,
    GitLocal,
}
impl ScopedCapability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PdfText => "pdf_text",
            Self::YoutubeSearch => "youtube_search",
            Self::YoutubeMetadata => "youtube_metadata",
            Self::McpStdio => "mcp_stdio",
            Self::GitLocal => "git_local",
        }
    }
}
/// Scope proof is resolved by the native supervisor, not by model arguments.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopedDirectoryBinding {
    SelectedProject {
        desktop_binding_evidence_sha256: Sha256Digest,
    },
    ChatScratch {
        desktop_binding_evidence_sha256: Sha256Digest,
        resource_name: String,
    },
    GitCandidate {
        candidate_receipt_sha256: Sha256Digest,
    },
    GitAdministration {
        candidate_receipt_sha256: Sha256Digest,
    },
    /// Retained controller intent before candidate creation or publication.
    /// The supervisor resolves the intent and accepted Git profile before
    /// granting access; the digest alone never authorizes a directory.
    GitPreparation {
        preparation_evidence_sha256: Sha256Digest,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedDirectoryAccess {
    ReadOnly,
    ReadWrite,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedDirectory {
    pub root: PathBuf,
    pub access: ScopedDirectoryAccess,
    pub binding: ScopedDirectoryBinding,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedNetwork {
    Offline,
    InternetClient,
}
/// InternetClient permits the Windows capability. Public target restrictions
/// remain the pinned caller's contract, not an OS domain-filtering claim.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopedIo {
    Bounded {
        maximum_stdout_bytes: u64,
        maximum_stderr_bytes: u64,
        readiness_prefix: Option<Vec<u8>>,
        release_stdin: Option<Vec<u8>>,
    },
    Stdio {
        maximum_frame_bytes: u64,
        maximum_session_bytes: u64,
        maximum_stderr_bytes: u64,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedRequest {
    pub capability: ScopedCapability,
    pub request_evidence_sha256: Sha256Digest,
    pub program: PinnedExecutable,
    pub runtime_read_execute: Vec<PinnedRuntimeTree>,
    pub arguments: Vec<String>,
    /// Kept only in the private invocation journal using existing credential
    /// custody. Never expose resolved environment values as model tool output.
    pub environment: BTreeMap<String, String>,
    pub working_directory: PathBuf,
    pub directories: Vec<ScopedDirectory>,
    pub network: ScopedNetwork,
    pub egress_policy: EgressPolicy,
    pub timeout_ms: u64,
    pub terminate_grace_ms: u64,
    pub io: ScopedIo,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedInvocation {
    version: u16,
    pub authority: ScopedAuthority,
    pub origin: ScopedInvocationOrigin,
    pub request: ScopedRequest,
    invocation_sha256: Sha256Digest,
    scope_sha256: Sha256Digest,
    container_id: String,
}
#[derive(Debug, Error)]
pub enum ScopedInvocationError {
    #[error("A scoped program requires its actual owner or controller request identity")]
    MissingAttempt,
    #[error("Scoped native invocation binding or limits are invalid: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, ScopedInvocationError>;
fn nonzero(sha: Sha256Digest) -> bool {
    sha != Sha256Digest::from_bytes([0; 32])
}
fn canonical_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|v| v.to_string() == id)
}
fn bounded_path(path: &Path) -> bool {
    path.is_absolute() && path.as_os_str().len() <= 32768
}
fn sha(value: &impl Serialize) -> Result<Sha256Digest> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
impl ScopedInvocation {
    pub fn for_current_attempt(authority: ScopedAuthority, request: ScopedRequest) -> Result<Self> {
        let identity = scoped_attempt::current().ok_or(ScopedInvocationError::MissingAttempt)?;
        Self::new(
            authority,
            ScopedInvocationOrigin::ModelAttempt(identity),
            request,
        )
    }
    pub fn for_owner_ingress(
        authority: ScopedAuthority,
        origin: ScopedOwnerIngress,
        request: ScopedRequest,
    ) -> Result<Self> {
        Self::new(
            authority,
            ScopedInvocationOrigin::OwnerIngress(origin),
            request,
        )
    }
    pub fn for_runtime_service(
        authority: ScopedAuthority,
        origin: ScopedRuntimeService,
        request: ScopedRequest,
    ) -> Result<Self> {
        Self::new(
            authority,
            ScopedInvocationOrigin::RuntimeService(origin),
            request,
        )
    }
    fn new(
        authority: ScopedAuthority,
        origin: ScopedInvocationOrigin,
        request: ScopedRequest,
    ) -> Result<Self> {
        Self::validate_parts(&authority, &origin, &request)?;
        let child_request = sha(&request)?;
        let invocation_sha256 = match &origin {
            ScopedInvocationOrigin::ModelAttempt(identity) => identity
                .child_id(request.capability.as_str(), child_request)
                .map_err(|_| ScopedInvocationError::Invalid("controller child identity"))?,
            ScopedInvocationOrigin::OwnerIngress(identity) => sha(&(
                "native-owner-scoped-child-v1",
                identity,
                request.capability,
                child_request,
            ))?,
            ScopedInvocationOrigin::RuntimeService(identity) => sha(&(
                "native-runtime-service-child-v1",
                identity,
                request.capability,
                child_request,
            ))?,
        };
        // Canonical roots are verified by the supervisor. The exact ordered
        // scope set is frozen here; granting extra roots creates a new identity.
        let scope_sha256 = sha(&(
            "native-windows-scope-v1",
            &authority,
            request.capability,
            &request.program,
            &request.runtime_read_execute,
            &request.directories,
            request.network,
            request.egress_policy,
        ))?;
        let digest = sha(&(
            "native-windows-container-v1",
            invocation_sha256,
            scope_sha256,
        ))?;
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest.as_bytes()[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let result = Self {
            version: 1,
            authority,
            origin,
            request,
            invocation_sha256,
            scope_sha256,
            container_id: uuid::Uuid::from_bytes(bytes).to_string(),
        };
        Ok(result)
    }
    /// Structural validation and deterministic identity verification only. The
    /// common supervisor also resolves immutable authority and scope receipts.
    pub fn verify_identity(&self) -> Result<()> {
        if self.version != 1 {
            return Err(ScopedInvocationError::Invalid("version"));
        }
        let expected = Self::new(
            self.authority.clone(),
            self.origin.clone(),
            self.request.clone(),
        )?;
        if self.invocation_sha256 != expected.invocation_sha256
            || self.scope_sha256 != expected.scope_sha256
            || self.container_id != expected.container_id
        {
            return Err(ScopedInvocationError::Invalid(
                "derived invocation/container identity",
            ));
        }
        Ok(())
    }
    pub fn invocation_sha256(&self) -> Sha256Digest {
        self.invocation_sha256
    }
    pub fn scope_sha256(&self) -> Sha256Digest {
        self.scope_sha256
    }
    pub fn container_id(&self) -> &str {
        &self.container_id
    }
    fn validate_parts(
        authority: &ScopedAuthority,
        origin: &ScopedInvocationOrigin,
        request: &ScopedRequest,
    ) -> Result<()> {
        if authority.version != 1
            || authority.execution_host_id.is_empty()
            || authority.execution_host_id.len() > 128
            || authority
                .chat_id
                .as_ref()
                .is_some_and(|id| !canonical_id(id))
            || !bounded_path(&authority.project_root)
            || !nonzero(authority.desktop_binding_evidence_sha256)
            || !nonzero(authority.runtime_profile_evidence_sha256)
        {
            return Err(ScopedInvocationError::Invalid("desktop/runtime authority"));
        }
        match origin {
            ScopedInvocationOrigin::ModelAttempt(identity) => {
                if authority.task_id != Some(identity.task_id)
                    || authority.workbench_id != Some(identity.workbench_id)
                    || authority.owner_id.is_none()
                {
                    return Err(ScopedInvocationError::Invalid(
                        "controller task/workbench authority",
                    ));
                }
            }
            ScopedInvocationOrigin::RuntimeService(identity) => {
                if identity.version != 1
                    || identity.execution_host_id != authority.execution_host_id
                    || identity.conversation_id != authority.conversation_id
                    || Some(identity.task_id) != authority.task_id
                    || Some(identity.workbench_id) != authority.workbench_id
                    || authority.owner_id.is_none()
                    || !canonical_id(&identity.worker_lease_id.to_string())
                    || !canonical_id(&identity.worker_id.to_string())
                    || identity.lease_generation == 0
                    || !nonzero(identity.worker_lease_integrity_sha256)
                    || identity.runtime_profile_evidence_sha256
                        != authority.runtime_profile_evidence_sha256
                    || !nonzero(identity.service_profile_sha256)
                    || !nonzero(identity.startup_intent_evidence_sha256)
                    || identity.service_name.is_empty()
                    || identity.service_name.len() > 128
                    || !matches!(
                        request.capability,
                        ScopedCapability::GitLocal | ScopedCapability::McpStdio
                    )
                    || (request.capability == ScopedCapability::GitLocal
                        && request.directories.iter().any(|d| {
                            matches!(d.binding, ScopedDirectoryBinding::SelectedProject { .. })
                                && d.access != ScopedDirectoryAccess::ReadOnly
                        }))
                {
                    return Err(ScopedInvocationError::Invalid("runtime service authority"));
                }
            }
            ScopedInvocationOrigin::OwnerIngress(identity) => {
                if identity.version != 1
                    || identity.execution_host_id != authority.execution_host_id
                    || authority.chat_id.as_deref() != Some(identity.chat_id.as_str())
                    || identity.conversation_id != authority.conversation_id
                    || !canonical_id(&identity.request_id)
                    || !canonical_id(&identity.upload_id)
                    || !nonzero(identity.upload_receipt_sha256)
                    || !nonzero(identity.payload_sha256)
                    || request.capability != ScopedCapability::PdfText
                {
                    return Err(ScopedInvocationError::Invalid("owner upload authority"));
                }
            }
        }
        if !bounded_path(&request.program.path)
            || request.program.name.is_empty()
            || request.program.name.len() > 128
            || !nonzero(request.program.sha256)
            || !nonzero(request.request_evidence_sha256)
            || !bounded_path(&request.working_directory)
            || request.arguments.len() > 4096
            || request
                .arguments
                .iter()
                .any(|s| s.contains('\0') || s.len() > 1048576)
            || request.environment.len() > 256
            || request.environment.iter().any(|(k, v)| {
                k.is_empty()
                    || k.contains(['=', '\0'])
                    || v.contains('\0')
                    || k.len() > 32767
                    || v.len() > 1048576
            })
            || (request.timeout_ms == 0
                && !(request.capability == ScopedCapability::McpStdio
                    && matches!(request.io, ScopedIo::Stdio { .. })))
            || request.timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
            || request.terminate_grace_ms == 0
            || request.terminate_grace_ms > 60000
            || request.directories.is_empty()
            || request.directories.len() > 16
            || request.runtime_read_execute.len() > 16
        {
            return Err(ScopedInvocationError::Invalid(
                "program, environment or limits",
            ));
        }
        if request.network == ScopedNetwork::InternetClient
            && request.egress_policy == EgressPolicy::Offline
        {
            return Err(ScopedInvocationError::Invalid(
                "network capability contradicts egress authority",
            ));
        }
        if request.capability == ScopedCapability::GitLocal
            && request.network != ScopedNetwork::Offline
        {
            return Err(ScopedInvocationError::Invalid(
                "local Git requires offline execution",
            ));
        }
        let mut paths = std::collections::BTreeSet::new();
        let mut cwd = false;
        for directory in &request.directories {
            if !bounded_path(&directory.root) || !paths.insert(&directory.root) {
                return Err(ScopedInvocationError::Invalid("directory scope"));
            }
            if request.working_directory.starts_with(&directory.root) {
                cwd = true;
            }
            match &directory.binding {
                ScopedDirectoryBinding::SelectedProject {
                    desktop_binding_evidence_sha256,
                } => {
                    if directory.root != authority.project_root
                        || *desktop_binding_evidence_sha256
                            != authority.desktop_binding_evidence_sha256
                    {
                        return Err(ScopedInvocationError::Invalid("selected project scope"));
                    }
                }
                ScopedDirectoryBinding::ChatScratch {
                    desktop_binding_evidence_sha256,
                    resource_name,
                } => {
                    if *desktop_binding_evidence_sha256 != authority.desktop_binding_evidence_sha256
                        || resource_name.is_empty()
                        || matches!(resource_name.as_str(), "." | "..")
                        || resource_name.len() > 128
                        || !resource_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    {
                        return Err(ScopedInvocationError::Invalid("chat scratch scope"));
                    }
                }
                ScopedDirectoryBinding::GitCandidate {
                    candidate_receipt_sha256,
                }
                | ScopedDirectoryBinding::GitAdministration {
                    candidate_receipt_sha256,
                } => {
                    if !nonzero(*candidate_receipt_sha256)
                        || request.capability != ScopedCapability::GitLocal
                    {
                        return Err(ScopedInvocationError::Invalid("Git receipt scope"));
                    }
                }
                ScopedDirectoryBinding::GitPreparation {
                    preparation_evidence_sha256,
                } => {
                    if !nonzero(*preparation_evidence_sha256)
                        || request.capability != ScopedCapability::GitLocal
                        || (directory.access != ScopedDirectoryAccess::ReadOnly
                            && !matches!(origin, ScopedInvocationOrigin::ModelAttempt(_)))
                    {
                        return Err(ScopedInvocationError::Invalid("Git preparation scope"));
                    }
                }
            }
        }
        if !cwd {
            return Err(ScopedInvocationError::Invalid(
                "working directory has no accepted scope",
            ));
        }
        for tree in &request.runtime_read_execute {
            if !bounded_path(&tree.root) || !nonzero(tree.sha256) || tree.file_count == 0 {
                return Err(ScopedInvocationError::Invalid("pinned runtime scope"));
            }
        }
        match &request.io {
            ScopedIo::Bounded {
                maximum_stdout_bytes,
                maximum_stderr_bytes,
                readiness_prefix,
                release_stdin,
            } => {
                if *maximum_stdout_bytes == 0
                    || *maximum_stdout_bytes > 64 * 1024 * 1024
                    || *maximum_stderr_bytes > 64 * 1024 * 1024
                    || readiness_prefix
                        .as_ref()
                        .is_some_and(|v| v.is_empty() || v.len() > 4096)
                    || release_stdin.as_ref().is_some_and(|v| v.len() > 4096)
                    || request.capability == ScopedCapability::McpStdio
                {
                    return Err(ScopedInvocationError::Invalid("bounded IO limits"));
                }
            }
            ScopedIo::Stdio {
                maximum_frame_bytes,
                maximum_session_bytes,
                maximum_stderr_bytes,
            } => {
                if request.capability != ScopedCapability::McpStdio
                    || *maximum_frame_bytes == 0
                    || *maximum_frame_bytes > 64 * 1024 * 1024
                    || (*maximum_session_bytes != 0
                        && (*maximum_session_bytes < *maximum_frame_bytes
                            || *maximum_session_bytes > 1024 * 1024 * 1024))
                    || *maximum_stderr_bytes > 64 * 1024 * 1024
                {
                    return Err(ScopedInvocationError::Invalid("stdio IO limits"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{ActionAttemptId, ActionId};
    fn fixture() -> (ScopedAuthority, ScopedAttemptIdentity, ScopedRequest) {
        let task = TaskId::new();
        let workbench = WorkbenchId::new();
        let proof = Sha256Digest::hash(b"explicit structural fixture, not an execution admission");
        let authority = ScopedAuthority {
            version: 1,
            execution_host_id: "structural-native-host".into(),
            chat_id: Some(uuid::Uuid::now_v7().to_string()),
            conversation_id: ConversationId::new(),
            owner_id: Some(OwnerId::new()),
            task_id: Some(task),
            workbench_id: Some(workbench),
            project_root: PathBuf::from(r"C:\scoped-shape-fixture\project"),
            desktop_binding_evidence_sha256: proof,
            runtime_profile_evidence_sha256: proof,
        };
        let identity = ScopedAttemptIdentity {
            version: 1,
            action_attempt_id: ActionAttemptId::new(),
            action_id: ActionId::new(),
            task_id: task,
            workbench_id: workbench,
            tool: "research.select".into(),
            arguments_sha256: proof,
        };
        let request = ScopedRequest {
            capability: ScopedCapability::PdfText,
            request_evidence_sha256: proof,
            program: PinnedExecutable {
                name: "structural-parser-not-executed".into(),
                path: PathBuf::from(r"C:\scoped-shape-fixture\runtime\parser.exe"),
                sha256: proof,
            },
            runtime_read_execute: vec![],
            arguments: vec!["input.pdf".into()],
            environment: BTreeMap::new(),
            working_directory: authority.project_root.clone(),
            directories: vec![ScopedDirectory {
                root: authority.project_root.clone(),
                access: ScopedDirectoryAccess::ReadOnly,
                binding: ScopedDirectoryBinding::SelectedProject {
                    desktop_binding_evidence_sha256: proof,
                },
            }],
            network: ScopedNetwork::Offline,
            egress_policy: EgressPolicy::Offline,
            timeout_ms: 1000,
            terminate_grace_ms: 100,
            io: ScopedIo::Bounded {
                maximum_stdout_bytes: 1024,
                maximum_stderr_bytes: 1024,
                readiness_prefix: None,
                release_stdin: None,
            },
        };
        (authority, identity, request)
    }
    #[test]
    fn immutable_attempt_and_scope_derive_distinct_verified_container_identity() {
        let (authority, identity, request) = fixture();
        let _scope = scoped_attempt::enter(identity).unwrap();
        let first =
            ScopedInvocation::for_current_attempt(authority.clone(), request.clone()).unwrap();
        let repeated =
            ScopedInvocation::for_current_attempt(authority.clone(), request.clone()).unwrap();
        first.verify_identity().unwrap();
        assert_eq!(first.container_id(), repeated.container_id());
        assert_eq!(first.invocation_sha256(), repeated.invocation_sha256());
        let mut wider = request;
        wider.directories[0].access = ScopedDirectoryAccess::ReadWrite;
        let different = ScopedInvocation::for_current_attempt(authority.clone(), wider).unwrap();
        assert_ne!(first.container_id(), different.container_id());
        let mut wrong = authority;
        wrong.task_id = Some(TaskId::new());
        assert!(ScopedInvocation::for_current_attempt(wrong, first.request.clone()).is_err());
        let mut altered = serde_json::to_value(&first).unwrap();
        altered["container_id"] = serde_json::json!(uuid::Uuid::now_v7().to_string());
        let altered: ScopedInvocation = serde_json::from_value(altered).unwrap();
        assert!(altered.verify_identity().is_err());
    }
    #[test]
    fn missing_controller_identity_and_inconsistent_network_or_owner_origin_reject() {
        let (mut authority, _identity, mut request) = fixture();
        assert!(matches!(
            ScopedInvocation::for_current_attempt(authority.clone(), request.clone()),
            Err(ScopedInvocationError::MissingAttempt)
        ));
        authority.owner_id = None;
        authority.task_id = None;
        authority.workbench_id = None;
        let origin = ScopedOwnerIngress {
            version: 1,
            execution_host_id: authority.execution_host_id.clone(),
            chat_id: authority.chat_id.clone().unwrap(),
            conversation_id: authority.conversation_id,
            request_id: uuid::Uuid::now_v7().to_string(),
            upload_id: uuid::Uuid::now_v7().to_string(),
            upload_receipt_sha256: Sha256Digest::hash(b"structural upload receipt"),
            payload_sha256: Sha256Digest::hash(b"structural payload"),
        };
        let valid =
            ScopedInvocation::for_owner_ingress(authority.clone(), origin.clone(), request.clone())
                .unwrap();
        valid.verify_identity().unwrap();
        assert!(valid.authority.task_id.is_none());
        request.network = ScopedNetwork::InternetClient;
        assert!(ScopedInvocation::for_owner_ingress(
            authority.clone(),
            origin.clone(),
            request.clone()
        )
        .is_err());
        request.network = ScopedNetwork::Offline;
        request.capability = ScopedCapability::McpStdio;
        assert!(ScopedInvocation::for_owner_ingress(authority, origin, request).is_err());
    }
    #[test]
    fn actual_resource_episode_supports_no_ui_chat_id_without_fabricating_attempt() {
        let (mut authority, _, mut request) = fixture();
        authority.chat_id = None;
        request.capability = ScopedCapability::GitLocal;
        let service = ScopedRuntimeService {
            version: 1,
            execution_host_id: authority.execution_host_id.clone(),
            conversation_id: authority.conversation_id,
            task_id: authority.task_id.unwrap(),
            workbench_id: authority.workbench_id.unwrap(),
            worker_lease_id: local_ai_core::WorkerLeaseId::new(),
            worker_id: local_ai_core::WorkerId::new(),
            lease_generation: 1,
            worker_lease_integrity_sha256: Sha256Digest::hash(b"structural lease proof"),
            runtime_profile_evidence_sha256: authority.runtime_profile_evidence_sha256,
            service_name: "git-discovery".into(),
            service_profile_sha256: Sha256Digest::hash(b"accepted service"),
            startup_intent_evidence_sha256: Sha256Digest::hash(b"actual startup intent"),
        };
        let admitted = ScopedInvocation::for_runtime_service(
            authority.clone(),
            service.clone(),
            request.clone(),
        )
        .unwrap();
        admitted.verify_identity().unwrap();
        assert!(matches!(
            admitted.origin,
            ScopedInvocationOrigin::RuntimeService(_)
        ));
        let mut wrong = service.clone();
        wrong.runtime_profile_evidence_sha256 = Sha256Digest::hash(b"otherprofile");
        assert!(
            ScopedInvocation::for_runtime_service(authority.clone(), wrong, request.clone())
                .is_err()
        );
        request.directories[0].access = ScopedDirectoryAccess::ReadWrite;
        assert!(ScopedInvocation::for_runtime_service(
            authority.clone(),
            service.clone(),
            request.clone()
        )
        .is_err());
        request.directories[0].access = ScopedDirectoryAccess::ReadOnly;
        request.timeout_ms = 0;
        assert!(ScopedInvocation::for_runtime_service(
            authority.clone(),
            service.clone(),
            request.clone()
        )
        .is_err());
        request.capability = ScopedCapability::McpStdio;
        request.io = ScopedIo::Stdio {
            maximum_frame_bytes: 64 * 1024 * 1024,
            maximum_session_bytes: 1024 * 1024 * 1024,
            maximum_stderr_bytes: 1024,
        };
        let service_lifetime = ScopedInvocation::for_runtime_service(
            authority.clone(),
            service.clone(),
            request.clone(),
        )
        .unwrap();
        service_lifetime.verify_identity().unwrap();
        request.capability = ScopedCapability::PdfText;
        assert!(ScopedInvocation::for_runtime_service(authority, service, request).is_err());
    }
}
