use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_browser::{
    BrowserActionReceipt, BrowserButton, BrowserCommand, BrowserEngine, BrowserSessionCloseReceipt,
    BrowserSessionManager, BrowserSessionManagerError, BrowserSessionReceipt,
    BrowserSessionRequest, BrowserWaitUntil,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{
    ActionId, BrowserSessionId, CapabilityName, EgressPolicy, Locality, Sha256Digest,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use local_ai_vault::CredentialVault;
use schemars::{JsonSchema, schema_for};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

pub const BROWSER_SESSION_START_TOOL: &str = "browser.session.start";
pub const BROWSER_ACTION_TOOL: &str = "browser.action";
pub const BROWSER_NAVIGATE_TOOL: &str = "browser.navigate";
pub const BROWSER_CAPTURE_TOOL: &str = "browser.capture";
pub const BROWSER_CLICK_TOOL: &str = "browser.click";
pub const BROWSER_SESSION_CLOSE_TOOL: &str = "browser.session.close";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub fn browser_tool_registrations<E: BrowserEngine>(
    identity: &BrowserToolIdentity,
    manager: &BrowserSessionManager<'_, E>,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    Ok(vec![
        registration::<BrowserStartArguments, BrowserSessionReceipt>(
            BROWSER_SESSION_START_TOOL,
            "Start isolated action-browser session",
            "Start with {} for a disposable, headless 1280x720 browser using the runtime's configured network scope. Returns a session ID and snapshot; reuse that ID. All fields are optional overrides. network_scope may narrow access but cannot exceed the configured scope; exact_origins uses HTTP(S) origins without paths. Persistent state requires explicit state_mode. On capacity error, close an existing session before retrying.",
            vec!["browser", "session", "start", "web", "action"],
            vec![EffectClass::ProcessControl],
            identity,
            manager,
        )?,
        registration::<BrowserActionArguments, BrowserActionReceipt>(
            BROWSER_ACTION_TOOL,
            "Execute semantic browser action",
            "command is a JSON object, never quoted JSON. Navigate: {browser_session_id:ID,command:{kind:navigate,url:HTTP_URL}}; wait_until defaults to dom_content_loaded. Only HTTP(S) URLs; file:// and workspace paths are unsupported. A local project needs a reachable HTTP(S) preview URL. Fill: command={kind:fill,expected_snapshot_sha256,element_ref,input:{source:literal,value:TEXT}}. Actions return a fresh snapshot. Also supports press, select, hover, drag (element_ref + target_ref), scroll (delta_x/delta_y), and pages. Set one exact next-dialog decision with kind=set_dialog_handler, expected_snapshot_sha256, dialog_type, message, accept, prompt_text; then trigger it. Unexpected dialogs are dismissed. Upload: prepare_upload(file_name,text) stages explicit text up to256KiB and returns upload_artifacts[].handle; pass those handles to upload with a fresh snapshot and file-input ref. Small downloads also return session-scoped upload handles; arbitrary paths are unsupported. After timeout use command.kind=observe before retrying. Read retained text with kind=read_text, expected_snapshot_sha256, optional query/offset_bytes; continue at text_window.next_offset_bytes.",
            vec!["browser", "click", "fill", "navigate", "download", "form"],
            vec![EffectClass::ExternalMutation],
            identity,
            manager,
        )?,
        registration::<BrowserNavigateArguments, BrowserActionReceipt>(
            BROWSER_NAVIGATE_TOOL,
            "Navigate action-browser page",
            "Open an HTTP(S) URL; returns a page snapshot with access.http_status/state. A completed navigation may show an HTTP error or verification page rather than the requested content. wait_until defaults to dom_content_loaded; network_idle is optional. For omitted text, use browser.action read_text with a query or next offset. After timeout, observe the same session before retrying.",
            vec!["browser", "navigate", "url", "web", "page"],
            vec![EffectClass::ExternalMutation],
            identity,
            manager,
        )?,
        registration::<BrowserClickArguments, BrowserActionReceipt>(
            BROWSER_CLICK_TOOL,
            "Click semantic browser element",
            "Click one bare element ref (e2 from [ref=e2]) with the snapshot digest from the same session and page. A blank page has no click target; navigate or observe first. Optionally retain an expected download. To fill/type a form field, use browser.action with command.kind=fill and input={source:literal,value:TEXT}.",
            vec!["browser", "click", "element", "download", "semantic"],
            vec![EffectClass::ExternalMutation],
            identity,
            manager,
        )?,
        registration::<BrowserCaptureArguments, BrowserActionReceipt>(
            BROWSER_CAPTURE_TOOL,
            "Capture browser screenshot",
            "Capture the current viewport (full_page=true for the whole page). Return a retained PNG identity and fresh page text; use text element refs for actions. Image input is required to visually inspect the PNG.",
            vec!["browser", "capture", "screenshot", "image", "ui", "layout"],
            vec![EffectClass::ReadOnly],
            identity,
            manager,
        )?,
        registration::<BrowserCloseArguments, BrowserSessionCloseReceipt>(
            BROWSER_SESSION_CLOSE_TOOL,
            "Close action-browser session",
            "Close the exact browser session and retain its final snapshot identity and completed action count.",
            vec!["browser", "session", "close", "cleanup"],
            vec![EffectClass::ProcessControl],
            identity,
            manager,
        )?,
    ])
}

#[allow(clippy::too_many_arguments)]
fn registration<I: JsonSchema, O: JsonSchema>(
    name: &str,
    title: &str,
    summary: &str,
    keywords: Vec<&str>,
    effects: Vec<EffectClass>,
    identity: &BrowserToolIdentity,
    manager: &BrowserSessionManager<'_, impl BrowserEngine>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(name)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in browser capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(O))?;
    strip_rust_numeric_formats(&mut input_schema);
    constrain_element_refs(&mut input_schema);
    if name == BROWSER_SESSION_START_TOOL && let Some(configured) = manager.visible_browsing_configured() {
        input_schema["properties"]["headless"]["description"] = json!(if configured {
            "Visible mode is configured. headless=false opens visible Chrome; some sites deny headless sessions. Choose the mode for this session."
        } else {
            "Visible mode is not configured in this runtime. Use headless=true."
        });
    }
    strip_rust_numeric_formats(&mut output_schema);
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name)?,
            version: identity.version.clone(),
            title: title.into(),
            summary: summary.into(),
            keywords: keywords.into_iter().map(str::to_owned).collect(),
            effects,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(1024),
                expected_duration_ms: Some(30_000),
                supports_background: true,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(manager.profile().engine.runtime_sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserStartArguments {
    /// Omit for a platform-issued ID. An explicit ID must be `UUIDv7`.
    #[serde(default)]
    browser_session_id: Option<BrowserSessionId>,
    /// Omit to inherit the configured runtime scope; explicit scope cannot exceed it.
    #[serde(default)]
    network_scope: Option<local_ai_browser::BrowserNetworkScope>,
    /// Omit for disposable state. Persistent storage is always explicit.
    #[serde(default = "default_browser_state")]
    state_mode: local_ai_browser::BrowserStateMode,
    /// True runs without a desktop. False requires the runtime's configured display.
    #[serde(default = "default_headless")]
    headless: bool,
    #[serde(default = "default_viewport_width")]
    #[schemars(range(min = 320, max = 16_384))]
    viewport_width: u32,
    #[serde(default = "default_viewport_height")]
    #[schemars(range(min = 240, max = 16_384))]
    viewport_height: u32,
}

impl BrowserStartArguments {
    fn into_request(self, action_id: ActionId, scope: &local_ai_browser::BrowserNetworkScope) -> BrowserSessionRequest {
        BrowserSessionRequest {
            // The platform action identity is stable across execution/recovery.
            // Never mint a different browser session when an action is replayed.
            browser_session_id: self
                .browser_session_id
                .unwrap_or_else(|| BrowserSessionId::from_uuid(action_id.as_uuid())),
            network_scope: self.network_scope.unwrap_or_else(||scope.clone()),
            state_mode: self.state_mode,
            headless: self.headless,
            viewport_width: self.viewport_width,
            viewport_height: self.viewport_height,
        }
    }
}

fn default_browser_state() -> local_ai_browser::BrowserStateMode { local_ai_browser::BrowserStateMode::Disposable }
fn default_headless() -> bool { true }
fn default_viewport_width() -> u32 { 1280 }
fn default_viewport_height() -> u32 { 720 }

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserActionArguments {
    browser_session_id: BrowserSessionId,
    /// JSON object, not a JSON-encoded string. Example: {"kind":"navigate","url":"https://example.com"}.
    command: BrowserCommand,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserNavigateArguments {
    browser_session_id: BrowserSessionId,
    /// HTTP(S) URL, not a workspace file path or file:// URL.
    url: String,
    #[serde(default = "default_navigation_wait")]
    wait_until: BrowserWaitUntil,
}

fn default_navigation_wait() -> BrowserWaitUntil {
    BrowserWaitUntil::DomContentLoaded
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserCaptureArguments {
    browser_session_id: BrowserSessionId,
    #[serde(default)]
    full_page: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserClickArguments {
    browser_session_id: BrowserSessionId,
    /// Exact 64-character SHA-256 from the current snapshot; never an options object.
    expected_snapshot_sha256: Sha256Digest,
    /// An element reference from that same snapshot. Observe again after page changes.
    element_ref: String,
    button: BrowserButton,
    click_count: u8,
    expect_download: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct BrowserCloseArguments {
    browser_session_id: BrowserSessionId,
}

struct BrowserExecutorContext<'a> {
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    isolation_profile_sha256: Sha256Digest,
}

impl BrowserExecutorContext<'_> {
    fn validate<E: BrowserEngine>(
        &self,
        proposal: &ActionProposal,
        expected_tool: &str,
        manager: &BrowserSessionManager<'_, E>,
    ) -> Result<(), BrowserToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != expected_tool
            || self.attempt.tool.descriptor.name.as_str() != expected_tool
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != manager.profile_sha256()
            || self.attempt.isolation_profile_sha256 != self.isolation_profile_sha256
            || self.attempt.tool.descriptor.runtime_sha256
                != Some(manager.profile().engine.runtime_sha256)
        {
            return Err(BrowserToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, BrowserToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }
}

pub struct BrowserStartToolExecutor<'manager, 'store, E> {
    manager: &'manager mut BrowserSessionManager<'store, E>,
    context: BrowserExecutorContext<'manager>,
    opened_at_ms: i64,
    vault: Option<&'manager mut CredentialVault>,
}

impl<'manager, 'store, E: BrowserEngine> BrowserStartToolExecutor<'manager, 'store, E> {
    #[must_use]
    pub fn new(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        opened_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            opened_at_ms,
            vault: None,
        }
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_vault(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        vault: &'manager mut CredentialVault,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        opened_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            opened_at_ms,
            vault: Some(vault),
        }
    }
}

impl<E: BrowserEngine> ToolExecutor for BrowserStartToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.context
                .validate(proposal, BROWSER_SESSION_START_TOOL, self.manager)?;
            let request = crate::decode_tool_arguments::<BrowserStartArguments>(proposal.input.clone())?
                .into_request(proposal.action_id, &self.manager.profile().authorized_network_scope);
            if !request.browser_session_id.is_v7() {
                return self.context.observation(
                    proposal,
                    ActionStatus::Failed,
                    "action-browser session did not start",
                    json!({"error_code":"invalid_browser_session_id", "message":
                        "browser_session_id must be UUIDv7. Omit browser_session_id to let the platform issue it, then reuse the returned ID."}),
                );
            }
            let result = if let Some(vault) = self.vault.as_deref_mut() {
                self.manager
                    .start_with_vault(&request, vault, self.opened_at_ms)
            } else {
                self.manager.start(&request, self.opened_at_ms)
            };
            browser_result(
                &self.context,
                proposal,
                result,
                "action-browser session started",
                "action-browser session did not start",
            )
        })();
        crate::recover_tool_argument_result(self.context.evidence,proposal,result)
    }
}

impl<E: BrowserEngine> ActionReconciler for BrowserStartToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.context
            .validate(proposal, BROWSER_SESSION_START_TOOL, self.manager)?;
        let request = crate::decode_tool_arguments::<BrowserStartArguments>(proposal.input.clone())?
            .into_request(proposal.action_id, &self.manager.profile().authorized_network_scope);
        reconcile_interrupted_browser_action(
            &self.context,
            self.manager,
            proposal,
            request.browser_session_id,
        )
    }
}

pub struct BrowserActionToolExecutor<'manager, 'store, E> {
    manager: &'manager mut BrowserSessionManager<'store, E>,
    context: BrowserExecutorContext<'manager>,
    vault: Option<&'manager mut CredentialVault>,
    resolved_at_ms: i64,
}

impl<'manager, 'store, E: BrowserEngine> BrowserActionToolExecutor<'manager, 'store, E> {
    #[must_use]
    pub fn new(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            vault: None,
            resolved_at_ms: 0,
        }
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_vault(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        vault: &'manager mut CredentialVault,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        resolved_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            vault: Some(vault),
            resolved_at_ms,
        }
    }
}

impl<E: BrowserEngine> ToolExecutor for BrowserActionToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.context
                .validate(proposal, BROWSER_ACTION_TOOL, self.manager)?;
            let arguments: BrowserActionArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            let result = if let Some(vault) = self.vault.as_deref_mut() {
                self.manager.execute_with_vault(
                    arguments.browser_session_id,
                    &arguments.command,
                    vault,
                    self.resolved_at_ms,
                )
            } else {
                self.manager
                    .execute(arguments.browser_session_id, &arguments.command)
            };
            browser_action_result(
                &self.context,
                proposal,
                self.manager,
                arguments.browser_session_id,
                result,
                "semantic browser action completed",
                "semantic browser action did not complete",
            )
        })();
        crate::recover_tool_argument_result(self.context.evidence,proposal,result)
    }
}

impl<E: BrowserEngine> ActionReconciler for BrowserActionToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.context
            .validate(proposal, BROWSER_ACTION_TOOL, self.manager)?;
        let arguments: BrowserActionArguments = crate::decode_tool_arguments(proposal.input.clone())?;
        reconcile_interrupted_browser_action(
            &self.context,
            self.manager,
            proposal,
            arguments.browser_session_id,
        )
    }
}

#[derive(Clone, Copy)]
enum SemanticBrowserOperation {
    Capture,
    Navigate,
    Click,
}

impl SemanticBrowserOperation {
    const fn tool_name(self) -> &'static str {
        match self {
            Self::Capture => BROWSER_CAPTURE_TOOL,
            Self::Navigate => BROWSER_NAVIGATE_TOOL,
            Self::Click => BROWSER_CLICK_TOOL,
        }
    }
}

/// Executor for model-ergonomic single-command browser tools. The underlying
/// manager, receipt, isolation, and controller boundary are identical to the
/// lower-level `browser.action` tool.
pub struct BrowserSemanticToolExecutor<'manager, 'store, E> {
    manager: &'manager mut BrowserSessionManager<'store, E>,
    context: BrowserExecutorContext<'manager>,
    operation: SemanticBrowserOperation,
}

impl<'manager, 'store, E: BrowserEngine> BrowserSemanticToolExecutor<'manager, 'store, E> {
    #[must_use]
    pub fn navigate(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
    ) -> Self {
        Self::new(
            manager,
            evidence,
            catalog,
            attempt,
            isolation_profile_sha256,
            SemanticBrowserOperation::Navigate,
        )
    }

    #[must_use]
    pub fn click(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
    ) -> Self {
        Self::new(
            manager,
            evidence,
            catalog,
            attempt,
            isolation_profile_sha256,
            SemanticBrowserOperation::Click,
        )
    }

    #[must_use]
    pub fn capture(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
    ) -> Self {
        Self::new(
            manager,
            evidence,
            catalog,
            attempt,
            isolation_profile_sha256,
            SemanticBrowserOperation::Capture,
        )
    }

    fn new(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        operation: SemanticBrowserOperation,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            operation,
        }
    }
}

impl<E: BrowserEngine> ToolExecutor for BrowserSemanticToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.context
                .validate(proposal, self.operation.tool_name(), self.manager)?;
            let (browser_session_id, command) = match self.operation {
                SemanticBrowserOperation::Capture => {
                    let arguments: BrowserCaptureArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    (
                        arguments.browser_session_id,
                        BrowserCommand::Capture {
                            full_page: arguments.full_page,
                        },
                    )
                }
                SemanticBrowserOperation::Navigate => {
                    let arguments: BrowserNavigateArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    (
                        arguments.browser_session_id,
                        BrowserCommand::Navigate {
                            url: arguments.url,
                            wait_until: arguments.wait_until,
                        },
                    )
                }
                SemanticBrowserOperation::Click => {
                    let arguments: BrowserClickArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    (
                        arguments.browser_session_id,
                        BrowserCommand::Click {
                            expected_snapshot_sha256: arguments.expected_snapshot_sha256,
                            element_ref: arguments.element_ref,
                            button: arguments.button,
                            click_count: arguments.click_count,
                            expect_download: arguments.expect_download,
                        },
                    )
                }
            };
            let result = self.manager.execute(browser_session_id, &command);
            browser_action_result(
                &self.context,
                proposal,
                self.manager,
                browser_session_id,
                result,
                "semantic browser action completed",
                "semantic browser action did not complete",
            )
        })();
        crate::recover_tool_argument_result(self.context.evidence,proposal,result)
    }
}

impl<E: BrowserEngine> ActionReconciler for BrowserSemanticToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.context
            .validate(proposal, self.operation.tool_name(), self.manager)?;
        let browser_session_id = match self.operation {
            SemanticBrowserOperation::Capture => {
                crate::decode_tool_arguments::<BrowserCaptureArguments>(proposal.input.clone())?
                    .browser_session_id
            }
            SemanticBrowserOperation::Navigate => {
                crate::decode_tool_arguments::<BrowserNavigateArguments>(proposal.input.clone())?
                    .browser_session_id
            }
            SemanticBrowserOperation::Click => {
                crate::decode_tool_arguments::<BrowserClickArguments>(proposal.input.clone())?
                    .browser_session_id
            }
        };
        reconcile_interrupted_browser_action(
            &self.context,
            self.manager,
            proposal,
            browser_session_id,
        )
    }
}

pub struct BrowserCloseToolExecutor<'manager, 'store, E> {
    manager: &'manager mut BrowserSessionManager<'store, E>,
    context: BrowserExecutorContext<'manager>,
    closed_at_ms: i64,
    vault: Option<&'manager mut CredentialVault>,
}

impl<'manager, 'store, E: BrowserEngine> BrowserCloseToolExecutor<'manager, 'store, E> {
    #[must_use]
    pub fn new(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        closed_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            closed_at_ms,
            vault: None,
        }
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_vault(
        manager: &'manager mut BrowserSessionManager<'store, E>,
        vault: &'manager mut CredentialVault,
        evidence: &'manager EvidenceStore,
        catalog: &'manager ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        closed_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            context: BrowserExecutorContext {
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
            },
            closed_at_ms,
            vault: Some(vault),
        }
    }
}

impl<E: BrowserEngine> ToolExecutor for BrowserCloseToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.context
                .validate(proposal, BROWSER_SESSION_CLOSE_TOOL, self.manager)?;
            let arguments: BrowserCloseArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            let result = if let Some(vault) = self.vault.as_deref_mut() {
                self.manager
                    .close_with_vault(arguments.browser_session_id, vault, self.closed_at_ms)
            } else {
                self.manager
                    .close(arguments.browser_session_id, self.closed_at_ms)
            };
            browser_result(
                &self.context,
                proposal,
                result,
                "action-browser session closed",
                "action-browser session did not close",
            )
        })();
        crate::recover_tool_argument_result(self.context.evidence,proposal,result)
    }
}

impl<E: BrowserEngine> ActionReconciler for BrowserCloseToolExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.context
            .validate(proposal, BROWSER_SESSION_CLOSE_TOOL, self.manager)?;
        let arguments: BrowserCloseArguments = crate::decode_tool_arguments(proposal.input.clone())?;
        reconcile_interrupted_browser_action(
            &self.context,
            self.manager,
            proposal,
            arguments.browser_session_id,
        )
    }
}

fn reconcile_interrupted_browser_action<E: BrowserEngine>(
    context: &BrowserExecutorContext<'_>,
    manager: &mut BrowserSessionManager<'_, E>,
    proposal: &ActionProposal,
    browser_session_id: BrowserSessionId,
) -> Result<ActionObservation, BrowserToolExecutorError> {
    let recovery = manager.quarantine_interrupted_session(browser_session_id);
    context.observation(
        proposal,
        ActionStatus::Failed,
        "interrupted browser effect was not repeated",
        json!({
            "error_code": "interrupted_effect_unproven",
            "message": "the interrupted browser effect had no exact durable result; its session was quarantined without re-execution",
            "recovery": recovery,
        }),
    )
}

fn browser_action_result<E: BrowserEngine>(
    context: &BrowserExecutorContext<'_>,
    proposal: &ActionProposal,
    manager: &mut BrowserSessionManager<'_, E>,
    session: BrowserSessionId,
    result: Result<BrowserActionReceipt, BrowserSessionManagerError>,
    passed_summary: &str,
    failed_summary: &str,
) -> Result<ActionObservation, BrowserToolExecutorError> {
    let stale = match &result {
        Err(BrowserSessionManagerError::StaleSnapshot { .. }) => true,
        Err(BrowserSessionManagerError::Engine(error)) => error.code == "stale_element_ref",
        _ => false,
    };
    if !stale {
        return browser_result(context, proposal, result, passed_summary, failed_summary);
    }
    let error = result.err().expect("stale result");
    let refreshed = manager.execute(session, &BrowserCommand::Observe);
    let mut output = json!({
        "error_code": browser_error_code(&error),
        "message": error.to_string(),
        "recovery_hint": "Inspect the refreshed snapshot, confirm the intended control, then submit a new click using its element_ref. The failed action was not replayed.",
        "action_replayed": false,
        "browser_session_id": session
    });
    match refreshed {
        Ok(receipt) => output["refresh"] = serde_json::to_value(receipt)?,
        Err(refresh_error) => {
            output["refresh_error"] = json!(refresh_error.to_string());
            output["recovery_hint"] = json!("The refresh failed. Observe the session before choosing another action.");
        }
    }
    context.observation(proposal, ActionStatus::Failed, failed_summary, output)
}

fn browser_result<T: serde::Serialize>(
    context: &BrowserExecutorContext<'_>,
    proposal: &ActionProposal,
    result: Result<T, BrowserSessionManagerError>,
    passed_summary: &str,
    failed_summary: &str,
) -> Result<ActionObservation, BrowserToolExecutorError> {
    match result {
        Ok(receipt) => {
            let output = serde_json::to_value(receipt)?;
            context.catalog.validate_output(&context.attempt, &output)?;
            let access = output.pointer("/snapshot/access").or_else(|| output.pointer("/initial_snapshot/access"));
            let summary = if access.and_then(|access|access["state"].as_str()).is_some_and(|state|!matches!(state,"http_success"|"redirect")) {
                "browser observed an HTTP error or verification page; requested content was not retrieved"
            } else { passed_summary };
            context.observation(proposal, ActionStatus::Passed, summary, output)
        }
        Err(error) => context.observation(
            proposal,
            ActionStatus::Failed,
            failed_summary,
            json!({
                "error_code": browser_error_code(&error),
                "message": error.to_string(),
                "recovery_hint": if proposal.action_kind == BROWSER_SESSION_START_TOOL {
                    Some("No session was created. Correct the startup error, then use browser.session.start. Visible mode needs a configured display; headless=true does not.")
                } else { browser_recovery_hint(&error) },
            }),
        ),
    }
}

fn browser_recovery_hint(error: &BrowserSessionManagerError) -> Option<&'static str> {
    match error {
        BrowserSessionManagerError::InvalidUrl => Some(
            "Use an HTTP(S) URL. file:// and workspace paths are unsupported. For a local project, obtain a reachable preview URL; changing file:// syntax will not make it accessible.",
        ),
        BrowserSessionManagerError::Engine(error) if error.code == "display_unavailable" => Some(
            "No session was created. Use headless=true, or configure the owner-authorized display before starting a visible browser.",
        ),
        BrowserSessionManagerError::SessionCapacity => Some(
            "Close an existing session with browser.session.close before starting another. Repeating start cannot free capacity.",
        ),
        BrowserSessionManagerError::SessionRequiresReconciliation { .. }
        | BrowserSessionManagerError::StaleSnapshot { .. }
        | BrowserSessionManagerError::InvalidElementReference
        | BrowserSessionManagerError::Engine(_) => Some(
            "Use browser.action with command.kind=observe to inspect current state, or close the session. Observation does not prove or repeat the previous action.",
        ),
        BrowserSessionManagerError::UnknownSession { .. } => Some(
            "Use the session ID returned by browser.session.start. A closed or interrupted session may require a new start.",
        ),
        _ => None,
    }
}

fn browser_error_code(error: &BrowserSessionManagerError) -> &'static str {
    match error {
        BrowserSessionManagerError::Engine(error) if error.code == "stale_element_ref" => "stale_element_ref",
        BrowserSessionManagerError::Engine(error) if error.code == "display_unavailable" => "display_unavailable",
        BrowserSessionManagerError::InvalidProfile => "invalid_profile",
        BrowserSessionManagerError::EngineIdentityMismatch => "engine_identity_mismatch",
        BrowserSessionManagerError::InvalidSessionRequest => "invalid_session_request",
        BrowserSessionManagerError::InvalidCommand => "invalid_command",
        BrowserSessionManagerError::InvalidElementReference => "invalid_element_ref",
        BrowserSessionManagerError::InvalidUrl => "invalid_url",
        BrowserSessionManagerError::NetworkScopeViolation { .. } => "network_scope_violation",
        BrowserSessionManagerError::NetworkScopeEscalation => "network_scope_escalation",
        BrowserSessionManagerError::InvalidEngineOutput => "invalid_engine_output",
        BrowserSessionManagerError::InvalidDownload => "invalid_download",
        BrowserSessionManagerError::InvalidTimestamp => "invalid_timestamp",
        BrowserSessionManagerError::SessionCapacity => "session_capacity",
        BrowserSessionManagerError::CaptureUnavailable => "capture_unavailable",
        BrowserSessionManagerError::ActionCapacity => "action_capacity",
        BrowserSessionManagerError::SessionExists { .. } => "session_exists",
        BrowserSessionManagerError::UnknownSession { .. } => "unknown_session",
        BrowserSessionManagerError::SessionRequiresReconciliation { .. } => {
            "session_requires_reconciliation"
        }
        BrowserSessionManagerError::StaleSnapshot { .. } => "stale_snapshot",
        BrowserSessionManagerError::CredentialResolutionRequired => {
            "credential_resolution_required"
        }
        BrowserSessionManagerError::CredentialFieldMissing => "credential_field_missing",
        BrowserSessionManagerError::UnsupportedCredentialTarget => "unsupported_credential_target",
        BrowserSessionManagerError::InvalidStorageState => "invalid_storage_state",
        BrowserSessionManagerError::Credential(_) => "credential_failed",
        BrowserSessionManagerError::Engine(_) => "engine_failed",
        BrowserSessionManagerError::Evidence(_) => "evidence_failed",
        BrowserSessionManagerError::Io(_) => "io_failed",
        BrowserSessionManagerError::Json(_) => "json_failed",
    }
}

fn constrain_element_refs(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(constrain_element_refs),
        Value::Object(object) => {
            if let Some(reference) = object.get_mut("properties").and_then(|p| p.get_mut("element_ref")) {
                reference["pattern"] = json!("^[A-Za-z0-9_.:-]{1,256}$");
                reference["description"] = json!("Bare reference from the same session's current snapshot: e2 from [ref=e2]. Omit the ref= prefix and brackets.");
            }
            object.values_mut().for_each(constrain_element_refs);
        }
        _ => {}
    }
}

fn strip_rust_numeric_formats(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values {
                strip_rust_numeric_formats(value);
            }
        }
        Value::Object(object) => {
            if object
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|format| {
                    matches!(
                        format,
                        "uint"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "usize"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "isize"
                    )
                })
            {
                object.remove("format");
            }
            for value in object.values_mut() {
                strip_rust_numeric_formats(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[derive(Debug, Error)]
pub enum BrowserToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned browser-tool attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("browser arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("browser evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
}

#[cfg(test)]
mod recovery_contract_tests {
    use super::*;

    #[test]
    fn empty_browser_start_uses_profile_scope_and_stable_disposable_defaults() {
        let mut schema=serde_json::to_value(schema_for!(BrowserStartArguments)).unwrap();strip_rust_numeric_formats(&mut schema);
        let validator=local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        validator.validate(&json!({})).unwrap();
        let scope=local_ai_browser::BrowserNetworkScope::ExactOrigins{origins:vec!["https://example.com".into()]};let action=ActionId::new();
        let decode=||serde_json::from_value::<BrowserStartArguments>(json!({})).unwrap().into_request(action,&scope);
        let request=decode();assert_eq!(request,decode());assert_eq!(request.network_scope,scope);assert!(request.headless);assert_eq!((request.viewport_width,request.viewport_height),(1280,720));assert!(matches!(request.state_mode,local_ai_browser::BrowserStateMode::Disposable));
        let explicit=json!({"browser_session_id":BrowserSessionId::new(),"network_scope":{"mode":"exact_origins","origins":["https://example.com"]},"state_mode":{"mode":"disposable"},"headless":false,"viewport_width":393,"viewport_height":850});
        validator.validate(&explicit).unwrap();let other=serde_json::from_value::<BrowserStartArguments>(explicit).unwrap().into_request(action,&scope);assert!(!other.headless);assert_eq!((other.viewport_width,other.viewport_height),(393,850));
        for bad in [json!({"viewport_width":1}),json!({"headless":"true"}),json!({"state_mode":{"mode":"persistent"}})] {assert!(validator.validate(&bad).is_err());}
    }

    #[test]
    fn browser_navigation_default_and_schema_agree_and_quoted_command_stays_invalid() {
        let mut schema=serde_json::to_value(schema_for!(BrowserActionArguments)).unwrap();
        strip_rust_numeric_formats(&mut schema);
        constrain_element_refs(&mut schema);
        let validator=local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        let request=json!({"browser_session_id":BrowserSessionId::new(),"command":{"kind":"navigate","url":"https://example.com"}});
        validator.validate(&request).unwrap();
        let decoded:BrowserActionArguments=serde_json::from_value(request.clone()).unwrap();
        assert!(matches!(decoded.command,BrowserCommand::Navigate{wait_until:BrowserWaitUntil::DomContentLoaded,..}));
        for mode in ["load","commit","network_idle","dom_content_loaded"] {
            let mut explicit=request.clone();explicit["command"]["wait_until"]=json!(mode);validator.validate(&explicit).unwrap();
            assert!(serde_json::from_value::<BrowserActionArguments>(explicit).is_ok());
        }
        let mut quoted=request;quoted["command"]=json!(quoted["command"].to_string());
        assert!(validator.validate(&quoted).is_err());assert!(serde_json::from_value::<BrowserActionArguments>(quoted).is_err());
        assert!(browser_recovery_hint(&BrowserSessionManagerError::InvalidUrl).unwrap().contains("HTTP(S)"));
        assert!(browser_recovery_hint(&BrowserSessionManagerError::InvalidUrl).unwrap().contains("file://"));
    }

    #[test]
    fn browser_reference_contract_rejects_display_prefixes_and_exposes_refresh_recovery() {
        let mut schema = serde_json::to_value(schema_for!(BrowserClickArguments)).unwrap();
        strip_rust_numeric_formats(&mut schema);
        constrain_element_refs(&mut schema);
        let validator = local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        for (reference,accepted) in [("e2",true),("f48e2",true),("ref=e2",false),("[ref=e2]",false)] {
            let call = json!({"browser_session_id":BrowserSessionId::new(),"expected_snapshot_sha256":Sha256Digest::hash(b"page"),"element_ref":reference,"button":"left","click_count":1,"expect_download":false});
            let result = validator.validate(&call);
            assert_eq!(result.is_ok(),accepted,"reference {reference}: {result:?}");
        }
        for error in [BrowserSessionManagerError::InvalidElementReference, BrowserSessionManagerError::StaleSnapshot {expected:Sha256Digest::hash(b"old"),current:Sha256Digest::hash(b"new")}] {
            assert!(browser_recovery_hint(&error).unwrap().contains("command.kind=observe"));
        }
    }

    #[test]
    fn omitted_navigation_wait_uses_dom_readiness_and_explicit_wait_is_preserved() {
        let input =
            json!({"browser_session_id": BrowserSessionId::new(), "url": "https://example.com/"});
        let parsed: BrowserNavigateArguments = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(parsed.wait_until, BrowserWaitUntil::DomContentLoaded);
        let mut explicit = input;
        explicit["wait_until"] = json!("network_idle");
        let parsed: BrowserNavigateArguments = serde_json::from_value(explicit).unwrap();
        assert_eq!(parsed.wait_until, BrowserWaitUntil::NetworkIdle);
    }
}
