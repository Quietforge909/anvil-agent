#![cfg(target_os = "linux")]

use local_ai_cli::platform::{CumulativePlatform, CumulativePlatformError};
use local_ai_core::{
    ControllerConfig, IdempotencyKey, OperationConfig, PlatformConfig, ProfileId, ProjectId,
    Sha256Digest, StateConfig,
};
use local_ai_memory::{ContextScope, PlanNodeKind, PlanToolFocus};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentPlanNodeProposal, OwnerTaskDecisionKind, OwnerTaskDecisionRequest,
    OwnerTaskIntakeError, OwnerTaskProposalRequest,
};
use std::{fs, path::PathBuf, process::Command};

const T0: i64 = 1_788_832_800_000;
const OWNER_PROMPT: &str = "Please keep working while I am at school. Separate this message from the durable platform goal, preserve the complete accepted baseline, and show me evidence when the stage is actually proven.";
const PLATFORM_GOAL: &str =
    "Qualify the cumulative platform without dropping accepted capabilities.";

fn config(state_root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: state_root,
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5_000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}

fn proposal_request(idempotency_key: IdempotencyKey) -> OwnerTaskProposalRequest {
    OwnerTaskProposalRequest {
        idempotency_key,
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        owner_prompt: OWNER_PROMPT.to_owned(),
        proposal: AgentGoalPlanProposal {
            immutable_objective: PLATFORM_GOAL.to_owned(),
            success_criteria: vec![
                "Every accepted capability remains connected in the main test.".to_owned(),
                "Stage exit evidence is retained before advancement.".to_owned(),
            ],
            constraints: vec!["Use the complete cumulative platform baseline.".to_owned()],
            non_goals: vec!["Do not treat a focused smoke test as a stage pass.".to_owned()],
            plan_reason: "Turn the stable goal into one bounded, independently verifiable step."
                .to_owned(),
            nodes: vec![AgentPlanNodeProposal {
                label: "qualify-current-stage".to_owned(),
                parent_label: None,
                dependency_labels: Vec::new(),
                kind: PlanNodeKind::Task,
                objective: "Run and retain the current full-platform qualification.".to_owned(),
                editable_scope: vec!["crates".to_owned(), "docs".to_owned()],
                expected_artifacts: vec!["qualification-evidence".to_owned()],
                verification_keys: vec!["full-platform-test".to_owned()],
                capability_requirements: vec!["file.read".to_owned()],
                tool_focus: Some(PlanToolFocus {
                    preferred_tools: vec!["file.read".to_owned()],
                    allow_additional_tool_requests: true,
                    reason: "Qualification begins with inspection and bounded checks.".to_owned(),
                }),
                resource_requirements: vec!["cpu".to_owned()],
            }],
        },
        verifier_identity_sha256: Sha256Digest::hash(b"owner-intake-independent-verifier-v1"),
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
        proposed_at_ms: T0 + 2,
    }
}

fn scope(
    platform: &CumulativePlatform,
    request: &OwnerTaskProposalRequest,
    conversation_id: local_ai_core::ConversationId,
) -> ContextScope {
    ContextScope {
        owner_id: platform.owner_authority().owner_id,
        profile_id: request.profile_id,
        project_id: request.project_id,
        conversation_id: Some(conversation_id),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn owner_message_and_platform_goal_have_distinct_authority_and_survive_restart() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let request = proposal_request(key);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");

    let proposed = platform
        .propose_owner_task(&request)
        .expect("retain owner message and proposal");
    assert_eq!(proposed.proposal.request.owner_prompt, OWNER_PROMPT);
    assert_eq!(
        proposed.proposal.request.proposal.immutable_objective,
        PLATFORM_GOAL
    );
    assert_ne!(OWNER_PROMPT, PLATFORM_GOAL);
    let messages = platform
        .memory()
        .message_page(
            proposed.proposal.conversation_id,
            proposed.proposal.initial_branch_id,
            None,
            10,
        )
        .expect("load exact owner message");
    assert_eq!(messages.messages.len(), 1);
    assert_eq!(messages.messages[0].content, OWNER_PROMPT);
    assert!(
        platform
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .is_err()
    );
    assert_eq!(
        platform
            .memory()
            .disposition_for(
                proposed.proposal.inbox_entry_id,
                &scope(&platform, &request, proposed.proposal.conversation_id),
            )
            .expect("query pending disposition"),
        None
    );
    let pending_health = platform.verify().expect("verify pending proposal");
    assert_eq!(pending_health.owner_task_intake.proposals, 1);
    assert_eq!(pending_health.owner_task_intake.pending, 1);

    let decision = OwnerTaskDecisionRequest {
        idempotency_key: key,
        expected_proposal_evidence_sha256: proposed.evidence_sha256,
        decision: OwnerTaskDecisionKind::Approve,
        decided_at_ms: T0 + 3,
    };
    let approved = platform
        .decide_owner_task(&decision)
        .expect("approve exact proposal");
    let start = approved
        .settlement
        .start
        .as_ref()
        .expect("approved start receipt");
    assert_eq!(start.start.goal.immutable_objective, PLATFORM_GOAL);
    assert_eq!(
        start.start.goal.source_message_id,
        proposed.proposal.source_message_id
    );
    assert_eq!(
        platform
            .memory()
            .message_page(
                proposed.proposal.conversation_id,
                proposed.proposal.initial_branch_id,
                None,
                10,
            )
            .expect("load message after approval")
            .messages[0]
            .content,
        OWNER_PROMPT
    );
    assert_eq!(
        platform
            .propose_owner_task(&request)
            .expect("replay proposal"),
        proposed
    );
    assert_eq!(
        platform
            .decide_owner_task(&decision)
            .expect("replay decision"),
        approved
    );
    drop(platform);

    let reopened = CumulativePlatform::open(&config, T0 + 100).expect("reopen platform");
    let health = reopened.verify().expect("verify replayed intake");
    assert_eq!(health.owner_task_intake.proposals, 1);
    assert_eq!(health.owner_task_intake.approved, 1);
    assert_eq!(health.owner_task_intake.pending, 0);
    assert_eq!(
        reopened
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("load durable platform goal")
            .goal
            .immutable_objective,
        PLATFORM_GOAL
    );
}

#[test]
fn changed_replay_is_rejected_and_staged_publications_recover_exactly() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let request = proposal_request(key);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&request)
        .expect("retain proposal");
    let mut changed = request.clone();
    changed.owner_prompt.push_str(" Changed after retention.");
    assert!(matches!(
        platform.propose_owner_task(&changed),
        Err(CumulativePlatformError::OwnerTaskIntake(
            OwnerTaskIntakeError::IdempotencyConflict
        ))
    ));

    let intake_root = platform.owner_task_intake().root().to_owned();
    let proposal_path = intake_root.join(format!("proposal-{key}.json"));
    let proposal_staging = intake_root.join(format!(".proposal-{key}.json.staging"));
    drop(platform);
    fs::rename(&proposal_path, &proposal_staging).expect("simulate interrupted publication");

    let mut reopened = CumulativePlatform::open(&config, T0 + 10).expect("recover staging");
    assert!(proposal_path.is_file());
    assert!(!proposal_staging.exists());
    let decision = OwnerTaskDecisionRequest {
        idempotency_key: key,
        expected_proposal_evidence_sha256: proposed.evidence_sha256,
        decision: OwnerTaskDecisionKind::Reject,
        decided_at_ms: T0 + 11,
    };
    let rejected = reopened
        .decide_owner_task(&decision)
        .expect("reject exact proposal");
    assert!(rejected.settlement.start.is_none());
    assert!(rejected.settlement.rejection_disposition.is_some());
    assert!(
        reopened
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .is_err()
    );

    let settlement_path = intake_root.join(format!("settlement-{key}.json"));
    let settlement_staging = intake_root.join(format!(".settlement-{key}.json.staging"));
    drop(reopened);
    fs::rename(&settlement_path, &settlement_staging)
        .expect("simulate interrupted settlement publication");
    let recovered = CumulativePlatform::open(&config, T0 + 20).expect("recover settlement");
    assert!(settlement_path.is_file());
    assert!(!settlement_staging.exists());
    let health = recovered.verify().expect("verify rejection");
    assert_eq!(health.owner_task_intake.rejected, 1);
}

#[test]
fn shipped_cli_keeps_prompt_and_goal_separate_and_requires_explicit_decision() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config_path = parent.path().join("platform.toml");
    let proposal_path = parent.path().join("proposal.json");
    let decision_path = parent.path().join("decision.json");
    fs::write(
        &config_path,
        format!(
            r"format_version = 1

[operation]
offline_by_default = true
automatic_cloud_fallback = false

[state]
directory = {state_root:?}

[controller]
sqlite_busy_timeout_ms = 5000
max_event_json_bytes = 1048576
max_evidence_bytes = 1073741824
",
        ),
    )
    .expect("write config");
    let key = IdempotencyKey::new();
    fs::write(
        &proposal_path,
        serde_json::to_vec_pretty(&proposal_request(key)).expect("serialize proposal request"),
    )
    .expect("write proposal request");

    let proposed = run_cli(&[
        "propose-owner-task",
        config_path.to_str().expect("config path"),
        proposal_path.to_str().expect("proposal path"),
    ]);
    assert_eq!(proposed["status"], "proposed");
    assert_eq!(
        proposed["receipt"]["proposal"]["request"]["owner_prompt"],
        OWNER_PROMPT
    );
    assert_eq!(
        proposed["receipt"]["proposal"]["request"]["proposal"]["immutable_objective"],
        PLATFORM_GOAL
    );
    let decision = serde_json::json!({
        "idempotency_key": key,
        "expected_proposal_evidence_sha256": proposed["receipt"]["evidence_sha256"],
        "decision": "approve",
        "decided_at_ms": T0 + 3,
    });
    fs::write(
        &decision_path,
        serde_json::to_vec_pretty(&decision).expect("serialize decision request"),
    )
    .expect("write decision request");
    let decided = run_cli(&[
        "decide-owner-task",
        config_path.to_str().expect("config path"),
        decision_path.to_str().expect("decision path"),
    ]);
    assert_eq!(decided["status"], "decided");
    assert_eq!(
        decided["receipt"]["settlement"]["start"]["start"]["goal"]["immutable_objective"],
        PLATFORM_GOAL
    );
}

fn run_cli(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .args(arguments)
        .output()
        .expect("run shipped command");
    assert!(
        output.status.success(),
        "command {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse command JSON")
}

#[test]
fn tampered_intake_record_fails_platform_reopen_closed() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    platform
        .propose_owner_task(&proposal_request(key))
        .expect("retain proposal");
    let record = platform
        .owner_task_intake()
        .root()
        .join(format!("proposal-{key}.json"));
    drop(platform);
    let mut bytes = fs::read(&record).expect("read proposal record");
    let offset = bytes
        .windows(PLATFORM_GOAL.len())
        .position(|window| window == PLATFORM_GOAL.as_bytes())
        .expect("find immutable objective");
    bytes[offset] = b'X';
    fs::write(&record, bytes).expect("tamper proposal record");
    assert!(matches!(
        CumulativePlatform::open(&config, T0 + 10),
        Err(CumulativePlatformError::OwnerTaskIntake(
            OwnerTaskIntakeError::InvalidRecord | OwnerTaskIntakeError::EvidenceMismatch
        ))
    ));
}
