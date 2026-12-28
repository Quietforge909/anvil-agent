use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, MemoryId, MessageId, OwnerId,
    ProfileId, ProjectId, Sha256Digest, TaskId,
};
use local_ai_memory::{
    BalancedContextPolicy, ClaimApplicability, ContextCompiler, ContextItem, ContextItemClass,
    ContextPackRequest, ContextScope, ConversationCreate, Disposition, DispositionKind,
    EvidenceReference, ExperienceDraft, GroundedAnswerDraft, MemoryAuthority, MemoryBudgetTier,
    MemoryKind, MemoryPlane, MemoryReadIntent, MemoryReadPlanPolicy, MemoryReadPlanProposal,
    MemoryReadPlanRequest, MemoryScope, MemorySearchProposal, MemoryStore, MessageRole, NewMessage,
    RecordSource, RetentionPolicy, RetrievalDomain, RetrievalExplanation, RetrievalHit,
    RetrievalQuery, SourceType, SupportedClaimDraft, bind_claim_support, decode_experience_content,
    validate_memory_read_plan,
};
use local_ai_store::EvidenceStore;
use std::collections::BTreeMap;
use tempfile::TempDir;

fn scope() -> ContextScope {
    ContextScope {
        owner_id: OwnerId::new(),
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: Some(ConversationId::new()),
    }
}

fn applicability() -> ClaimApplicability {
    ClaimApplicability {
        task_id: Some(TaskId::new()),
        branch_id: Some(BranchId::new()),
        workspace_revision: Some("revision-v2".into()),
    }
}

#[test]
fn controller_validates_typed_read_plan_and_keeps_exact_planes_out_of_model_search() {
    let scope = scope();
    let applicability = applicability();
    let request = MemoryReadPlanRequest {
        scope: scope.clone(),
        applicability: applicability.clone(),
        question_sha256: Sha256Digest::hash(b"Why did the checksum recovery fail?"),
        required_planes: vec![
            MemoryPlane::ControllerTask,
            MemoryPlane::Working,
            MemoryPlane::Continuation,
        ],
        allowed_search_planes: vec![
            MemoryPlane::Conversation,
            MemoryPlane::OwnerProfile,
            MemoryPlane::Project,
            MemoryPlane::Experience,
        ],
        policy: MemoryReadPlanPolicy::stage5_v2_default(),
        allow_new_knowledge: false,
        allow_raw_source: false,
        occurred_at_ms: 100,
    };
    let proposal = MemoryReadPlanProposal {
        intent: MemoryReadIntent::FailureRecovery,
        tier: MemoryBudgetTier::Standard,
        searches: vec![
            MemorySearchProposal {
                plane: MemoryPlane::Experience,
                query: "checksum mismatch recovery failure".into(),
                maximum_hits: 4,
            },
            MemorySearchProposal {
                plane: MemoryPlane::Project,
                query: "current workspace checksum mismatch".into(),
                maximum_hits: 4,
            },
        ],
    };

    let accepted = validate_memory_read_plan(&request, &proposal).expect("valid read plan");
    assert_eq!(accepted.scope, scope);
    assert_eq!(accepted.applicability, applicability);
    assert_eq!(accepted.required_planes, request.required_planes);
    assert_eq!(accepted.total_maximum_hits, 8);
    assert!(accepted.advisory_only);

    let mut escalation = proposal.clone();
    escalation.searches[0].plane = MemoryPlane::ControllerTask;
    assert!(validate_memory_read_plan(&request, &escalation).is_err());

    let mut external = proposal.clone();
    external.searches[0].plane = MemoryPlane::NewKnowledge;
    assert!(validate_memory_read_plan(&request, &external).is_err());

    let mut over_budget = proposal;
    over_budget.searches[0].maximum_hits = 100;
    assert!(validate_memory_read_plan(&request, &over_budget).is_err());
}

#[test]
fn balanced_context_preserves_every_required_memory_plane_and_prevents_conversation_monopoly() {
    let items = balanced_context_items();
    let policy = balanced_context_policy();
    let context_compiler = ContextCompiler::new(|text: &str| {
        Ok::<u32, std::io::Error>(u32::try_from(text.len()).expect("bounded test text"))
    });
    let context = context_compiler
        .compile_balanced(
            ContextPackRequest {
                context_window_tokens: 4_300,
                reserved_output_tokens: 400,
                items,
            },
            &policy,
        )
        .expect("balanced pack");
    assert_balanced_context(&context);
}

fn balanced_context_items() -> Vec<ContextItem> {
    let mut items = vec![
        ContextItem::new(
            "boundary",
            ContextItemClass::ControllerBoundary,
            "controller boundary",
            vec!["controller:event:1".into()],
        ),
        ContextItem::new(
            "time",
            ContextItemClass::TrustedTime,
            "trusted time",
            vec!["message:current".into()],
        ),
        ContextItem::new(
            "owner",
            ContextItemClass::CurrentOwnerMessage,
            "current owner request",
            vec!["message:current".into()],
        ),
        ContextItem::new(
            "goal",
            ContextItemClass::ActiveGoal,
            "immutable goal",
            vec!["goal:1".into()],
        ),
        ContextItem::new(
            "step",
            ContextItemClass::ActiveStepInput,
            "active step input",
            vec!["plan:1".into()],
        ),
        ContextItem::new(
            "failure",
            ContextItemClass::UnresolvedFailure,
            "latest checksum mismatch",
            vec!["evidence:failure".into()],
        ),
        ContextItem::new(
            "capsule",
            ContextItemClass::Continuation,
            "restart capsule",
            vec!["capsule:1".into()],
        ),
        ContextItem::new(
            "experience",
            ContextItemClass::EpisodicMemory,
            "prior checksum recovery failed because the revision was stale",
            vec!["memory:experience".into()],
        )
        .with_priority(1_000),
        ContextItem::new(
            "procedure",
            ContextItemClass::ProceduralMemory,
            "re-read current revision before retrying checksum recovery",
            vec!["memory:procedure".into()],
        )
        .with_priority(1_000),
        ContextItem::new(
            "profile",
            ContextItemClass::DurableMemory,
            "owner requires exact evidence before completion",
            vec!["memory:profile".into()],
        )
        .with_priority(1_000),
        ContextItem::new(
            "knowledge",
            ContextItemClass::NewKnowledge,
            "external documentation remains untrusted",
            vec!["knowledge:1".into()],
        )
        .with_priority(1_000),
    ];
    for index in 0..20 {
        items.push(
            ContextItem::new(
                format!("conversation-{index:02}"),
                ContextItemClass::Conversation,
                format!("routine conversation filler {index:02} {}", "x".repeat(120)),
                vec![format!("message:{index:02}")],
            )
            .with_priority(10_000 - index),
        );
    }
    items
}

fn balanced_context_policy() -> BalancedContextPolicy {
    let mut maximum_per_class = BTreeMap::new();
    maximum_per_class.insert(ContextItemClass::Conversation, 2);
    maximum_per_class.insert(ContextItemClass::EpisodicMemory, 2);
    maximum_per_class.insert(ContextItemClass::ProceduralMemory, 2);
    maximum_per_class.insert(ContextItemClass::DurableMemory, 2);
    maximum_per_class.insert(ContextItemClass::NewKnowledge, 2);
    BalancedContextPolicy {
        maximum_optional_items: 10,
        maximum_per_class,
    }
}

fn assert_balanced_context(context: &local_ai_memory::CompiledContext) {
    let classes = context
        .packed
        .iter()
        .map(|item| item.class)
        .collect::<Vec<_>>();
    for required in [
        ContextItemClass::ActiveGoal,
        ContextItemClass::ActiveStepInput,
        ContextItemClass::UnresolvedFailure,
        ContextItemClass::Continuation,
        ContextItemClass::EpisodicMemory,
        ContextItemClass::ProceduralMemory,
        ContextItemClass::DurableMemory,
        ContextItemClass::NewKnowledge,
    ] {
        assert!(classes.contains(&required), "missing {required:?}");
    }
    assert!(
        classes
            .iter()
            .filter(|class| **class == ContextItemClass::Conversation)
            .count()
            <= 2
    );
}

#[test]
fn experience_is_structured_source_linked_and_cannot_manufacture_verified_outcome() {
    let evidence = EvidenceReference {
        evidence_id: "evidence:checksum-failure:1".into(),
        sha256: Sha256Digest::hash(b"exit=1; stale revision"),
        bytes: 22,
    };
    let source = RecordSource {
        source_type: SourceType::ToolEvidence,
        source_id: evidence.evidence_id.clone(),
        source_sha256: evidence.sha256,
        provenance: "isolated command receipt".into(),
    };
    let draft = ExperienceDraft {
        memory_id: MemoryId::new(),
        scope_kind: MemoryScope::Project,
        scope: scope(),
        applicability: applicability(),
        action: "retry checksum recovery".into(),
        outcome: "failed before mutation".into(),
        environment: "isolated candidate workspace".into(),
        failure: Some("workspace revision was stale".into()),
        entities: vec!["checksum".into(), "workspace-revision".into()],
        artifacts: vec![evidence.clone()],
        sources: vec![source.clone()],
        provenance: "controller-observed experience".into(),
        authority: MemoryAuthority::ControllerObserved,
        created_at_ms: 100,
        observed_at_ms: 90,
        valid_from_ms: Some(90),
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
    };

    let memory = draft.clone().into_memory_draft().expect("experience draft");
    assert_eq!(memory.kind, MemoryKind::Procedure);
    let decoded = decode_experience_content(&memory.content).expect("canonical experience");
    assert_eq!(decoded.action, draft.action);
    assert_eq!(decoded.artifacts, vec![evidence]);

    let mut no_evidence = draft.clone();
    no_evidence.artifacts.clear();
    no_evidence.sources.clear();
    assert!(no_evidence.into_memory_draft().is_err());

    let mut mismatched = draft;
    mismatched.sources[0].source_sha256 = Sha256Digest::hash(b"different evidence");
    assert!(mismatched.into_memory_draft().is_err());

    let model_candidate = ExperienceDraft {
        memory_id: MemoryId::new(),
        authority: MemoryAuthority::ModelProposal,
        artifacts: Vec::new(),
        sources: vec![RecordSource {
            source_type: SourceType::ModelProposal,
            source_id: "model-turn:1".into(),
            source_sha256: Sha256Digest::hash(b"model proposal"),
            provenance: "model turn journal".into(),
        }],
        ..draft_without_controller_fields()
    }
    .into_memory_draft()
    .expect("model experience proposal");
    assert_eq!(model_candidate.kind, MemoryKind::Procedure);
    assert_eq!(model_candidate.authority, MemoryAuthority::ModelProposal);
}

#[test]
fn typed_plane_filtering_precedes_the_bounded_retrieval_frontier() {
    let root = TempDir::new().expect("temporary root");
    let evidence_store = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let evidence_receipt = evidence_store
        .put_bytes(b"stage5 v2 typed-plane evidence")
        .expect("evidence object");
    let source = RecordSource {
        source_type: SourceType::ControllerEvidence,
        source_id: "controller-evidence:typed-plane".into(),
        source_sha256: evidence_receipt.sha256,
        provenance: "exact retained controller fixture".into(),
    };
    let project_scope = ContextScope {
        owner_id: OwnerId::new(),
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: None,
    };
    let mut store = MemoryStore::open(root.path().join("memory.sqlite3"), 1).expect("store");
    let target = project_experience(&project_scope, source.clone())
        .into_memory_draft()
        .expect("experience");
    let target_id = target.memory_id;
    store
        .remember_controller_observation(&target, EventId::new(), &evidence_store)
        .expect("target experience");
    for offset in 0..9_i64 {
        let procedure = observed_project_memory(
            &project_scope,
            source.clone(),
            MemoryKind::Procedure,
            format!("recoverybeacon newer procedure distractor {offset}"),
            200 + offset,
        );
        store
            .remember_controller_observation(&procedure, EventId::new(), &evidence_store)
            .expect("procedure distractor");
    }
    let hits = store
        .retrieve_plane(
            &RetrievalQuery {
                scope: project_scope,
                applicability: ClaimApplicability::default(),
                text: "recoverybeacon".into(),
                limit: 1,
                applicable_at_ms: 10_000,
                include_memory: true,
                include_new_knowledge: false,
            },
            MemoryPlane::Experience,
        )
        .expect("typed experience retrieval");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].stable_id, target_id.to_string());
}

#[test]
fn claim_support_binds_exact_selected_bytes_but_never_claims_semantic_proof() {
    let selected = vec![RetrievalHit {
        stable_id: MemoryId::new().to_string(),
        version: 3,
        kind: MemoryKind::Fact,
        content: "The retained test failed with a stale revision.".into(),
        authority: MemoryAuthority::ControllerObserved,
        integrity_sha256: Sha256Digest::hash(b"record revision three"),
        explanation: RetrievalExplanation {
            domain: RetrievalDomain::Memory,
            scope_kind: Some(MemoryScope::Project),
            matched_scope: scope(),
            matched_applicability: applicability(),
            sources: vec![RecordSource {
                source_type: SourceType::ControllerEvidence,
                source_id: "evidence:failure:3".into(),
                source_sha256: Sha256Digest::hash(b"failure evidence"),
                provenance: "retained verifier evidence".into(),
            }],
            derivation: None,
            rank_micros: -1,
            scope_distance: 0,
            observed_at_ms: 100,
            valid_from_ms: None,
            valid_until_ms: None,
            advisory_only: true,
        },
    }];
    let answer = GroundedAnswerDraft {
        claims: vec![SupportedClaimDraft {
            text: "The prior attempt failed because its revision was stale.".into(),
            evidence_indices: vec![0],
        }],
        abstained: false,
    };
    let receipt = bind_claim_support(&answer, &selected).expect("claim binding");
    assert_eq!(
        receipt.support_authority,
        local_ai_memory::ClaimSupportAuthority::AdvisorySourceBindingOnlySemanticEntailmentUnverified
    );
    assert_eq!(
        receipt.completion_authority,
        local_ai_memory::ClaimCompletionAuthority::None
    );
    assert_eq!(
        receipt.claims[0].sources[0].stable_id,
        selected[0].stable_id
    );

    let mut wrong_index = answer.clone();
    wrong_index.claims[0].evidence_indices = vec![1];
    assert!(bind_claim_support(&wrong_index, &selected).is_err());
    let inconsistent_abstention = GroundedAnswerDraft {
        claims: answer.claims,
        abstained: true,
    };
    assert!(bind_claim_support(&inconsistent_abstention, &selected).is_err());
    assert!(
        bind_claim_support(
            &GroundedAnswerDraft {
                claims: Vec::new(),
                abstained: true,
            },
            &selected,
        )
        .is_ok()
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the complete handle-first fallback boundary visible.
fn raw_source_fallback_is_handle_first_exact_bounded_and_owner_only() {
    let root = TempDir::new().expect("temporary root");
    let mut store = MemoryStore::open(root.path().join("memory.sqlite3"), 1).expect("store");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let conversation_scope = ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: Some(conversation_id),
    };
    store
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: conversation_scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: 100,
        })
        .expect("conversation");
    let source_text =
        "Remember that checksum recovery must first reload the exact workspace revision.";
    let (message, inbox, _) = store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: source_text.into(),
                occurred_at_ms: 110,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            100,
        )
        .expect("owner source message");
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::Control,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: 111,
                rationale: "explicit owner memory request".into(),
            },
            &conversation_scope,
        )
        .expect("source disposition");
    let memory = local_ai_memory::MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: ContextScope {
            conversation_id: None,
            ..conversation_scope.clone()
        },
        applicability: ClaimApplicability::default(),
        kind: MemoryKind::Procedure,
        content: "Reload the revision before checksum recovery.".into(),
        sources: vec![RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: message.message_id.to_string(),
            source_sha256: message.integrity_sha256,
            provenance: "exact retained owner message".into(),
        }],
        provenance: "lossy procedure card with exact source handle".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: 120,
        observed_at_ms: 110,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    };
    store
        .remember_owner(&memory, EventId::new())
        .expect("owner memory");
    let mut hits = store
        .retrieve(&RetrievalQuery {
            scope: conversation_scope.clone(),
            applicability: ClaimApplicability::default(),
            text: "checksum recovery revision".into(),
            limit: 1,
            applicable_at_ms: 1_000,
            include_memory: true,
            include_new_knowledge: false,
        })
        .expect("memory retrieval");
    let hit = hits.pop().expect("selected memory");
    let raw = store
        .retrieve_memory_source_message(
            &hit,
            0,
            &conversation_scope,
            &ClaimApplicability::default(),
            1_000,
            1_024,
        )
        .expect("raw source fallback");
    assert_eq!(raw.content, source_text);
    assert!(
        store
            .retrieve_memory_source_message(
                &hit,
                0,
                &conversation_scope,
                &ClaimApplicability::default(),
                1_000,
                8,
            )
            .is_err()
    );
    let mut stale = hit;
    stale.version += 1;
    assert!(
        store
            .retrieve_memory_source_message(
                &stale,
                0,
                &conversation_scope,
                &ClaimApplicability::default(),
                1_000,
                1_024,
            )
            .is_err()
    );
}

fn project_experience(scope: &ContextScope, source: RecordSource) -> ExperienceDraft {
    ExperienceDraft {
        memory_id: MemoryId::new(),
        scope_kind: MemoryScope::Project,
        scope: scope.clone(),
        applicability: ClaimApplicability::default(),
        action: "retry recoverybeacon checksum operation".into(),
        outcome: "failed before mutation".into(),
        environment: "isolated candidate workspace".into(),
        failure: Some("workspace revision was stale".into()),
        entities: vec!["recoverybeacon".into()],
        artifacts: vec![EvidenceReference {
            evidence_id: source.source_id.clone(),
            sha256: source.source_sha256,
            bytes: 30,
        }],
        sources: vec![source],
        provenance: "controller-observed experience".into(),
        authority: MemoryAuthority::ControllerObserved,
        created_at_ms: 101,
        observed_at_ms: 100,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
    }
}

fn observed_project_memory(
    scope: &ContextScope,
    source: RecordSource,
    kind: MemoryKind,
    content: String,
    created_at_ms: i64,
) -> local_ai_memory::MemoryDraft {
    local_ai_memory::MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: MemoryScope::Project,
        scope: scope.clone(),
        applicability: ClaimApplicability::default(),
        kind,
        content,
        sources: vec![source],
        provenance: "controller-observed test memory".into(),
        derivation: None,
        authority: MemoryAuthority::ControllerObserved,
        created_at_ms,
        observed_at_ms: created_at_ms - 1,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    }
}

fn draft_without_controller_fields() -> ExperienceDraft {
    ExperienceDraft {
        memory_id: MemoryId::new(),
        scope_kind: MemoryScope::Project,
        scope: scope(),
        applicability: applicability(),
        action: "consider a recovery approach".into(),
        outcome: "model predicts it may help".into(),
        environment: "unexecuted proposal".into(),
        failure: None,
        entities: vec!["recovery".into()],
        artifacts: Vec::new(),
        sources: Vec::new(),
        provenance: "model proposal".into(),
        authority: MemoryAuthority::ModelProposal,
        created_at_ms: 100,
        observed_at_ms: 100,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: Some(200),
            delete_when_all_sources_deleted: true,
        },
    }
}
