#![cfg(target_os = "linux")]

use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, Controller, ToolExecutor,
};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest,
};
use local_ai_store::Ledger;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const WORKER_LEDGER: &str = "LOCAL_AI_RECONCILIATION_WORKER_LEDGER";
const WORKER_EFFECT: &str = "LOCAL_AI_RECONCILIATION_WORKER_EFFECT";
const WORKER_READY: &str = "LOCAL_AI_RECONCILIATION_WORKER_READY";
const WORKER_PROPOSAL: &str = "LOCAL_AI_RECONCILIATION_WORKER_PROPOSAL";

struct EffectThenBlock {
    effect: PathBuf,
    ready: PathBuf,
}

impl ToolExecutor for EffectThenBlock {
    type Error = std::io::Error;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let content = proposal.input["content"]
            .as_str()
            .ok_or_else(|| std::io::Error::other("missing exact worker content"))?;
        let mut effect = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&self.effect)?;
        effect.write_all(content.as_bytes())?;
        effect.sync_all()?;
        fs::write(&self.ready, b"effect-synced-before-settlement")?;
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
}

struct ExactPostimageReconciler {
    effect: PathBuf,
    calls: usize,
}

impl ActionReconciler for ExactPostimageReconciler {
    type Error = std::io::Error;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.calls += 1;
        let expected = proposal.input["content"]
            .as_str()
            .ok_or_else(|| std::io::Error::other("missing retained content"))?;
        let postimage = fs::read(&self.effect)?;
        if postimage != expected.as_bytes() {
            return Err(std::io::Error::other(
                "postimage does not match exact request",
            ));
        }
        let digest = Sha256Digest::hash(&postimage);
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status: ActionStatus::Passed,
            summary: "forced-interruption postimage reconciled".into(),
            output: serde_json::json!({"postimage_sha256": digest}),
            evidence_sha256: Some(digest),
        })
    }
}

#[test]
fn forced_controller_worker_entry() {
    let Some(ledger_path) = std::env::var_os(WORKER_LEDGER) else {
        return;
    };
    let effect = PathBuf::from(std::env::var_os(WORKER_EFFECT).expect("worker effect path"));
    let ready = PathBuf::from(std::env::var_os(WORKER_READY).expect("worker ready path"));
    let proposal_path =
        PathBuf::from(std::env::var_os(WORKER_PROPOSAL).expect("worker proposal path"));
    let proposal: ActionProposal =
        serde_json::from_slice(&fs::read(proposal_path).expect("worker reads exact proposal"))
            .expect("worker decodes exact proposal");
    let ledger = Ledger::open(ledger_path, 1).expect("worker opens ledger");
    let mut controller = Controller::new(
        ledger,
        CapabilitySet::new([grant()]),
        producer("forced-controller-worker"),
    );
    let mut executor = EffectThenBlock { effect, ready };
    let _ = controller.run(&proposal, &mut executor, 10);
    panic!("blocking executor unexpectedly returned");
}

#[test]
fn sigkill_after_effect_reopens_and_reconciles_without_reexecution() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let ledger_path = directory.path().join("ledger.db");
    let effect_path = directory.path().join("external-effect.txt");
    let ready_path = directory.path().join("worker-ready.txt");
    let proposal_path = directory.path().join("proposal.json");
    let proposal = ActionProposal {
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: "fixture.external-write".into(),
        required_grant: grant(),
        input: serde_json::json!({"content": "one exact external effect\n"}),
    };
    fs::write(&proposal_path, serde_json::to_vec(&proposal)?)?;

    let mut child = Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg("forced_controller_worker_entry")
        .arg("--nocapture")
        .env(WORKER_LEDGER, &ledger_path)
        .env(WORKER_EFFECT, &effect_path)
        .env(WORKER_READY, &ready_path)
        .env(WORKER_PROPOSAL, &proposal_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Err(error) = wait_for_file(&ready_path, Duration::from_secs(10)) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    child.kill()?;
    let status = child.wait()?;
    assert!(!status.success());
    assert!(child.try_wait()?.is_some());
    assert_eq!(fs::read(&effect_path)?, b"one exact external effect\n");

    let ledger = Ledger::open(&ledger_path, 20)?;
    let mut controller = Controller::new(
        ledger,
        CapabilitySet::new([grant()]),
        producer("restarted-controller"),
    );
    let mut forbidden_executor = NeverExecute { calls: 0 };
    assert!(matches!(
        controller.run(&proposal, &mut forbidden_executor, 21),
        Err(local_ai_controller::ControllerError::RecoveryRequired {
            action_id,
            retry_safety: RetrySafety::RequiresReconciliation,
            attempt_count: 1,
        }) if action_id == proposal.action_id
    ));
    assert_eq!(forbidden_executor.calls, 0);

    let mut reconciler = ExactPostimageReconciler {
        effect: effect_path,
        calls: 0,
    };
    let settlement = controller.reconcile_action(proposal.action_id, &mut reconciler, 22)?;
    assert!(settlement.reconciler_was_called);
    assert_eq!(reconciler.calls, 1);
    let event = controller
        .ledger()
        .settled_action_event(proposal.action_id)?
        .expect("reconciled event");
    assert_eq!(event.event_kind, "action.reconciled");
    assert_eq!(
        event.evidence_sha256,
        settlement.observation.evidence_sha256
    );

    let replay = controller.reconcile_action(proposal.action_id, &mut reconciler, 23)?;
    assert!(!replay.reconciler_was_called);
    assert_eq!(reconciler.calls, 1);
    assert_eq!(replay.observation, settlement.observation);
    assert_eq!(forbidden_executor.calls, 0);
    Ok(())
}

struct NeverExecute {
    calls: usize,
}

impl ToolExecutor for NeverExecute {
    type Error = std::io::Error;

    fn execute(&mut self, _proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.calls += 1;
        Err(std::io::Error::other("re-execution is forbidden"))
    }
}

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("fixture.external-write").expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("fixture:external-effect").expect("resource"),
        ),
        budget: GrantBudget::default(),
    }
}

fn producer(adapter: &str) -> ProducerIdentity {
    ProducerIdentity {
        adapter: adapter.into(),
        implementation_version: "1".into(),
        locality: Locality::SameProcess,
        egress_policy: EgressPolicy::Offline,
    }
}

fn wait_for_file(path: &Path, timeout: Duration) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.is_file() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("worker did not signal exact effect at {}", path.display()).into())
}
