//! Bounded derived-wire projection; typed context/evidence remains authoritative.
use super::{LlamaCppAdapterError, Value};
use local_ai_core::{ConversationId, Sha256Digest};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_isolation::{BoundedChild, BoundedCommandSpec, BoundedCommandTermination};
use local_ai_store::EvidenceStore;
use serde::{Serialize, Deserialize};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::File,
    io::{Read, Write},
    path::PathBuf,
    time::Duration,
};

pub const LIVE_CACHE_PROJECTION_SOURCE: &str = include_str!("live_cache_projection.py");

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppTurnKind {
    Ordinary,
    DurableOwner,
    NonDesktop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppInitialMessage {
    Chat,
    Goal,
    Unspecified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppTurnProtocol {
    LlamaCppOpenAiV1,
    VllmOpenAiV1,
    NativeHeldContext,
}

/// Per-call routing/owner mode is not static tool presentation or prompt text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LlamaCppTurnMetadata {
    pub kind: LlamaCppTurnKind,
    /// Retained conversation's initial entry style, not first vs later generation.
    pub initial_message: LlamaCppInitialMessage,
    pub protocol: LlamaCppTurnProtocol,
    pub llama_cpp_slot: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::tool_presentation::{SchemaMode, ToolPresentationSettings};
    use std::sync::Arc;

    fn fixture() -> (tempfile::TempDir, LlamaCppProjectionRuntime) {
        let python = std::env::var_os("LOCAL_AI_TEST_PROJECTION_PYTHON")
            .expect("pin an actual local projection interpreter");
        let python = std::fs::canonicalize(python).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("chat-cache");
        private_fs::create_directory(&root).unwrap();
        let journal = root.join("captured-stream.jsonl");
        private_fs::create_file(&journal, false).unwrap();
        let runtime = LlamaCppProjectionRuntime {
            version: 1,
            conversation_id: ConversationId::new(),
            python_sha256: Sha256Digest::hash(&std::fs::read(&python).unwrap()),
            python_executable: python,
            state_root: root.canonicalize().unwrap(),
            model_stream_journal: journal.canonicalize().unwrap(),
            timeout_ms: 10_000,
            maximum_input_bytes: 2 * 1024 * 1024,
            maximum_output_bytes: 2 * 1024 * 1024,
        };
        (directory, runtime)
    }

    fn request(text: &str) -> Value {
        let frame = "[CONTROLLER_CONTEXT_V1]\n[]\n[END_CONTROLLER_CONTEXT]\n";
        serde_json::json!({"messages":[{"role":"system","content":frame},
            {"role":"user","content":text}],"chat_template_kwargs":{
            "platform_system_suffix":frame,"platform_compact_stable_guide":"Stable guidance"}})
    }

    fn turn() -> LlamaCppTurnMetadata {
        LlamaCppTurnMetadata {
            kind: LlamaCppTurnKind::Ordinary,
            initial_message: LlamaCppInitialMessage::Chat,
            protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
            llama_cpp_slot: Some(2),
        }
    }

    fn settings() -> Arc<ToolPresentationSettings> {
        Arc::new(
            ToolPresentationSettings::from_behavior_manifest(
                br#"{"id":"projection-test","environment":{}}"#,
                SchemaMode::Current,
            )
            .unwrap(),
        )
    }

    #[test]
    #[ignore = "requires LOCAL_AI_TEST_PROJECTION_PYTHON actual pinned interpreter"]
    fn pinned_projection_large_utf8_input_and_exact_captured_journal() {
        let (_directory, runtime) = fixture();
        let policy = settings();
        let _scope = policy.enter();
        let text = "native Ω 🌟 prompt ".repeat(4000);
        let projected = runtime
            .project(&request(&text), OsStr::new("combined"), &turn())
            .unwrap();
        assert!(
            projected["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["content"] == text)
        );
        assert!(
            runtime
                .state_root
                .join("prompt-layout-ledger.json")
                .is_file()
        );
        assert!(runtime.state_root.join("projection-evidence").is_dir());
        assert_eq!(std::fs::read(&runtime.model_stream_journal).unwrap(), b"");
        assert!(
            !runtime
                .state_root
                .join("platform/live/model-stream.jsonl")
                .exists()
        );
        assert!(std::fs::read_dir(&runtime.state_root).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("projection-input-")
        }));
    }

    #[test]
    #[ignore = "requires LOCAL_AI_TEST_PROJECTION_PYTHON actual pinned interpreter"]
    fn wrong_pin_and_input_bound_fail_before_cache_effects() {
        let (_directory, mut runtime) = fixture();
        runtime.python_sha256 = Sha256Digest::hash(b"wrong interpreter");
        assert!(
            runtime
                .project(&request("owner"), OsStr::new("combined"), &turn())
                .is_err()
        );
        assert!(
            !runtime
                .state_root
                .join("prompt-layout-ledger.json")
                .exists()
        );
        runtime.python_sha256 =
            Sha256Digest::hash(&std::fs::read(&runtime.python_executable).unwrap());
        runtime.maximum_input_bytes = 1;
        assert!(
            runtime
                .project(&request("owner"), OsStr::new("combined"), &turn())
                .is_err()
        );
        assert!(!runtime.state_root.join("projection-evidence").exists());
    }

    #[test]
    #[ignore = "requires LOCAL_AI_TEST_PROJECTION_PYTHON actual pinned interpreter"]
    fn blocked_projection_timeout_releases_owned_child_and_lock() {
        let (_directory, mut runtime) = fixture();
        let policy = settings();
        let _scope = policy.enter();
        let path = runtime.state_root.join("prompt-layout-ledger.lock");
        let helper = format!(
            "{}\nlock=open({:?},'a');acquire_projection_lock(lock);print('LOCKED',flush=True);__import__('time').sleep(60)",
            LIVE_CACHE_PROJECTION_SOURCE
                .rsplit_once("if __name__==")
                .unwrap()
                .0,
            path.to_str().unwrap()
        );
        let mut child = BoundedChild::spawn(&BoundedCommandSpec {
            program: runtime.python_executable.clone(),
            arguments: vec!["-I".into(), "-B".into(), "-c".into(), helper.into()],
            environment: std::env::vars_os().collect(),
            current_directory: runtime.state_root.clone(),
            timeout: Duration::from_secs(60),
            terminate_grace: Duration::from_millis(100),
            readiness_timeout: Duration::from_secs(5),
            readiness_prefix: Some(b"LOCKED".to_vec()),
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        })
        .unwrap();
        child.wait_for_readiness().unwrap();
        runtime.timeout_ms = 150;
        let failure = runtime
            .project(&request("waiting"), OsStr::new("combined"), &turn())
            .unwrap_err()
            .to_string();
        assert!(failure.contains("termination=TimedOut"), "{failure}");
        assert!(failure.contains("stdout_bytes=0"), "{failure}");
        drop(child);
        runtime.timeout_ms = 10_000;
        assert!(
            runtime
                .project(&request("recovered"), OsStr::new("combined"), &turn())
                .is_ok()
        );
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LlamaCppProjectionRuntime {
    pub version: u32,
    pub conversation_id: ConversationId,
    pub python_executable: PathBuf,
    pub python_sha256: Sha256Digest,
    pub state_root: PathBuf,
    pub model_stream_journal: PathBuf,
    pub timeout_ms: u64,
    pub maximum_input_bytes: usize,
    pub maximum_output_bytes: usize,
}

type Result<T> = std::result::Result<T, LlamaCppAdapterError>;
fn error(value: impl std::fmt::Display) -> LlamaCppAdapterError {
    LlamaCppAdapterError::ContextContinuation(value.to_string())
}

impl LlamaCppProjectionRuntime {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1
            || !self.conversation_id.is_v7()
            || self.timeout_ms == 0
            || self.timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
            || !(1..=64 * 1024 * 1024).contains(&self.maximum_input_bytes)
            || !(1..=64 * 1024 * 1024).contains(&self.maximum_output_bytes)
            || !self.state_root.is_absolute()
            || !self.model_stream_journal.is_absolute()
        {
            return Err(error("Invalid explicit live-cache projection runtime"));
        }
        let _root = Root::open(&self.state_root).map_err(error)?;
        if !private_fs::is_owner_private(&self.state_root).map_err(error)? {
            return Err(error(
                "Projection cache must use its selected private chat root",
            ));
        }
        let parent = self
            .model_stream_journal
            .parent()
            .ok_or_else(|| error("Projection journal parent is missing"))?;
        let _journal_parent = Root::open(parent).map_err(error)?;
        if self.model_stream_journal.exists() {
            let name = self
                .model_stream_journal
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or_else(|| error("Invalid projection journal name"))?;
            _journal_parent.open_read(name).map_err(error)?;
        }
        let _python = self.open_python()?;
        Ok(())
    }

    pub fn configuration_sha256(&self) -> Result<Sha256Digest> {
        Ok(Sha256Digest::hash(&serde_json::to_vec(self)?))
    }

    fn open_python(&self) -> Result<File> {
        if !local_ai_host::is_canonical_path(&self.python_executable).map_err(error)? {
            return Err(error("Projection interpreter path is not canonical"));
        }
        let parent = Root::open(
            self.python_executable
                .parent()
                .ok_or_else(|| error("Missing interpreter parent"))?,
        )
        .map_err(error)?;
        let name = self
            .python_executable
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| error("Invalid interpreter name"))?;
        let (mut file, before) = parent.open_read(name).map_err(error)?;
        if before.size < 0 || before.size > 1024 * 1024 * 1024 {
            return Err(error("Invalid projection interpreter size"));
        }
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let n = file.read(&mut buffer).map_err(error)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        if before != local_ai_host::filesystem::file_state(&file).map_err(error)?
            || Sha256Digest::from_bytes(hasher.finalize().into()) != self.python_sha256
        {
            return Err(error("Pinned projection interpreter changed"));
        }
        Ok(file)
    }

    pub(super) fn project(
        &self,
        body: &Value,
        layout: &OsStr,
        turn: &LlamaCppTurnMetadata,
    ) -> Result<Value> {
        self.validate()?;
        if turn.llama_cpp_slot.is_some_and(|slot| slot >= 64) {
            return Err(error("Owner agent slot exceeds runtime bound"));
        }
        let bytes = serde_json::to_vec(body)?;
        if bytes.len() > self.maximum_input_bytes {
            return Err(error("Projection input exceeds its explicit bound"));
        }
        let mut input = tempfile::Builder::new()
            .prefix("projection-input-")
            .tempfile_in(&self.state_root)
            .map_err(error)?;
        private_fs::restrict(input.path()).map_err(error)?;
        input.write_all(&bytes).map_err(error)?;
        input.flush().map_err(error)?;
        let mut environment: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
        if let Some(settings) = local_ai_core::tool_presentation::child_environment() {
            for key in local_ai_core::tool_presentation::ENV_KEYS {
                environment.remove(OsStr::new(key));
            }
            environment.extend(settings);
        }
        for key in [
            "LOCAL_AI_DESKTOP_GOAL_MODE",
            "LOCAL_AI_DESKTOP_INITIAL_MESSAGE",
            "LOCAL_AI_AGENT_SERVICE_PROTOCOL",
            "LOCAL_AI_AGENT_SERVICE_SLOT",
        ] {
            environment.remove(OsStr::new(key));
        }
        environment.insert("LOCAL_AI_LIVE_CACHE_LAYOUT".into(), layout.to_owned());
        environment.insert(
            "LOCAL_AI_CUMULATIVE_GATE4_RUN_ROOT".into(),
            self.state_root.as_os_str().to_owned(),
        );
        environment.insert(
            "LOCAL_AI_PROJECTION_MODEL_STREAM_JOURNAL".into(),
            self.model_stream_journal.as_os_str().to_owned(),
        );
        let _python = self.open_python()?;
        let child = BoundedChild::spawn(&BoundedCommandSpec {
            program: self.python_executable.clone(),
            arguments: vec![
                "-I".into(),
                "-B".into(),
                "-c".into(),
                LIVE_CACHE_PROJECTION_SOURCE.into(),
                "--request-file".into(),
                input.path().as_os_str().to_owned(),
            ],
            environment,
            current_directory: self.state_root.clone(),
            timeout: Duration::from_millis(self.timeout_ms),
            terminate_grace: Duration::from_secs(2),
            readiness_timeout: Duration::from_secs(1),
            readiness_prefix: None,
            max_stdout_bytes: self.maximum_output_bytes,
            max_stderr_bytes: 64 * 1024,
        })
        .map_err(error)?;
        let receipt = child.wait(&mut || false).map_err(error)?;
        let output = receipt.stdout.retained_bytes();
        let stderr = receipt.stderr.retained_bytes();
        let evidence =
            EvidenceStore::open(self.state_root.join("projection-evidence")).map_err(error)?;
        let input_evidence = evidence.put_bytes(&bytes).map_err(error)?;
        let output_evidence = evidence.put_bytes(&output).map_err(error)?;
        let stderr_evidence = evidence.put_bytes(&stderr).map_err(error)?;
        let record = serde_json::json!({"version":1,"execution_host":std::env::consts::OS,
            "conversation_id":self.conversation_id,"configuration_sha256":self.configuration_sha256()?,
            "python_path":self.python_executable,"python_sha256":self.python_sha256,
            "script_sha256":Sha256Digest::hash(LIVE_CACHE_PROJECTION_SOURCE.as_bytes()),
            "model_stream_journal":self.model_stream_journal,"layout":layout.to_string_lossy(),"turn":turn,
            "input_evidence_sha256":input_evidence.sha256,"output_evidence_sha256":output_evidence.sha256,"stderr_evidence_sha256":stderr_evidence.sha256,
            "process_id":receipt.process_id,"elapsed_ms":receipt.elapsed_ms,"termination":receipt.termination,"exit_code":receipt.exit_code,
            "stdout_total_bytes":receipt.stdout.total_bytes,"stdout_truncated":receipt.stdout.truncated,"stderr_truncated":receipt.stderr.truncated});
        evidence
            .put_bytes(&serde_json::to_vec(&record)?)
            .map_err(error)?;
        if receipt.termination != BoundedCommandTermination::Completed
            || receipt.exit_code != Some(0)
            || receipt.stdout.truncated
            || receipt.stderr.truncated
        {
            return Err(error(format!(
                "Bounded live-cache projection failed: termination={:?}, exit_code={:?}, elapsed_ms={}, process_id={}, stdout_bytes={}, stdout_truncated={}, stderr_truncated={}; stderr: {}",
                receipt.termination, receipt.exit_code, receipt.elapsed_ms,
                receipt.process_id, receipt.stdout.total_bytes, receipt.stdout.truncated,
                receipt.stderr.truncated, String::from_utf8_lossy(&stderr)
            )));
        }
        Ok(serde_json::from_slice(&output)?)
    }
}
