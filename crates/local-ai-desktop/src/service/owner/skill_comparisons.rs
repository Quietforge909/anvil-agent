//! Durable paired skill evaluation. Execution is an explicit trusted adapter
//! over normal native foreground workers; browser input cannot supply outcomes.
use crate::{
    cumulative_skills::builder::{self, OwnerRequest},
    native_chat_startup::NativeChatStartupAgent,
};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::Root, private_fs};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(unix)]
use std::io::Write;

#[path = "native_skill_comparison_executor.rs"]
pub(in crate::service::owner) mod foreground_executor;
pub use foreground_executor::NativeForegroundSkillComparisonExecutor;
use std::{
    collections::BTreeSet,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSkillComparisonCase {
    pub prompt: String,
    pub expected: String,
}

#[cfg(test)]
#[path = "native_skill_comparisons.rs"]
mod tests;

/// Paths and agent selection come only from owner registry/startup, never JSON.
pub struct NativeSkillComparisonPreparation {
    pub source_chat_id: String,
    pub root: PathBuf,
    pub agent: NativeChatStartupAgent,
    pub base: PathBuf,
    pub published: PathBuf,
    pub candidate: PathBuf,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSkillComparisonPins {
    pub platform_sha256: Sha256Digest,
    pub model_profile_sha256: Sha256Digest,
    pub memory_snapshot_sha256: Sha256Digest,
    pub evaluator_sha256: Sha256Digest,
    /// Identity of the retained complete resource/profile snapshot. The adapter
    /// verifies it before every observation, launch, resume and final grading.
    pub snapshot_sha256: Sha256Digest,
}

#[derive(Clone)]
pub struct NativeSkillComparisonRun {
    pub source_chat_id: String,
    pub root: PathBuf,
    pub chat_id: String,
    pub request_id: String,
    pub agent: NativeChatStartupAgent,
    pub pins: NativeSkillComparisonPins,
    pub prompt: String,
    pub name: String,
    pub version: String,
    /// Stable private custody alias; public chat/request identities stay UUIDs.
    pub isolation_alias: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSkillComparisonObservation {
    pub answer: String,
    pub selected_package_sha256: Option<Sha256Digest>,
    pub checkpoint_sha256: Sha256Digest,
    pub tool_argument_errors: u32,
    pub input_tokens: u64,
    pub elapsed_ms: u64,
    pub model_profile_sha256: Sha256Digest,
}

pub enum NativeSkillComparisonRunState {
    /// Definitive retained proof that this exact request was never accepted.
    Missing,
    Running,
    Completed(NativeSkillComparisonObservation),
    NeedsAttention(String),
}

pub trait NativeSkillComparisonExecutor: Send + Sync {
    /// Freeze all mutable full-platform starting resources, not only inference
    /// and skills. Each run receives an independent identical copy of these.
    fn prepare(
        &self,
        request: &NativeSkillComparisonPreparation,
    ) -> io::Result<NativeSkillComparisonPins>;
    fn verify(&self, root: &Path, pins: &NativeSkillComparisonPins) -> io::Result<()>;
    /// Reconcile stable request IDs and durable checkpoints before any effects.
    fn observe(&self, run: &NativeSkillComparisonRun) -> io::Result<NativeSkillComparisonRunState>;
    /// Normal foreground ingress; create_goal must remain false. Only run.prompt
    /// is model-visible: held-out expected answers stay in the private journal.
    fn submit(&self, run: &NativeSkillComparisonRun) -> io::Result<()>;
    /// Resume this exact retained worker/checkpoint, never replace its task.
    fn resume(&self, run: &NativeSkillComparisonRun) -> io::Result<()>;
    /// Complete a comparison-owned safe pause, if any. The adapter must fence
    /// later owner controls and reconcile an ambiguous prior resume first.
    fn settled(
        &self,
        _root: &Path,
        _pins: &NativeSkillComparisonPins,
    ) -> io::Result<Option<Value>> {
        Ok(None)
    }
    /// Explicit owner resume may reconcile custody evidence without replaying
    /// pending effects or silently reclaiming a superseded source pause.
    fn resume_job(&self, _root: &Path, _pins: &NativeSkillComparisonPins) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Arm {
    chat_id: String,
    request_id: String,
    submitted: bool,
    observation: Option<NativeSkillComparisonObservation>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    split: String,
    prompt: String,
    expected: String,
    reference: Arm,
    candidate: Arm,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Job {
    version: u16,
    id: String,
    draft_chat: String,
    name: String,
    revision: Sha256Digest,
    agent: NativeChatStartupAgent,
    draft_root: PathBuf,
    base: PathBuf,
    published: PathBuf,
    baseline: Value,
    pins: NativeSkillComparisonPins,
    cases: Vec<Case>,
    phase: String,
    error: Option<String>,
    result: Option<Value>,
    recover: bool,
}

pub struct NativeSkillComparisonService {
    root: PathBuf,
    executor: Arc<dyn NativeSkillComparisonExecutor>,
    gate: Mutex<()>,
    tick_gate: Mutex<()>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn skill_error(error: crate::cumulative_skills::SkillError) -> io::Error {
    io::Error::other(error)
}
fn private_directory(path: &Path) -> io::Result<()> {
    if !path.exists() {
        private_fs::create_directory(path)?;
    }
    Root::open(path).map_err(io::Error::other)?;
    if !local_ai_host::is_canonical_path(path)? || !private_fs::is_owner_private(path)? {
        return Err(invalid("Comparison custody changed"));
    }
    Ok(())
}

impl NativeSkillComparisonService {
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn new(
        root: PathBuf,
        executor: Arc<dyn NativeSkillComparisonExecutor>,
    ) -> io::Result<Arc<Self>> {
        private_directory(&root)?;
        Ok(Arc::new(Self {
            root,
            executor,
            gate: Mutex::new(()),
            tick_gate: Mutex::new(()),
        }))
    }

    fn records(&self) -> io::Result<Vec<(PathBuf, Job)>> {
        let mut jobs = vec![];
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if uuid::Uuid::parse_str(&name).is_err() {
                continue;
            }
            let root = entry.path();
            Root::open(&root).map_err(io::Error::other)?;
            if !root.join("job.json").exists() {
                continue;
            } // interrupted preparation is evidence, never a queued job
            let handle = Root::open(&root).map_err(io::Error::other)?;
            let (file, state) = handle.open_read("job.json").map_err(io::Error::other)?;
            if state.size < 0 || state.size > 8 * 1024 * 1024 || state.links != 1 {
                return Err(invalid("Invalid comparison journal"));
            }
            let mut bytes = vec![];
            file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            let job: Job = serde_json::from_slice(&bytes)?;
            if job.version != 1 || job.id != name || job.cases.len() != 4 {
                return Err(invalid("Comparison journal identity changed"));
            }
            jobs.push((root, job));
        }
        jobs.sort_by(|a, b| a.1.id.cmp(&b.1.id));
        Ok(jobs)
    }

    fn save(root: &Path, job: &Job) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(job)?;
        #[cfg(windows)]
        {
            crate::private_state::atomic_pointer(
                &Root::open(root).map_err(io::Error::other)?,
                "job.json",
                &bytes,
            )?;
        }
        #[cfg(unix)]
        {
            let mut file = tempfile::NamedTempFile::new_in(root)?;
            file.write_all(&bytes)?;
            file.as_file().sync_all()?;
            file.persist(root.join("job.json")).map_err(|e| e.error)?;
            private_fs::sync_directory(root)?;
        }
        Ok(())
    }

    fn reply(job: &Job) -> Value {
        json!({"id":job.id,"revision":job.revision,"phase":job.phase,"error":job.error,
            "name":job.name,"baseline":job.baseline,"result":job.result,"cases":job.cases})
    }

    pub fn queue(
        &self,
        draft_chat: String,
        draft_root: PathBuf,
        base: PathBuf,
        published: PathBuf,
        agent: NativeChatStartupAgent,
        name: String,
        revision: Sha256Digest,
        raw_cases: Vec<NativeSkillComparisonCase>,
    ) -> io::Result<Value> {
        let _gate = self
            .gate
            .lock()
            .map_err(|_| invalid("Comparison queue unavailable"))?;
        if self
            .records()?
            .iter()
            .any(|(_, j)| matches!(j.phase.as_str(), "queued" | "running"))
        {
            return Err(invalid("A skill comparison is already queued or running"));
        }
        if raw_cases.len() != 4 {
            return Err(invalid(
                "Provide two validation prompts and two unseen holdout prompts",
            ));
        }
        let mut prompts = BTreeSet::new();
        let mut cases = vec![];
        for (index, case) in raw_cases.into_iter().enumerate() {
            let prompt = case.prompt.trim().to_owned();
            let expected = case.expected.trim().to_owned();
            if prompt.is_empty()
                || prompt.len() > 8000
                || expected.is_empty()
                || expected.len() > 2000
                || !prompts.insert(prompt.clone())
            {
                return Err(invalid(
                    "Provide four distinct task prompts and bounded expected replies",
                ));
            }
            let split = if index < 2 { "validation" } else { "holdout" };
            let arm = || Arm {
                chat_id: uuid::Uuid::new_v4().to_string(),
                request_id: uuid::Uuid::new_v4().to_string(),
                submitted: false,
                observation: None,
            };
            cases.push(Case {
                id: format!("{split}-{}", index % 2 + 1),
                split: split.into(),
                prompt,
                expected,
                reference: arm(),
                candidate: arm(),
            });
        }
        let id = uuid::Uuid::now_v7().to_string();
        let root = self.root.join(&id);
        private_directory(&root)?;
        private_directory(&root.join("skill-drafts"))?;
        let candidate = root.join("skill-drafts/chat-skills");
        let frozen = builder::owner_request(
            &draft_root,
            &published,
            &base,
            OwnerRequest::FreezeComparison {
                name: name.clone(),
                revision,
                candidate_catalog: candidate.clone(),
            },
        )
        .map_err(skill_error)?;
        let pins = self.executor.prepare(&NativeSkillComparisonPreparation {
            source_chat_id: draft_chat.clone(),
            root: root.clone(),
            agent: agent.clone(),
            base: base.clone(),
            published: published.clone(),
            candidate,
        })?;
        self.executor.verify(&root, &pins)?;
        let job = Job {
            version: 1,
            id,
            draft_chat,
            name,
            revision,
            agent,
            draft_root,
            base,
            published,
            baseline: frozen["baseline"].clone(),
            pins,
            cases,
            phase: "queued".into(),
            error: None,
            result: None,
            recover: false,
        };
        Self::save(&root, &job)?;
        Ok(Self::reply(&job))
    }

    pub fn find(
        &self,
        chat: &str,
        name: &str,
        revision: Sha256Digest,
    ) -> io::Result<Option<Value>> {
        let _gate = self
            .gate
            .lock()
            .map_err(|_| invalid("Comparison queue unavailable"))?;
        Ok(self
            .records()?
            .into_iter()
            .rev()
            .find(|(_, job)| job.draft_chat == chat && job.name == name && job.revision == revision)
            .map(|(_, job)| Self::reply(&job)))
    }

    pub fn resume(&self, id: &str) -> io::Result<Value> {
        let _gate = self
            .gate
            .lock()
            .map_err(|_| invalid("Comparison queue unavailable"))?;
        let records = self.records()?;
        if records
            .iter()
            .any(|(_, j)| matches!(j.phase.as_str(), "queued" | "running"))
        {
            return Err(invalid("A skill comparison is already queued or running"));
        }
        let Some((root, job)) = records
            .into_iter()
            .find(|(_, j)| j.id == id && j.phase == "needs_attention")
        else {
            return Err(invalid("This comparison is unavailable to resume"));
        };
        drop(_gate);
        self.executor.verify(&root, &job.pins)?;
        self.executor.resume_job(&root, &job.pins)?;
        let _gate = self
            .gate
            .lock()
            .map_err(|_| invalid("Comparison queue unavailable"))?;
        let records = self.records()?;
        if records
            .iter()
            .any(|(_, j)| matches!(j.phase.as_str(), "queued" | "running"))
        {
            return Err(invalid(
                "A skill comparison was queued while this resume was reconciled",
            ));
        }
        let Some((root, mut job)) = records
            .into_iter()
            .find(|(_, j)| j.id == id && j.phase == "needs_attention")
        else {
            return Err(invalid(
                "This comparison changed while its resume was reconciled",
            ));
        };
        job.phase = "queued".into();
        job.error = None;
        job.recover = true;
        Self::save(&root, &job)?;
        Ok(Self::reply(&job))
    }

    /// Called by the desktop background clock. One bounded adapter action per
    /// tick; model generation never runs under a request-handler/registry lock.
    pub fn tick(&self) -> io::Result<()> {
        let _tick = self
            .tick_gate
            .lock()
            .map_err(|_| invalid("Comparison queue unavailable"))?;
        let selected = {
            let _gate = self
                .gate
                .lock()
                .map_err(|_| invalid("Comparison queue unavailable"))?;
            self.records()?
                .into_iter()
                .find(|(_, j)| matches!(j.phase.as_str(), "queued" | "running"))
        };
        let Some((root, mut job)) = selected else {
            return Ok(());
        };
        if let Err(error) = self.advance(&root, &mut job) {
            job.phase = "needs_attention".into();
            job.error = Some(
                error
                    .to_string()
                    .lines()
                    .next()
                    .unwrap_or("Comparison interrupted")
                    .chars()
                    .take(360)
                    .collect(),
            );
        }
        let _gate = self
            .gate
            .lock()
            .map_err(|_| invalid("Comparison queue unavailable"))?;
        Self::save(&root, &job)
    }

    fn advance(&self, root: &Path, job: &mut Job) -> io::Result<()> {
        self.executor.verify(root, &job.pins)?;
        for index in 0..job.cases.len() {
            for candidate in if index % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            } {
                let case = &job.cases[index];
                let arm = if candidate {
                    &case.candidate
                } else {
                    &case.reference
                };
                if arm.observation.is_some() {
                    continue;
                }
                let version = job.baseline[if candidate {
                    "candidate_version"
                } else {
                    "version"
                }]
                .as_str()
                .ok_or_else(|| invalid("Frozen skill version missing"))?
                .to_owned();
                let run = NativeSkillComparisonRun {
                    isolation_alias: format!("r{index}{}", if candidate { 'c' } else { 'r' }),
                    source_chat_id: job.draft_chat.clone(),
                    root: root.to_path_buf(),
                    chat_id: arm.chat_id.clone(),
                    request_id: arm.request_id.clone(),
                    agent: job.agent.clone(),
                    pins: job.pins.clone(),
                    name: job.name.clone(),
                    version: version.clone(),
                    prompt: format!(
                        "Load the skill \"{}\" at exact version \"{}\" before doing this task. Follow its workflow and give the final answer as requested by the task.\n\n{}",
                        job.name, version, case.prompt
                    ),
                };
                let state = self.executor.observe(&run)?;
                let arm = if candidate {
                    &mut job.cases[index].candidate
                } else {
                    &mut job.cases[index].reference
                };
                match state {
                    NativeSkillComparisonRunState::Missing => {
                        // Persist intent before submission. A failed/ambiguous
                        // call requires owner resume and adapter reconciliation.
                        arm.submitted = true;
                        job.phase = "running".into();
                        job.recover = false;
                        Self::save(root, job)?;
                        self.executor.submit(&run)?;
                    }
                    NativeSkillComparisonRunState::Running => {
                        job.phase = "running".into();
                        job.recover = false;
                    }
                    NativeSkillComparisonRunState::NeedsAttention(error) => {
                        if job.recover {
                            job.recover = false;
                            Self::save(root, job)?;
                            self.executor.resume(&run)?;
                        } else {
                            return Err(io::Error::other(error));
                        }
                    }
                    NativeSkillComparisonRunState::Completed(observation) => {
                        if observation.model_profile_sha256 != job.pins.model_profile_sha256 {
                            return Err(invalid("Actual comparison runtime profiles differed"));
                        }
                        arm.observation = Some(observation);
                        job.recover = false;
                    }
                }
                return Ok(());
            }
        }
        let observation = |arm: &Arm| -> io::Result<Value> {
            let mut value = serde_json::to_value(
                arm.observation
                    .as_ref()
                    .ok_or_else(|| invalid("Missing retained run observation"))?,
            )?;
            value
                .as_object_mut()
                .expect("observation")
                .remove("model_profile_sha256");
            Ok(value)
        };
        let cases=job.cases.iter().map(|case|Ok(json!({"id":case.id,"split":case.split,"prompt":case.prompt,"expected":case.expected,"reference":observation(&case.reference)?,"candidate":observation(&case.candidate)?}))).collect::<io::Result<Vec<_>>>()?;
        let report = json!({"platform_sha256":job.pins.platform_sha256,"model_profile_sha256":job.pins.model_profile_sha256,"memory_snapshot_sha256":job.pins.memory_snapshot_sha256,"evaluator_sha256":job.pins.evaluator_sha256,"cases":cases});
        let result = builder::owner_request(
            &job.draft_root,
            &job.published,
            &job.base,
            OwnerRequest::FinishComparison {
                name: job.name.clone(),
                revision: job.revision,
                candidate_catalog: root.join("skill-drafts/chat-skills"),
                evidence: root.join("evidence"),
                report: serde_json::from_value(report)?,
            },
        )
        .map_err(skill_error)?;
        job.result = Some(result);
        Self::save(root, job)?;
        if let Some(source) = self.executor.settled(root, &job.pins)? {
            job.result.as_mut().expect("graded comparison")["source_resume"] = source;
        }
        job.phase = "complete".into();
        job.error = None;
        Ok(())
    }
}
