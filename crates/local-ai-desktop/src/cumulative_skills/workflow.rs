//! Structured procedure templates; progress is held by the existing checklist store.
use super::*;
use navigation::NavigationStatus;
use crate::cumulative_checklist::{ChecklistState, ChecklistStatus};

pub fn enabled() -> bool {
    crate::skill_runtime_binding::staged()
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkillDraft {
    pub name: String,
    pub version: String,
    pub purpose: String,
    pub workflow: WorkflowTemplate,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowTemplate {
    pub use_when: String,
    pub expected_result: String,
    #[schemars(length(min = 1, max = 12))]
    pub stages: Vec<WorkflowStage>,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStage {
    pub name: String,
    #[schemars(length(min = 1, max = 16))]
    pub steps: Vec<WorkflowStep>,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStep {
    pub name: String,
    #[schemars(length(min = 1, max = 4096))]
    pub instructions: String,
    #[schemars(length(min = 1, max = 16))]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowBinding {
    pub checklist_ids: Vec<Vec<Vec<u32>>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loaded_steps: Vec<[usize; 2]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub navigation: Vec<NavigationVisit>,
    pub stage: usize,
    pub step: Option<usize>,
    pub overview: bool,
    pub updated_at_ms: i64,
    #[serde(default)]
    pub updated_turn: Option<i64>,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStatus {
    Pending,
    InProgress,
    Blocked,
    #[default]
    Completed,
}
impl From<ProgressStatus> for ChecklistStatus {
    fn from(value: ProgressStatus) -> Self {
        match value {
            ProgressStatus::Pending => Self::Pending,
            ProgressStatus::InProgress => Self::InProgress,
            ProgressStatus::Blocked => Self::Blocked,
            ProgressStatus::Completed => Self::Completed,
        }
    }
}
fn invalid(message: &str) -> SkillError {
    SkillError::Invalid(message.into())
}
fn text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit
}
impl WorkflowTemplate {
    pub fn validate(&self) -> Result<(), SkillError> {
        if !text(&self.use_when, 1024)
            || !text(&self.expected_result, 1024)
            || self.stages.is_empty()
            || self.stages.len() > 12
        {
            return Err(invalid(
                "Workflow needs use_when, expected_result and 1-12 stages",
            ));
        }
        let mut count = 0;
        for stage in &self.stages {
            if !text(&stage.name, 128) || stage.steps.is_empty() || stage.steps.len() > 16 {
                return Err(invalid("Each stage needs a name and 1-16 steps"));
            }
            for step in &stage.steps {
                if !text(&step.name, 128)
                    || !text(&step.instructions, 4096)
                    || step.checklist.is_empty()
                    || step.checklist.len() > 16
                    || step.checklist.iter().any(|s| !text(s, 384))
                    || step.tools.len() > 8
                    || step.tools.iter().any(|s| !text(s, 64))
                    || step.resources.len() > 16
                {
                    return Err(invalid(
                        "Each step needs short instructions, 1-16 checklist outcomes, and bounded tool/resource lists",
                    ));
                }
                for path in &step.resources {
                    relative(path)?;
                }
                count += step.checklist.len();
            }
        }
        if count > 64 || serde_json::to_vec(self)?.len() > 65536 {
            return Err(invalid("Workflow exceeds 64 checklist outcomes or 64 KiB"));
        }
        Ok(())
    }
    pub fn labels(&self, name: &str) -> Vec<String> {
        self.stages
            .iter()
            .enumerate()
            .flat_map(|(i, s)| {
                s.steps.iter().enumerate().flat_map(move |(j, t)| {
                    t.checklist
                        .iter()
                        .map(move |c| format!("[{name} {}.{}] {c}", i + 1, j + 1))
                })
            })
            .collect()
    }
    pub fn bind(&self, ids: &[u32], at: i64) -> Result<WorkflowBinding, SkillError> {
        if ids.len()
            != self
                .stages
                .iter()
                .flat_map(|s| &s.steps)
                .map(|s| s.checklist.len())
                .sum::<usize>()
            || ids.iter().any(|id| *id <= 1)
            || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
        {
            return Err(SkillError::Integrity);
        }
        let mut offset = 0;
        let checklist_ids = self
            .stages
            .iter()
            .map(|stage| {
                stage
                    .steps
                    .iter()
                    .map(|step| {
                        let n = step.checklist.len();
                        let result = ids[offset..offset + n].to_vec();
                        offset += n;
                        result
                    })
                    .collect()
            })
            .collect();
        Ok(WorkflowBinding {
            checklist_ids,
            loaded_steps: Vec::new(),
            navigation: Vec::new(),
            stage: 1,
            step: Some(1),
            overview: true,
            updated_at_ms: at,
            updated_turn: None,
        })
    }
    pub fn retain_loaded_steps(&self, binding: &mut WorkflowBinding) -> Result<(), SkillError> {
        if binding.loaded_steps.is_empty() {
            for visit in &binding.navigation {
                if let Some(step) = visit.step {
                    let key = [visit.stage, step];
                    if !binding.loaded_steps.contains(&key) { binding.loaded_steps.push(key); }
                }
            }
        }
        if !binding.overview {
            let stage = binding.stage;
            let selected = self.stages.get(stage.checked_sub(1).ok_or(SkillError::Integrity)?)
                .ok_or(SkillError::Integrity)?;
            let steps = binding.step.map_or_else(
                || (1..=selected.steps.len()).collect::<Vec<_>>(), |step| vec![step]);
            for step in steps {
                if step == 0 || step > selected.steps.len() { return Err(SkillError::Integrity); }
                let key = [stage, step];
                if !binding.loaded_steps.contains(&key) { binding.loaded_steps.push(key); }
            }
        }
        Ok(())
    }

    pub fn retained_instructions(&self, binding: &WorkflowBinding, name: &str,
        version: &str, package_sha: Sha256Digest) -> Result<Vec<Value>, SkillError> {
        let mut binding = binding.clone();
        self.retain_loaded_steps(&mut binding)?;
        let mut sections = vec![json!({"name":name,"version":version,"package_sha256":package_sha,
            "section":"overview","use_when":self.use_when,"expected_result":self.expected_result,
            "stages":self.stages.iter().enumerate().map(|(i,s)|json!({
                "stage":i+1,"name":s.name,"steps":s.steps.iter().enumerate()
                    .map(|(j,t)|json!({"step":j+1,"name":t.name})).collect::<Vec<_>>()
            })).collect::<Vec<_>>()})];
        for [stage, step] in binding.loaded_steps {
            let body = self.stages.get(stage.checked_sub(1).ok_or(SkillError::Integrity)?)
                .and_then(|s| s.steps.get(step.checked_sub(1)?)).ok_or(SkillError::Integrity)?;
            sections.push(json!({"name":name,"version":version,"package_sha256":package_sha,
                "section":format!("{stage}.{step}"),"instructions":body.instructions,
                "stage_name":self.stages[stage-1].name,"step_name":body.name,"checklist":body.checklist,"recommended_tools":body.tools,
                "resources":body.resources}));
        }
        Ok(sections)
    }

    pub fn select(
        &self,
        binding: &mut WorkflowBinding,
        stage: Option<usize>,
        step: Option<usize>,
        overview: bool,
        at: i64,
    ) -> Result<(), SkillError> {
        let si = stage.unwrap_or(binding.stage);
        let Some(s) = si.checked_sub(1).and_then(|n| self.stages.get(n)) else {
            return Err(invalid(
                "Unknown stage; use 1-based numbers from the overview",
            ));
        };
        if let Some(n) = step {
            if n == 0 || n > s.steps.len() {
                return Err(invalid(&format!(
                    "Unknown step {n} in stage {si}; valid steps are 1..={}. Step numbers restart at 1 in each stage. Keep executing the loaded section, or load a valid stage/step; status will not reveal an additional step.",
                    s.steps.len()
                )));
            }
        }
        binding.stage = si;
        if stage.is_some() || step.is_some() {
            binding.step = step;
            binding.overview = false;
        }
        if overview {
            binding.overview = true;
        }
        binding.updated_at_ms = at;
        Ok(())
    }
    pub fn target_ids(
        &self,
        b: &WorkflowBinding,
        stage: Option<usize>,
        step: Option<usize>,
        ids: &[u32],
    ) -> Result<Vec<u32>, SkillError> {
        let si = stage.unwrap_or(b.stage);
        let Some(steps) = si.checked_sub(1).and_then(|n| b.checklist_ids.get(n)) else {
            return Err(invalid("Unknown stage"));
        };
        let selected_step = if stage.is_none() && step.is_none() {
            b.step
        } else {
            step
        };
        let target = if let Some(n) = selected_step {
            steps
                .get(n.wrapping_sub(1))
                .cloned()
                .ok_or_else(|| invalid("Unknown step"))?
        } else {
            steps.iter().flatten().copied().collect()
        };
        if !ids.is_empty()
            && (ids.iter().any(|id| !target.contains(id))
                || ids.iter().collect::<BTreeSet<_>>().len() != ids.len())
        {
            return Err(invalid(&format!(
                "Checklist IDs must be unique and belong to the selected skill stage/step. Received: {ids:?}; allowed: {target:?}. Omit ids to update the whole selected stage/step, or load that stage/step to inspect its checklist IDs. No progress changed."
            )));
        }
        Ok(if ids.is_empty() { target } else { ids.to_vec() })
    }
    pub fn view(
        &self,
        b: &WorkflowBinding,
        state: &ChecklistState,
        details: bool,
    ) -> Result<Value, SkillError> {
        let mut stages = Vec::new();
        let mut total = 0;
        let mut complete = 0;
        if b.checklist_ids.len() != self.stages.len() {
            return Err(SkillError::Integrity);
        }
        for (i, stage) in self.stages.iter().enumerate() {
            if b.checklist_ids[i].len() != stage.steps.len() {
                return Err(SkillError::Integrity);
            }
            let mut steps = Vec::new();
            for (j, step) in stage.steps.iter().enumerate() {
                let ids = &b.checklist_ids[i][j];
                if ids.len() != step.checklist.len() {
                    return Err(SkillError::Integrity);
                }
                let items = ids
                    .iter()
                    .map(|id| {
                        state
                            .items
                            .iter()
                            .find(|x| x.id == *id)
                            .ok_or(SkillError::Integrity)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let done = items
                    .iter()
                    .filter(|x| x.status == ChecklistStatus::Completed)
                    .count();
                total += items.len();
                complete += done;
                let mut row =
                    json!({"step":j+1,"name":step.name,"completed":done,"total":items.len()});
                row["navigation_status"] = json!(b.navigation_status(i+1, Some(j+1)));
                if details
                    && !b.overview
                    && b.stage == i + 1
                    && (b.step.is_none() || b.step == Some(j + 1))
                {
                    row["instructions"] = json!(step.instructions);
                    row["checklist"] = json!(items);
                    row["recommended_tools"] = json!(step.tools);
                    row["resources"] = json!(step.resources);
                }
                if b.overview || b.step.is_none() || b.step == Some(j + 1) {
                    steps.push(row);
                }
            }
            if details && (b.overview || b.stage == i + 1) {
                stages.push(json!({"stage":i+1,"name":stage.name,"navigation_status":b.navigation_status(i+1,None),"steps":steps}));
            }
        }
        let mut out = json!({"status":if complete==total{"completed"}else{"active"},"stage":b.stage,"step":b.step,"loaded":if b.overview{"overview"}else if b.step.is_some(){"step"}else{"stage"},"completed":complete,"total":total,"updated_at_ms":b.updated_at_ms});
        out["updated_turn"] = json!(b.updated_turn);
        out["stage_count"] = json!(self.stages.len());
        out["step_count"] = json!(self.stages.iter().map(|s| s.steps.len()).sum::<usize>());
        out["current_stage_step_count"] = json!(self.stages[b.stage - 1].steps.len());
        out["checklist_counts"] = json!({"completed":complete,"total":total});
        out["next_section"] = if b.overview {
            json!({"stage":b.stage,"step":1})
        } else if b.step.unwrap_or(0) < self.stages[b.stage - 1].steps.len() {
            json!({"stage":b.stage,"step":b.step.unwrap_or(0)+1})
        } else if b.stage < self.stages.len() {
            json!({"stage":b.stage+1,"step":1})
        } else {
            Value::Null
        };
        out["navigation"] = json!(b.navigation);
        out["section_finish_basis"] = json!("Moving forward finishes the previous selected section; it does not verify its results. Separate finish calls are unnecessary.");
        out["finished_steps"] = json!(b.navigation.iter().filter(|v| v.step.is_some() && matches!(v.status, NavigationStatus::Finished | NavigationStatus::Reviewing)).count());
        out["finished_stages"] = json!(b.navigation.iter().filter(|v| v.step.is_none() && matches!(v.status, NavigationStatus::Finished | NavigationStatus::Reviewing)).count());
        out["checklist_completion_basis"] = json!("completed/total count model-declared checklist outcomes, independently of section navigation and verification");
        if details {
            out["use_when"] = json!(self.use_when);
            out["expected_result"] = json!(self.expected_result);
            out["stages"] = json!(stages);
        }
        Ok(out)
    }
}

impl SkillDraft {
    pub(super) fn validated_package(&self) -> Result<(SkillPackage, String), SkillError> {
        let draft = self;
        draft.workflow.validate()?;
        let body = format!("# {}\n{}\n", draft.name, draft.purpose);
        let package = SkillPackage {
            name: draft.name.clone(),
            version: draft.version.clone(),
            description: draft.purpose.clone(),
            directory: format!("packages/{}/{}", draft.name, draft.version),
            instructions_sha256: Sha256Digest::hash(body.as_bytes()),
            resources: vec![],
            checklist: vec![],
            tool_routes: vec![],
            source: "model-authored-workflow".into(),
            license: String::new(),
            workflow: Some(draft.workflow.clone()),
        };
        package.validate()?;
        if draft
            .workflow
            .stages
            .iter()
            .flat_map(|s| &s.steps)
            .any(|s| !s.resources.is_empty())
        {
            return Err(invalid(
                "New authored templates have no bundled files; omit resources, or import a package with verified resources",
            ));
        }
        Ok((package, body))
    }
}

impl SkillCatalog {
    /// Create an immutable authored version; no external scripts execute.
    pub fn save_draft(&self, draft: &SkillDraft) -> Result<SkillPackage, SkillError> {
        let (package, body) = draft.validated_package()?;
        #[cfg(unix)]
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
            .open(self.root.join(".import.lock"))?;
        #[cfg(unix)]
        lock.lock()?;
        #[cfg(windows)]
        let native_root = local_ai_host::filesystem::Root::open(&self.root)?;
        #[cfg(windows)]
        let _lock = crate::private_state::lock_named(&native_root, ".import.lock")?;
        let mut fresh = Self::open(&self.root)?;
        if let Some(old) = fresh
            .library
            .packages
            .iter()
            .find(|p| p.name == package.name && p.version == package.version)
        {
            return if old == &package {
                Ok(old.clone())
            } else {
                Err(invalid(
                    "Version already exists with different content; save a new version",
                ))
            };
        }
        // Relative traversal and symlinks are checked at every component.
        let mut parent = self.root.clone();
        #[cfg(windows)]
        let mut native_parents = Vec::new();
        for component in Path::new(&package.directory).components() {
            parent.push(component);
            if parent.try_exists()? {
                if fs::symlink_metadata(&parent)?.file_type().is_symlink() || !parent.is_dir() {
                    return Err(SkillError::Integrity);
                }
            } else {
                local_ai_host::private_fs::create_directory(&parent)?;
            }
            // Retain every ancestor while creating and publishing descendants.
            // Root-relative opening rejects junctions without canonicalizing them away.
            #[cfg(windows)]
            native_parents.push(native_root.open_directory(
                &parent.strip_prefix(&self.root).map_err(|_| SkillError::Integrity)?
                    .to_str().ok_or(SkillError::Integrity)?.replace('\\', "/")
            ).map_err(std::io::Error::other)?);
        }
        let destination = parent.join("SKILL.md");
        if destination.try_exists()? {
            let bytes = read_relative(
                &self.root,
                &format!("{}/SKILL.md", package.directory),
                TEXT_LIMIT,
            )?;
            if bytes != body.as_bytes() {
                return Err(SkillError::Integrity);
            }
        } else {
            #[cfg(unix)]
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
                .open(destination)?;
            #[cfg(windows)]
            let mut file = native_parents.last().ok_or(SkillError::Integrity)?
                .create_private_child("SKILL.md", false).map_err(std::io::Error::other)?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
        }
        fresh.library.packages.push(package.clone());
        if fresh.library.packages.len() > 4096
            || serde_json::to_vec(&fresh.library)?.len() as u64 > MANIFEST_LIMIT
        {
            return Err(invalid("Skill catalog is full"));
        }
        #[cfg(unix)]
        {
        let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
        temp.write_all(&serde_json::to_vec_pretty(&fresh.library)?)?;
        temp.as_file().sync_all()?;
        temp.persist(self.root.join("catalog.json"))
            .map_err(|e| e.error)?;
        local_ai_host::private_fs::sync_directory(&self.root)?;
        }
        #[cfg(windows)]
        crate::private_state::atomic_pointer(&native_root, "catalog.json", &serde_json::to_vec_pretty(&fresh.library)?)?;
        Ok(package)
    }
}

impl SkillStore {
    pub fn bind_workflow(
        &self,
        evidence: &EvidenceStore,
        scope: SkillScope,
        name: &str,
        binding: WorkflowBinding,
        call_id: MessageId,
        at: i64,
    ) -> Result<(), SkillError> {
        let _lock = self.lock()?;
        let (mut state, sha) = self.load(evidence, scope)?.ok_or(SkillError::Integrity)?;
        let active = state
            .active
            .iter_mut()
            .find(|a| a.package.name == name)
            .ok_or(SkillError::Integrity)?;
        if active.workflow.as_ref() == Some(&binding) {
            return Ok(());
        }
        active.workflow = Some(binding);
        state.previous_sha256 = Some(sha);
        state.revision = state.revision.checked_add(1).ok_or(SkillError::Integrity)?;
        state.call_id = call_id;
        state.occurred_at_ms = at;
        self.save(evidence, &state)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cumulative_checklist::ChecklistItem;
    fn template() -> WorkflowTemplate {
        WorkflowTemplate {
            use_when: "Audit source".into(),
            expected_result: "Verified report".into(),
            stages: vec![
                WorkflowStage {
                    name: "Inspect".into(),
                    steps: vec![
                        WorkflowStep {
                            name: "Read".into(),
                            instructions: "READ_ONLY_THIS_STEP".into(),
                            checklist: vec!["Read source".into()],
                            tools: vec!["file.read".into()],
                            resources: vec![],
                        },
                        WorkflowStep {
                            name: "Check".into(),
                            instructions: "SECOND_STEP_ONLY".into(),
                            checklist: vec!["Exercise behavior".into()],
                            tools: vec![],
                            resources: vec![],
                        },
                    ],
                },
                WorkflowStage {
                    name: "Deliver".into(),
                    steps: vec![WorkflowStep {
                        name: "Report".into(),
                        instructions: "FINAL_STAGE_ONLY".into(),
                        checklist: vec!["Report limits".into()],
                        tools: vec![],
                        resources: vec![],
                    }],
                },
            ],
        }
    }
    #[test]
    fn loaded_instructions_extend_across_navigation_restart_and_review() {
        let template = template();
        let mut binding = template.bind(&[2,3,4], 1).unwrap();
        template.select(&mut binding, Some(1), Some(1), false, 2).unwrap();
        template.retain_loaded_steps(&mut binding).unwrap();
        let digest = Sha256Digest::hash(b"package");
        let first = template.retained_instructions(&binding, "test", "1", digest).unwrap();
        template.select(&mut binding, Some(1), Some(2), false, 3).unwrap();
        template.retain_loaded_steps(&mut binding).unwrap();
        let next = template.retained_instructions(&binding, "test", "1", digest).unwrap();
        assert_eq!(&next[..first.len()], first.as_slice());
        assert_eq!(next[2]["instructions"], "SECOND_STEP_ONLY");
        assert!(!serde_json::to_string(&next).unwrap().contains("FINAL_STAGE_ONLY"));
        let mut restored: WorkflowBinding = serde_json::from_slice(&serde_json::to_vec(&binding).unwrap()).unwrap();
        template.select(&mut restored, Some(1), Some(1), false, 4).unwrap();
        template.retain_loaded_steps(&mut restored).unwrap();
        assert_eq!(template.retained_instructions(&restored,"test","1",digest).unwrap(),next);
        template.select(&mut restored, Some(2), None, false, 5).unwrap();
        template.retain_loaded_steps(&mut restored).unwrap();
        assert_eq!(restored.loaded_steps, vec![[1,1],[1,2],[2,1]]);
        let mut legacy = serde_json::to_value(&binding).unwrap();
        legacy.as_object_mut().unwrap().remove("loaded_steps");
        let legacy: WorkflowBinding = serde_json::from_value(legacy).unwrap();
        assert!(template.retained_instructions(&legacy,"test","1",digest).unwrap()
            .iter().any(|v|v["instructions"]=="SECOND_STEP_ONLY"));
    }

    fn state() -> ChecklistState {
        ChecklistState {
            revision: 1,
            items: (1..=4)
                .map(|id| ChecklistItem {
                    id,
                    description: format!("item{id}"),
                    status: ChecklistStatus::Pending,
                    note: None,
                })
                .collect(),
            completed: 0,
            remaining: 4,
            final_answer: None,
        }
    }
    #[test]
    fn sections_are_on_demand_and_progress_reads_canonical_checklist() {
        let t = template();
        let mut b = t.bind(&[2, 3, 4], 10).unwrap();
        let mut s = state();
        let overview = t.view(&b, &s, true).unwrap().to_string();
        assert!(!overview.contains("READ_ONLY_THIS_STEP"));
        assert!(overview.contains("Deliver"));
        t.select(&mut b, Some(1), Some(1), false, 11).unwrap();
        let one = t.view(&b, &s, true).unwrap().to_string();
        assert!(one.contains("READ_ONLY_THIS_STEP"));
        assert!(!one.contains("SECOND_STEP_ONLY"));
        assert!(!one.contains("FINAL_STAGE_ONLY"));
        s.items[1].status = ChecklistStatus::Completed;
        assert_eq!(t.view(&b, &s, false).unwrap()["completed"], 1);
        assert_eq!(s.items[0].status, ChecklistStatus::Pending);
        t.select(&mut b, Some(1), None, false, 12).unwrap();
        let stage = t.view(&b, &s, true).unwrap().to_string();
        assert!(stage.contains("SECOND_STEP_ONLY"));
        assert!(!stage.contains("FINAL_STAGE_ONLY"));
        t.select(&mut b, Some(2), Some(1), false, 13).unwrap();
        assert_eq!(t.target_ids(&b, None, None, &[]).unwrap(), vec![4]);
        t.select(&mut b, Some(1), Some(1), false, 14).unwrap();
        assert_eq!(t.target_ids(&b, None, None, &[]).unwrap(), vec![2]);
    }
    #[test]
    fn compact_progress_separates_checklists_from_navigation_and_bounds_invalid_steps() {
        let t = template();
        let mut b = t.bind(&[2, 3, 4], 10).unwrap();
        let s = state();
        let v = t.view(&b, &s, false).unwrap();
        assert_eq!(v["stage_count"], 2);
        assert_eq!(v["step_count"], 3);
        assert_eq!(v["current_stage_step_count"], 2);
        assert_eq!(v["checklist_counts"], json!({"completed":0,"total":3}));
        assert_eq!(v["next_section"], json!({"stage":1,"step":1}));
        t.select(&mut b, Some(1), Some(2), false, 11).unwrap();
        assert_eq!(t.view(&b, &s, false).unwrap()["next_section"], json!({"stage":2,"step":1}));
        let before = serde_json::to_value(&b).unwrap();
        let error = t.select(&mut b, Some(1), Some(3), false, 12).unwrap_err().to_string();
        assert!(error.contains("valid steps are 1..=2"));
        assert_eq!(serde_json::to_value(&b).unwrap(), before);
        t.select(&mut b, Some(2), Some(1), false, 13).unwrap();
        assert_eq!(t.view(&b, &s, false).unwrap()["next_section"], Value::Null);
    }
    #[test]
    fn navigation_tracks_moves_revisits_and_survives_compaction_without_completing_work() {
        let t = template();
        let mut b = t.bind(&[2, 3, 4], 10).unwrap();
        let s = state();
        assert!(b.navigation.is_empty());
        let select = |b: &mut WorkflowBinding, stage, step, turn| {
            t.select(b, Some(stage), step, false, turn).unwrap();
            b.updated_turn = Some(turn);
            b.track_navigation(turn);
        };
        select(&mut b, 1, Some(1), 11);
        assert_eq!(b.navigation_status(1, Some(1)), "processing");
        assert_eq!(b.navigation_status(1, Some(2)), "pending");
        let before = b.navigation.clone();
        select(&mut b, 1, Some(1), 12);
        assert_eq!(b.navigation, before, "re-read must not advance progress");
        let before_binding = b.clone();
        assert!(t.select(&mut b, Some(99), Some(1), false, 13).is_err());
        assert_eq!(b, before_binding, "failed selection changes nothing");
        select(&mut b, 1, Some(2), 14);
        assert_eq!(b.navigation_status(1, Some(1)), "finished");
        assert_eq!(b.navigation_status(1, Some(2)), "processing");
        assert_eq!(b.navigation_status(1, None), "processing");
        select(&mut b, 2, Some(1), 15);
        assert_eq!(b.navigation_status(1, None), "finished");
        assert_eq!(b.navigation_status(1, Some(2)), "finished");
        assert_eq!(b.navigation_status(2, None), "processing");
        let before = b.navigation.clone();
        t.select(&mut b, None, None, true, 16).unwrap();b.track_navigation(16);
        assert_eq!(b.navigation, before, "overview must not process unseen sections");
        // Simulate loss of narrative/raw history: reconstruct only the retained binding.
        let mut restored:WorkflowBinding=serde_json::from_slice(&serde_json::to_vec(&b).unwrap()).unwrap();
        assert_eq!(t.view(&restored,&s,true).unwrap(), t.view(&b,&s,true).unwrap());
        assert_eq!(t.view(&restored,&s,false).unwrap()["completed"], 0);
        select(&mut restored, 1, Some(1), 17);
        let visit=restored.navigation.iter().find(|v| v.stage==1 && v.step==Some(1)).unwrap();
        assert_eq!(visit.visits,2);assert_eq!(visit.selected_turn,Some(17));
        assert_eq!(visit.processed_turn,Some(14));
        assert_eq!(restored.navigation_status(1, Some(1)), "finished_reviewing");
        assert_eq!(restored.navigation_status(2, Some(1)), "processed", "going backward must not finish work");
        assert_eq!(t.view(&restored,&s,false).unwrap()["finished_steps"],2);
        let before_review = restored.navigation.clone();
        select(&mut restored, 1, Some(1), 18);
        assert_eq!(restored.navigation, before_review, "repeated review does not advance");
        assert_eq!(s.items[1].status,ChecklistStatus::Pending);
        assert_eq!(t.view(&restored,&s,false).unwrap()["completed"],0);
        let mut skipped=t.bind(&[2,3,4],10).unwrap();
        select(&mut skipped,1,Some(1),11);select(&mut skipped,2,None,12);
        assert_eq!(skipped.navigation_status(1,Some(2)),"pending","skipped steps stay unvisited");
        assert_eq!(skipped.navigation_status(2,Some(1)),"pending","stage selection does not select every step");
        let mut old=serde_json::to_value(t.bind(&[2,3,4],10).unwrap()).unwrap();
        assert!(old.get("navigation").is_none());
        old["updated_turn"]=Value::Null;
        let legacy:WorkflowBinding=serde_json::from_value(old).unwrap();
        assert!(legacy.navigation.is_empty());
    }

    #[test]
    fn cross_step_outcomes_task_item_and_invalid_sections_are_rejected() {
        let t = template();
        let mut b = t.bind(&[2, 3, 4], 10).unwrap();
        assert!(t.target_ids(&b, Some(1), Some(1), &[1]).is_err());
        assert!(t.target_ids(&b, Some(1), Some(1), &[4]).is_err());
        assert!(t.target_ids(&b, Some(1), None, &[2, 2]).is_err());
        assert!(t.select(&mut b, Some(0), None, false, 11).is_err());
        assert!(t.select(&mut b, Some(1), Some(3), false, 11).is_err());
        assert!(t.bind(&[2, 2, 4], 10).is_err());
    }
    #[test]
    fn unknown_outcome_feedback_gives_real_ids_and_id_free_recovery() {
        let t = template();
        let b = t.bind(&[2, 3, 4], 10).unwrap();
        let before = serde_json::to_value(&b).unwrap();
        let error = t.target_ids(&b, Some(1), Some(2), &[100, 101]).unwrap_err().to_string();
        assert!(error.contains("Received: [100, 101]; allowed: [3]"));
        assert!(error.contains("Omit ids"));
        assert!(!error.contains("overall task item"));
        assert_eq!(serde_json::to_value(&b).unwrap(), before);
        assert_eq!(t.target_ids(&b, Some(1), Some(2), &[]).unwrap(), vec![3]);
    }
    #[test]
    fn malformed_templates_are_rejected_without_progress_gates() {
        let mut t = template();
        t.stages[0].steps[0].checklist.clear();
        assert!(t.validate().is_err());
        t = template();
        t.stages[0].steps[0].instructions = "x".repeat(4097);
        assert!(t.validate().is_err());
        t = template();
        t.stages[0].steps[0].resources = vec!["../secret".into()];
        assert!(t.validate().is_err());
        assert!(template().validate().is_ok());
    }
    #[test]
    fn authored_versions_are_immutable_idempotent_and_survive_reopen() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("catalog.json"),
            br#"{"version":1,"packages":[]}"#,
        )
        .unwrap();
        let c = SkillCatalog::open(root.path()).unwrap();
        let mut draft = SkillDraft {
            name: "source-audit".into(),
            version: "1".into(),
            purpose: "Audit source accurately".into(),
            workflow: template(),
        };
        let p = c.save_draft(&draft).unwrap();
        assert_eq!(p, c.save_draft(&draft).unwrap());
        assert_eq!(
            SkillCatalog::open(root.path())
                .unwrap()
                .library
                .packages
                .len(),
            1
        );
        draft.workflow.stages[0].steps[0].instructions = "different".into();
        assert!(c.save_draft(&draft).is_err());
        draft.version = "2".into();
        c.save_draft(&draft).unwrap();
        let c = SkillCatalog::open(root.path()).unwrap();
        assert_eq!(c.find("source-audit", None).unwrap().version, "2");
        assert_eq!(c.find("source-audit", Some("1")).unwrap(), &p);
        draft.version = "3".into();
        draft.name = "../escape".into();
        assert!(c.save_draft(&draft).is_err());
    }
    #[test]
    fn old_package_hashes_and_active_records_remain_compatible() {
        let old = json!({"name":"debugging","version":"1","description":"Inspect failures","directory":"debugging","instructions_sha256":Sha256Digest::hash(b"x"),"resources":[],"checklist":[],"tool_routes":[],"source":"test","license":"test"});
        let p: SkillPackage = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(&p).unwrap(), old);
        let old_active = json!({"package":p,"package_sha256":p.digest().unwrap(),"instructions_bytes":1,"loaded_at_ms":1});
        let a: ActiveSkill = serde_json::from_value(old_active.clone()).unwrap();
        assert_eq!(serde_json::to_value(a).unwrap(), old_active);
    }
}

mod navigation;
pub use navigation::NavigationVisit;
