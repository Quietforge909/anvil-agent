//! Chat-local skill authoring and exact-revision owner publication.
use super::workflow::{SkillDraft, WorkflowStage, WorkflowStep, WorkflowTemplate};
use super::{
    MANIFEST_LIMIT, SkillCatalog, SkillError, SkillLibrary, SkillPackage, TEXT_LIMIT, read_relative,
};
use local_ai_core::Sha256Digest;
#[cfg(unix)]
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
#[cfg(unix)]
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

mod qualification;
pub mod revision_references;

pub const DRAFTS_ENV: &str = "LOCAL_AI_DESKTOP_SKILL_DRAFTS";
pub const PUBLISHED_ENV: &str = "LOCAL_AI_DESKTOP_PUBLISHED_SKILLS";

pub fn enabled() -> bool {
    crate::skill_runtime_binding::drafts().is_some()
}

fn invalid(message: impl Into<String>) -> SkillError {
    SkillError::Invalid(message.into())
}

fn valid_name(name: &str) -> bool {
    name.len() <= 64
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn ensure_directory(path: &Path) -> Result<(), SkillError> {
    match local_ai_host::private_fs::create_directory(path) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == ErrorKind::AlreadyExists && fs::symlink_metadata(path)?.is_dir() =>
        {
            #[cfg(windows)]
            local_ai_host::filesystem::Root::open(path)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn write_record<T: Serialize>(path: &Path, data: &T) -> Result<(), SkillError> {
    let directory = path.parent().ok_or(SkillError::Integrity)?;
    #[cfg(unix)]
    {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&serde_json::to_vec_pretty(data)?)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    local_ai_host::private_fs::sync_directory(directory)?;
    }
    #[cfg(windows)]
    {
        let root = local_ai_host::filesystem::Root::open(directory)?;
        crate::private_state::atomic_pointer(&root, path.file_name().and_then(|n|n.to_str()).ok_or(SkillError::Integrity)?, &serde_json::to_vec_pretty(data)?)?;
    }
    Ok(())
}

pub fn write_catalog(root: &Path, draft: &SkillDraft) -> Result<SkillPackage, SkillError> {
    ensure_directory(root)?;
    let manifest = root.join("catalog.json");
    if !manifest.exists() {
        #[cfg(unix)]
        {
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        serde_json::to_writer(
            &mut file,
            &SkillLibrary {
                version: 1,
                packages: vec![],
            },
        )?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(manifest) {
            Ok(_) => (),
            Err(error) if error.error.kind() == ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.error.into()),
        }        }
        #[cfg(windows)]
        {
            let root_handle = local_ai_host::filesystem::Root::open(root)?;
            match crate::private_state::atomic_new(&root_handle, "catalog.json", &serde_json::to_vec(&SkillLibrary {version:1,packages:vec![]})?) {
                Ok(()) => (),
                Err(error) if error.kind()==ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
    SkillCatalog::open(root)?.save_draft(draft)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    name: String,
    original: String,
    text: String,
    review: Option<Sha256Digest>,
    published: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baseline: Option<Baseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    qualified: Option<Qualification>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Baseline {
    version: String,
    sha256: Sha256Digest,
    candidate_version: String,
}

#[derive(Serialize, Deserialize)]
struct Qualification {
    revision: Sha256Digest,
    comparison_sha256: Sha256Digest,
}

impl Draft {
    fn revision(&self) -> Sha256Digest {
        Sha256Digest::hash(self.text.as_bytes())
    }

    fn validate(&self) -> Result<SkillDraft, SkillError> {
        let draft: SkillDraft = serde_json::from_str(&self.text)?;
        if draft.name != self.name {
            return Err(invalid(
                "Keep the original draft name when updating its contents.",
            ));
        }
        if let Some(baseline) = &self.baseline
            && draft.version != baseline.candidate_version
        {
            return Err(invalid(
                "Keep the candidate version assigned when the skill was forked.",
            ));
        }
        draft.validated_package()?;
        Ok(draft)
    }

    fn check_revision(&self, revision: Sha256Digest) -> Result<(), SkillError> {
        if self.revision() != revision {
            return Err(invalid(
                "The draft changed. Read its current lines and revision before retrying.",
            ));
        }
        Ok(())
    }

    fn summary(&self) -> Value {
        let status = if self.published.is_some() {
            "published"
        } else if self.review.is_some() {
            "review"
        } else {
            "editing"
        };
        json!({"name": self.name, "revision": self.revision(), "state": status,
               "line_count": self.text.lines().count(), "baseline": self.baseline,
               "qualified": self.qualified})
    }
}

pub struct DraftStore<'a> {
    root: &'a Path,
}

impl<'a> DraftStore<'a> {
    pub fn new(root: &'a Path) -> Self {
        Self { root }
    }

    pub fn test_catalog(&self) -> PathBuf {
        self.root.join("chat-skills")
    }

    pub fn save_local(&self, draft: &SkillDraft) -> Result<SkillPackage, SkillError> {
        let _lock = self.lock()?;
        write_catalog(&self.test_catalog(), draft)
    }

    fn path(&self, name: &str) -> Result<PathBuf, SkillError> {
        if !valid_name(name) {
            return Err(invalid(
                "Use a skill name such as daily-research with lowercase words separated by dashes.",
            ));
        }
        Ok(self.root.join(format!("{name}.json")))
    }

    #[cfg(unix)]
    fn lock(&self) -> Result<File, SkillError> {
        ensure_directory(self.root)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
            .open(self.root.join(".lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    #[cfg(windows)]
    fn lock(&self) -> Result<crate::private_state::OwnedLock, SkillError> {
        ensure_directory(self.root)?;
        Ok(crate::private_state::owned_lock(local_ai_host::filesystem::Root::open(self.root)?, ".lock")?)
    }

    fn load(&self, name: &str) -> Result<Draft, SkillError> {
        self.path(name)?;
        let draft: Draft = serde_json::from_slice(&read_relative(
            self.root,
            &format!("{name}.json"),
            MANIFEST_LIMIT,
        )?)?;
        if draft.name != name {
            return Err(SkillError::Integrity);
        }
        Ok(draft)
    }

    pub fn create(
        &self,
        catalog: &SkillCatalog,
        name: String,
        purpose: String,
        template: Option<&str>,
    ) -> Result<Value, SkillError> {
        let path = self.path(&name)?;
        let mut workflow = if let Some(template) = template {
            let package = catalog.find(template, None)?;
            match &package.workflow {
                Some(workflow) => workflow.clone(),
                None => {
                    let body = catalog.bytes(
                        package,
                        "SKILL.md",
                        package.instructions_sha256,
                        TEXT_LIMIT,
                    )?;
                    let body = String::from_utf8(body).map_err(|_| SkillError::Integrity)?;
                    starter(&purpose, body)
                }
            }
        } else {
            starter(
                &purpose,
                "Describe the repeatable actions, the tools to use, and how to check the result."
                    .into(),
            )
        };
        // The builder creates procedures. Installed resources stay owned by their original package.
        for step in workflow
            .stages
            .iter_mut()
            .flat_map(|stage| &mut stage.steps)
        {
            step.resources.clear();
        }
        let draft = SkillDraft {
            name: name.clone(),
            version: "1".into(),
            purpose,
            workflow,
        };
        draft.validated_package()?;
        let original = serde_json::to_string_pretty(&draft)?;
        if original.len() as u64 > TEXT_LIMIT {
            return Err(invalid("The draft is too large."));
        }
        let _lock = self.lock()?;
        if path.exists() {
            let existing = self.load(&name)?;
            if existing.original == original {
                return Ok(existing.summary());
            }
            return Err(invalid(
                "A draft with that name already exists in this chat.",
            ));
        }
        let record = Draft {
            name,
            text: original.clone(),
            original,
            review: None,
            published: None,
            baseline: None,
            qualified: None,
        };
        write_record(&path, &record)?;
        Ok(record.summary())
    }

    fn fork(&self, catalog: &SkillCatalog, name: &str, version: &str) -> Result<Value, SkillError> {
        let path = self.path(name)?;
        let _lock = self.lock()?;
        let package = catalog.find(name, Some(version))?;
        if catalog.find(name, None)? != package {
            return Err(invalid(
                "Fork the current installed default for a revision comparison.",
            ));
        }
        if package.source != "model-authored-workflow" {
            return Err(invalid(
                "Revisions currently support skills published from Skill Builder.",
            ));
        }
        let workflow = package.workflow.clone().ok_or(SkillError::Integrity)?;
        let candidate_version = match version.parse::<u32>().ok().and_then(|n| n.checked_add(1)) {
            Some(next) => next.to_string(),
            None => format!("{version}-next"),
        };
        let baseline = Baseline {
            version: version.into(),
            sha256: package.digest()?,
            candidate_version,
        };
        if path.try_exists()? {
            let existing = self.load(name)?;
            if existing.baseline.as_ref() == Some(&baseline) {
                return Ok(existing.summary());
            }
            return Err(invalid(
                "This chat already contains a draft with that name.",
            ));
        }
        let original_draft = SkillDraft {
            name: name.into(),
            version: version.into(),
            purpose: package.description.clone(),
            workflow,
        };
        if original_draft.validated_package()?.0 != *package {
            return Err(SkillError::Integrity);
        }
        if catalog
            .find(name, Some(&baseline.candidate_version))
            .is_ok()
        {
            return Err(invalid("The assigned candidate version already exists."));
        }
        let original = serde_json::to_string_pretty(&original_draft)?;
        let candidate = SkillDraft {
            version: baseline.candidate_version.clone(),
            ..original_draft
        };
        candidate.validated_package()?;
        let record = Draft {
            name: name.into(),
            text: serde_json::to_string_pretty(&candidate)?,
            original,
            review: None,
            published: None,
            baseline: Some(baseline),
            qualified: None,
        };
        if record.text.len() as u64 > TEXT_LIMIT {
            return Err(invalid(
                "The installed workflow is too large to revise here.",
            ));
        }
        write_record(&path, &record)?;
        Ok(record.summary())
    }

    pub fn read_lines(
        &self,
        name: &str,
        start: Option<usize>,
        end: Option<usize>,
    ) -> Result<Value, SkillError> {
        let draft = self.load(name)?;
        let lines: Vec<_> = draft.text.lines().collect();
        let start = start.unwrap_or(1);
        let end = end.unwrap_or_else(|| start.saturating_add(59).min(lines.len()));
        if start == 0 || end < start || end > lines.len() || end - start >= 100 {
            return Err(invalid(
                "Choose a 1-based range of up to 100 existing draft lines.",
            ));
        }
        let mut summary = draft.summary();
        summary["lines"] = json!(
            lines[start - 1..end]
                .iter()
                .enumerate()
                .map(|(index, text)| json!({"line": start + index, "text": text}))
                .collect::<Vec<_>>()
        );
        Ok(summary)
    }

    pub fn update(
        &self,
        name: &str,
        revision: Sha256Digest,
        start: usize,
        end: usize,
        replacement: &str,
    ) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let mut draft = self.load(name)?;
        draft.check_revision(revision)?;
        if draft.published.is_some() {
            return Err(invalid("This draft is already published."));
        }
        let mut lines: Vec<_> = draft.text.lines().collect();
        if start == 0 || end < start || end > lines.len() {
            return Err(invalid(
                "Choose an inclusive range of existing draft lines.",
            ));
        }
        lines.splice(start - 1..end, replacement.lines());
        let next = lines.join("\n");
        if next.is_empty() || next.len() as u64 > TEXT_LIMIT {
            return Err(invalid("Supply a nonempty draft within the text limit."));
        }
        if draft.text != next {
            draft.text = next;
            draft.review = None;
            draft.qualified = None;
            write_record(&self.path(name)?, &draft)?;
        }
        Ok(draft.summary())
    }

    pub fn test(&self, name: &str, revision: Sha256Digest) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let draft = self.load(name)?;
        draft.check_revision(revision)?;
        let mut candidate = draft.validate()?;
        candidate.version = format!("draft-{}", &revision.to_string()[..16]);
        let package = write_catalog(&self.test_catalog(), &candidate)?;
        Ok(
            json!({"name": package.name, "version": package.version, "revision": revision,
                  "instruction": "Load this exact name and version in this chat, then test it with the normal tools."}),
        )
    }

    pub fn request_review(&self, name: &str, revision: Sha256Digest) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let mut draft = self.load(name)?;
        draft.check_revision(revision)?;
        draft.validate()?;
        if draft.published.is_none() && draft.review != Some(revision) {
            draft.review = Some(revision);
            write_record(&self.path(name)?, &draft)?;
        }
        Ok(draft.summary())
    }

    fn publish(
        &self,
        catalog: &Path,
        base: &Path,
        name: &str,
        revision: Sha256Digest,
    ) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let mut draft = self.load(name)?;
        draft.check_revision(revision)?;
        if draft.review != Some(revision) {
            return Err(invalid(
                "Request review of this exact draft before publishing.",
            ));
        }
        let candidate = draft.validate()?;
        let expected = candidate.validated_package()?.0;
        let mut installed = SkillCatalog::open(base)?;
        installed.extend_from(catalog)?;
        if let Some(baseline) = &draft.baseline {
            if !draft
                .qualified
                .as_ref()
                .is_some_and(|result| result.revision == revision)
            {
                return Err(invalid(
                    "Complete a passing comparison for this exact revision first.",
                ));
            }
            let active = installed.find(name, None)?;
            if active.digest()? != baseline.sha256 && *active != expected {
                return Err(invalid(
                    "The installed default changed. Fork its current version in a new chat.",
                ));
            }
        } else if installed
            .find(name, None)
            .is_ok_and(|package| *package != expected)
        {
            return Err(invalid(
                "Choose a new skill name or fork the installed version.",
            ));
        }
        let package = write_catalog(catalog, &candidate)?;
        if draft.published != Some(revision) {
            draft.published = Some(revision);
            write_record(&self.path(name)?, &draft)?;
        }
        Ok(
            json!({"name": package.name, "version": package.version, "revision": revision, "state": "published"}),
        )
    }

    fn list(&self) -> Result<Value, SkillError> {
        let entries = match fs::read_dir(self.root) {
            Ok(entries) if !fs::symlink_metadata(self.root)?.is_symlink() => entries,
            Ok(_) => return Err(SkillError::Integrity),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(json!({"drafts": []})),
            Err(error) => return Err(error.into()),
        };
        let mut drafts = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(name) = name
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .filter(|name| valid_name(name))
            {
                drafts.push(self.load(name)?.summary());
            }
        }
        drafts.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(json!({"drafts": drafts}))
    }
}

fn starter(purpose: &str, instructions: String) -> WorkflowTemplate {
    WorkflowTemplate {
        use_when: purpose.into(),
        expected_result: purpose.into(),
        stages: vec![WorkflowStage {
            name: "Run and verify".into(),
            steps: vec![WorkflowStep {
                name: "Apply the procedure".into(),
                instructions,
                checklist: vec!["Verify the result against the task requirements.".into()],
                tools: vec![],
                resources: vec![],
            }],
        }],
    }
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerRequest {
    List,
    Fork {
        name: String,
        version: String,
    },
    FreezeComparison {
        name: String,
        revision: Sha256Digest,
        candidate_catalog: PathBuf,
    },
    FinishComparison {
        name: String,
        revision: Sha256Digest,
        candidate_catalog: PathBuf,
        evidence: PathBuf,
        report: qualification::RunReport,
    },
    Inspect {
        name: String,
    },
    Publish {
        name: String,
        revision: Sha256Digest,
    },
}

pub fn owner_request(
    root: &Path,
    published: &Path,
    base: &Path,
    request: OwnerRequest,
) -> Result<Value, SkillError> {
    let store = DraftStore::new(root);
    match request {
        OwnerRequest::List => store.list(),
        OwnerRequest::Fork { name, version } => {
            let mut catalog = SkillCatalog::open(base)?;
            catalog.extend_from(published)?;
            store.fork(&catalog, &name, &version)
        }
        OwnerRequest::FreezeComparison {
            name,
            revision,
            candidate_catalog,
        } => {
            let mut installed = SkillCatalog::open(base)?;
            installed.extend_from(published)?;
            store.freeze_comparison(&name, revision, &candidate_catalog, &installed)
        }
        OwnerRequest::FinishComparison {
            name,
            revision,
            candidate_catalog,
            evidence,
            report,
        } => store.finish_comparison(&name, revision, &candidate_catalog, &evidence, report),
        OwnerRequest::Inspect { name } => {
            let draft = store.load(&name)?;
            let mut review = draft.summary();
            review["text"] = json!(draft.text);
            review["original"] = json!(draft.original);
            Ok(review)
        }
        OwnerRequest::Publish { name, revision } => store.publish(published, base, &name, revision),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_versions_are_local_until_the_owner_publishes_the_reviewed_revision() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let shared = temp.path().join("shared");
        let scope = temp.path().join("first-chat");
        let other_scope = temp.path().join("second-chat");
        write_catalog(
            &base,
            &SkillDraft {
                name: "installed-template".into(),
                version: "1".into(),
                purpose: "Verify work".into(),
                workflow: starter("Verify work", "Inspect the result.".into()),
            },
        )
        .unwrap();
        let catalog = SkillCatalog::open(&base).unwrap();
        let store = DraftStore::new(&scope);
        let name = "daily-check";
        let created = store
            .create(
                &catalog,
                name.into(),
                "Review daily output".into(),
                Some("installed-template"),
            )
            .unwrap();
        let rev = |value: Value| {
            serde_json::from_value::<Sha256Digest>(value["revision"].clone()).unwrap()
        };
        let original = rev(created);
        let draft = store.read_lines(name, None, None).unwrap();
        let line = draft["lines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["text"].as_str().unwrap().contains("expected_result"))
            .unwrap()["line"]
            .as_u64()
            .unwrap() as usize;
        store.request_review(name, original).unwrap();
        let updated = rev(store
            .update(
                name,
                original,
                line,
                line,
                "    \"expected_result\": \"Verified daily output\",",
            )
            .unwrap());
        assert!(store.publish(&shared, &base, name, original).is_err());
        assert!(store.publish(&shared, &base, name, updated).is_err());
        assert!(store.update(name, original, line, line, "stale").is_err());
        assert_eq!(
            DraftStore::new(&other_scope).list().unwrap(),
            json!({"drafts": []})
        );
        let candidate = store.test(name, updated).unwrap();
        let version = candidate["version"].as_str().unwrap();
        let mut scoped = SkillCatalog::open(&base).unwrap();
        scoped.extend_from(&store.test_catalog()).unwrap();
        let package = scoped.find(name, Some(version)).unwrap();
        assert!(
            scoped
                .bytes(package, "SKILL.md", package.instructions_sha256, TEXT_LIMIT)
                .is_ok()
        );
        assert!(catalog.find(name, None).is_err());
        assert!(!shared.exists());
        store.request_review(name, updated).unwrap();
        assert_eq!(
            store.publish(&shared, &base, name, updated).unwrap()["version"],
            "1"
        );
        assert_eq!(
            store.publish(&shared, &base, name, updated).unwrap()["state"],
            "published"
        );
        let mut global = SkillCatalog::open(&base).unwrap();
        global.extend_from(&shared).unwrap();
        assert_eq!(global.find(name, None).unwrap().version, "1");
        assert!(global.find(name, Some(version)).is_err());
        scoped.extend_from(&shared).unwrap();
        assert_eq!(scoped.find(name, None).unwrap().version, "1");
        assert!(scoped.find(name, Some(version)).is_ok());
    }
}
