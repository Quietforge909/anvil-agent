//! Model-facing draft revision aliases; stored drafts and owner publication keep exact SHA256.
use super::{SkillError, ensure_directory, invalid, valid_name};
use local_ai_core::Sha256Digest;
use local_ai_store::short_references::References;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const NAMESPACE: &str = "skill-revisions:v1";

pub struct RevisionReferences {
    references: References,
    draft_root: PathBuf,
}

impl RevisionReferences {
    pub fn for_arguments(arguments: &Value) -> Result<Option<Self>, SkillError> {
        if !local_ai_store::short_references::enabled("skill-revisions")
            || !matches!(
                arguments["operation"].as_str(),
                Some("create" | "read_draft" | "update" | "test_draft" | "upload")
            )
        {
            return Ok(None);
        }
        let drafts = crate::skill_runtime_binding::drafts()
            .ok_or_else(|| invalid("Skill Builder is available in Desktop chats."))?;
        let owner = crate::skill_runtime_binding::alias_root().ok_or_else(|| {
            invalid("Short skill revision references require the owner memory root.")
        })?;
        Self::open(Path::new(&owner), Path::new(&drafts)).map(Some)
    }

    fn open(owner_root: &Path, draft_root: &Path) -> Result<Self, SkillError> {
        if !owner_root.is_absolute() || !draft_root.is_absolute() {
            return Err(invalid("Skill revision reference roots must be absolute."));
        }
        // Preflight the durable alias store before any draft mutation.
        std::fs::create_dir_all(owner_root)?;
        let references = References::open(&owner_root.canonicalize()?)
            .map_err(|error| invalid(error.to_string()))?;
        ensure_directory(draft_root)?;
        Ok(Self {
            references,
            draft_root: draft_root.canonicalize()?,
        })
    }

    fn issue(&self, name: &str, revision: Sha256Digest) -> Result<String, SkillError> {
        if !valid_name(name) {
            return Err(invalid("Invalid skill draft name."));
        }
        let identity = serde_json::to_string(&(&self.draft_root, name, revision))?;
        self.references
            .issue(NAMESPACE, "r", &identity)
            .map_err(|error| invalid(error.to_string()))
    }

    fn resolve(&self, name: &str, reference: &str) -> Result<Sha256Digest, SkillError> {
        // Old exact hashes remain accepted without consulting the alias table.
        if let Ok(revision) = reference.parse::<Sha256Digest>() {
            return Ok(revision);
        }
        let identity = self
            .references
            .resolve(NAMESPACE, reference)
            .map_err(|error| invalid(error.to_string()))?
            .ok_or_else(|| {
                invalid("Unknown skill revision reference. Read this chat's draft first.")
            })?;
        let (root, bound_name, revision): (PathBuf, String, Sha256Digest) =
            serde_json::from_str(&identity)?;
        if root != self.draft_root || bound_name != name {
            return Err(invalid(
                "This revision reference belongs to another skill or chat. Read this draft first.",
            ));
        }
        Ok(revision)
    }

    pub fn normalize(&self, arguments: &mut Value) -> Result<(), SkillError> {
        if matches!(
            arguments["operation"].as_str(),
            Some("update" | "test_draft" | "upload")
        ) && let (Some(name), Some(reference)) =
            (arguments["name"].as_str(), arguments["revision"].as_str())
        {
            arguments["revision"] = json!(self.resolve(name, reference)?);
        }
        Ok(())
    }

    pub fn present(&self, receipt: &mut Value) -> Result<(), SkillError> {
        let Some(name) = receipt["name"].as_str().map(str::to_owned) else {
            return Ok(());
        };
        for pointer in ["/revision", "/qualified/revision"] {
            if let Some(value) = receipt.pointer_mut(pointer) {
                let revision: Sha256Digest = serde_json::from_value(value.clone())?;
                *value = json!(self.issue(&name, revision)?);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DraftStore, SkillCatalog, SkillDraft, starter, write_catalog};
    use super::*;

    #[test]
    fn skill_revision_references_bind_exact_hash_skill_chat_and_survive_restart() {
        let temp = tempfile::tempdir().unwrap();
        let owner = temp.path().canonicalize().unwrap();
        let chat = owner.join("chat");
        let first = Sha256Digest::hash(b"first");
        let second = Sha256Digest::hash(b"second");
        let refs = RevisionReferences::open(&owner, &chat).unwrap();
        let r1 = refs.issue("daily-check", first).unwrap();
        let r2 = refs.issue("daily-check", second).unwrap();
        assert_eq!(r1, "r1");
        assert_eq!(r2, "r2");
        assert_eq!(refs.resolve("daily-check", &r1).unwrap(), first);
        for operation in ["update", "test_draft", "upload"] {
            let mut arguments = json!({"operation":operation,"name":"daily-check","revision":r1,
                "start_line":1,"end_line":2,"replacement":"unchanged"});
            let before = arguments.clone();
            refs.normalize(&mut arguments).unwrap();
            let mut expected = before;
            expected["revision"] = json!(first);
            assert_eq!(arguments, expected);
        }
        let mut summary = json!({"name":"daily-check","revision":second,
            "qualified":{"revision":first,"comparison_sha256":second},"state":"editing"});
        refs.present(&mut summary).unwrap();
        assert_eq!(summary["revision"], r2);
        assert_eq!(summary["qualified"]["revision"], r1);
        assert_eq!(summary["qualified"]["comparison_sha256"], json!(second));
        assert!(refs.resolve("other-skill", &r1).is_err());
        assert!(refs.resolve("daily-check", "r01").is_err());
        assert!(refs.resolve("daily-check", "rZZZZ").is_err());
        let foreign = RevisionReferences::open(&owner, &owner.join("other-chat")).unwrap();
        assert!(foreign.resolve("daily-check", &r1).is_err());
        assert_ne!(foreign.issue("daily-check", first).unwrap(), r1);
        drop(refs);
        let reopened = RevisionReferences::open(&owner, &chat).unwrap();
        assert_eq!(reopened.issue("daily-check", first).unwrap(), r1);
        assert_eq!(reopened.resolve("daily-check", &r1).unwrap(), first);
        assert_eq!(
            reopened.resolve("daily-check", &first.to_string()).unwrap(),
            first
        );
    }

    #[test]
    fn skill_revision_references_stale_update_and_review_keep_exact_immutable_hashes() {
        let temp = tempfile::tempdir().unwrap();
        let owner = temp.path().canonicalize().unwrap();
        let base = owner.join("base");
        write_catalog(
            &base,
            &SkillDraft {
                name: "installed-template".into(),
                version: "1".into(),
                purpose: "Verify work".into(),
                workflow: starter("Verify work", "Inspect results.".into()),
            },
        )
        .unwrap();
        let chat = owner.join("chat");
        let refs = RevisionReferences::open(&owner, &chat).unwrap();
        let store = DraftStore::new(&chat);
        let mut receipt = store
            .create(
                &SkillCatalog::open(&base).unwrap(),
                "daily-check".into(),
                "Review output".into(),
                None,
            )
            .unwrap();
        let original = store.load("daily-check").unwrap().revision();
        refs.present(&mut receipt).unwrap();
        let old_ref = receipt["revision"].as_str().unwrap().to_owned();
        let lines = store.read_lines("daily-check", None, None).unwrap();
        let line = lines["lines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["text"].as_str().unwrap().contains("expected_result"))
            .unwrap()["line"]
            .as_u64()
            .unwrap() as usize;
        let mut arguments = json!({"operation":"update","name":"daily-check","revision":old_ref,
            "start_line":line,"end_line":line,"replacement":"    \"expected_result\": \"Verified output\","});
        refs.normalize(&mut arguments).unwrap();
        assert_eq!(arguments["revision"], json!(original));
        let request: crate::cumulative_skills::SkillRequest =
            serde_json::from_value(arguments).unwrap();
        let crate::cumulative_skills::SkillRequest::Update {
            name,
            revision,
            start_line,
            end_line,
            replacement,
        } = request
        else {
            panic!("update");
        };
        let mut updated = store
            .update(&name, revision, start_line, end_line, &replacement)
            .unwrap();
        let current = store.load(&name).unwrap().revision();
        assert_ne!(current, original);
        refs.present(&mut updated).unwrap();
        assert_ne!(updated["revision"], receipt["revision"]);
        assert_eq!(refs.resolve(&name, &old_ref).unwrap(), original);
        let before = std::fs::read(store.path(&name).unwrap()).unwrap();
        assert!(
            store
                .update(
                    &name,
                    refs.resolve(&name, &old_ref).unwrap(),
                    line,
                    line,
                    "stale"
                )
                .is_err()
        );
        assert!(store.test(&name, original).is_err());
        assert!(store.request_review(&name, original).is_err());
        assert_eq!(std::fs::read(store.path(&name).unwrap()).unwrap(), before);
        let hash = refs
            .resolve(&name, updated["revision"].as_str().unwrap())
            .unwrap();
        store.request_review(&name, hash).unwrap();
        let stored = store.load(&name).unwrap();
        assert_eq!(stored.review, Some(current));
        assert_eq!(stored.revision(), current);
        assert!(stored.published.is_none());
        let persisted: Value =
            serde_json::from_slice(&std::fs::read(store.path(&name).unwrap()).unwrap()).unwrap();
        assert_eq!(persisted["review"], json!(current));
    }
}
