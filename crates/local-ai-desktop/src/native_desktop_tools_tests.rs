use super::*;
use std::io::Write;

pub(crate) fn accepted() -> NativeRuntimeManifest {
    let path = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST")
            .expect("exact retained full-platform manifest"),
    );
    let expected: Sha256Digest = std::env::var("LOCAL_AI_NATIVE_RUNTIME_MANIFEST_SHA256")
        .expect("exact retained manifest SHA")
        .parse()
        .unwrap();
    let bytes = read(&path, false).unwrap();
    assert_eq!(Sha256Digest::hash(&bytes), expected);
    serde_json::from_slice(&bytes).unwrap()
}
pub(crate) fn write(path: &Path, bytes: &[u8]) -> NativeSupportingEvidence {
    let mut file = private_fs::create_file(path, false).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    drop(file);
    NativeSupportingEvidence {
        path: path.to_path_buf(),
        sha256: Sha256Digest::hash(bytes),
    }
}
struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    directory: PathBuf,
    evidence: EvidenceStore,
    template: NativeRuntimeManifest,
    base: NativeSupportingEvidence,
    obsolete: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("platform");
        private_fs::create_directory(&root).unwrap();
        let root = Root::open(&root).unwrap().path().to_path_buf();
        let directory = root.join("native-desktop-tools");
        private_fs::create_directory(&directory).unwrap();
        let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
        let template = accepted();
        // Retain actual accepted component evidence, never invent qualification.
        NativeRuntimeManifest::retain_verified_bytes(
            &serde_json::to_vec(&template).unwrap(),
            &evidence,
        )
        .unwrap();
        let obsolete = root.join("obsolete.txt");
        let proof = write(&obsolete, b"old common source");
        let mut original = template.clone();
        original.supporting_evidence.push(proof);
        let base = write(
            &root.join("saved-runtime.json"),
            &serde_json::to_vec(&original).unwrap(),
        );
        Self {
            _temp: temp,
            root,
            directory,
            evidence,
            template,
            base,
            obsolete,
        }
    }
    fn pointer(&self, template: &NativeRuntimeManifest) {
        let bytes = serde_json::to_vec(template).unwrap();
        let root = Root::open(&self.directory).unwrap();
        let pin = publish(&root, "fixture-template", &bytes).unwrap();
        let revision = DesktopToolRevision {
            version: 1,
            execution_host_id: template.execution_host_id.clone(),
            execution_os: template.execution_os.clone(),
            template: pin,
        };
        crate::private_state::atomic_pointer(
            &root,
            "current.json",
            &serde_json::to_vec(&revision).unwrap(),
        )
        .unwrap();
    }
    fn resolve(&self) -> io::Result<EffectiveRuntime> {
        resolve(
            &self.root,
            &self.template.execution_host_id,
            &self.base,
            &self.evidence,
        )
    }
}
#[test]
fn absent_revision_freezes_support_and_present_revision_supersedes_only_common_support() {
    let fixture = Fixture::new();
    let old = fixture.resolve().unwrap();
    assert_eq!(old.runtime.evidence_sha256, fixture.base.sha256);
    let frozen_base=old.materialize(&fixture.root,&fixture.evidence).unwrap();
    assert_ne!(frozen_base.sha256,fixture.base.sha256,"Publication freezes supporting locators without changing tools/model behavior");
    std::fs::remove_file(&fixture.obsolete).unwrap();
    assert!(fixture.resolve().is_ok(),"Historical source is available in immutable evidence, not required in mutable checkout");
    let fresh=EvidenceStore::open(fixture.root.join("fresh-chat-evidence")).unwrap();
    NativeRuntimeManifest::load(&frozen_base.path,&fresh).unwrap();
    fixture.pointer(&fixture.template);
    let new = fixture.resolve().unwrap();
    assert_eq!(
        serde_json::to_value(&new.runtime.manifest().tools).unwrap(),
        serde_json::to_value(&fixture.template.tools).unwrap()
    );
    assert!(!fixture.directory.join("runtime.json").exists());
    let pin = new.materialize(&fixture.root, &fixture.evidence).unwrap();
    NativeRuntimeManifest::load(&pin.path, &fixture.evidence).unwrap();
    // Old source/test snapshots remain valid without the development checkout;
    // actual executable/model/template inputs still have their own live pins.
    assert!(
        frozen(
            &fixture.template.execution_host_id,
            &fixture.base,
            &fixture.evidence
        )
        .is_ok()
    );
    assert_eq!(
        frozen(&fixture.template.execution_host_id, &pin, &fixture.evidence)
            .unwrap()
            .materialize(&fixture.root, &fixture.evidence)
            .unwrap()
            .sha256,
        pin.sha256
    );
}
#[test]
fn two_saved_profiles_keep_exact_model_behavior_schema_and_research_configuration() {
    let fixture = Fixture::new();
    fixture.pointer(&fixture.template);
    let bytes = pinned(&fixture.base).unwrap();
    let original: NativeRuntimeManifest = serde_json::from_slice(&bytes).unwrap();
    for suffix in ["A", "B"] {
        let mut saved = original.clone();
        saved.selected_profile.id = format!("saved-model-{suffix}");
        saved.behavior_profile.id = format!("behavior-{suffix}");
        saved.research.model_identity.model = format!("profile-{suffix}");
        saved.tools.schema_limits.max_argument_bytes = if suffix == "A" { 65536 } else { 131072 };
        let pin = write(
            &fixture.root.join(format!("profile-{suffix}.json")),
            &serde_json::to_vec(&saved).unwrap(),
        );
        let effective = resolve(
            &fixture.root,
            &saved.execution_host_id,
            &pin,
            &fixture.evidence,
        )
        .unwrap();
        let selected = effective.runtime.manifest();
        assert_eq!(selected.selected_profile, saved.selected_profile);
        assert_eq!(selected.behavior_profile, saved.behavior_profile);
        assert_eq!(
            serde_json::to_value(&selected.schema_mode).unwrap(),
            serde_json::to_value(&saved.schema_mode).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&selected.research.model_identity).unwrap(),
            serde_json::to_value(&saved.research.model_identity).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&selected.research.model_config).unwrap(),
            serde_json::to_value(&saved.research.model_config).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&selected.tools.schema_limits).unwrap(),
            serde_json::to_value(&saved.tools.schema_limits).unwrap()
        );
        assert_eq!(pinned(&pin).unwrap(), serde_json::to_vec(&saved).unwrap());
    }
}
#[test]
fn next_revision_changes_next_preparation_only_and_unchanged_revision_reuses_exact_bytes() {
    let fixture = Fixture::new();
    let common = fixture.root.join("new-common.txt");
    let proof = write(&common, b"revision one");
    let mut first = fixture.template.clone();
    first.supporting_evidence.push(proof);
    fixture.pointer(&first);
    let sampled = fixture.resolve().unwrap();
    let first_pin = fixture
        .resolve()
        .unwrap()
        .materialize(&fixture.root, &fixture.evidence)
        .unwrap();
    let again = fixture
        .resolve()
        .unwrap()
        .materialize(&fixture.root, &fixture.evidence)
        .unwrap();
    assert_eq!(first_pin.sha256, again.sha256);
    assert_eq!(first_pin.path, again.path);
    std::fs::write(&common, b"revision two").unwrap();
    let mut second = first.clone();
    second.tools.maximum_file_bytes += 1;
    second.supporting_evidence.last_mut().unwrap().sha256 = Sha256Digest::hash(b"revision two");
    fixture.pointer(&second);
    let retained_sample = sampled
        .materialize(&fixture.root, &fixture.evidence)
        .unwrap();
    assert_eq!(retained_sample.sha256, first_pin.sha256);
    let next = fixture
        .resolve()
        .unwrap()
        .materialize(&fixture.root, &fixture.evidence)
        .unwrap();
    assert_ne!(next.sha256, first_pin.sha256);
    NativeRuntimeManifest::load(&first_pin.path, &fixture.evidence).unwrap();
    NativeRuntimeManifest::load(&next.path, &fixture.evidence).unwrap();
}
#[test]
fn foreign_host_os_bad_artifacts_and_preserved_profile_tampering_fail_closed() {
    let fixture = Fixture::new();
    let mut template = fixture.template.clone();
    template.execution_host_id = "foreign-host".into();
    fixture.pointer(&template);
    assert!(fixture.resolve().is_err());
    template = fixture.template.clone();
    template.execution_os = "foreign-os".into();
    fixture.pointer(&template);
    assert!(fixture.resolve().is_err());
    fixture.pointer(&fixture.template);
    let pointer = fixture.directory.join("current.json");
    let mut revision: DesktopToolRevision =
        serde_json::from_slice(&read(&pointer, true).unwrap()).unwrap();
    revision.template.sha256 = Sha256Digest::hash(b"wrong");
    crate::private_state::atomic_pointer(
        &Root::open(&fixture.directory).unwrap(),
        "current.json",
        &serde_json::to_vec(&revision).unwrap(),
    )
    .unwrap();
    assert!(fixture.resolve().is_err());
    let mut changed = fixture.template.clone();
    changed.supporting_evidence.push(NativeSupportingEvidence {
        path: fixture.obsolete.clone(),
        sha256: Sha256Digest::hash(b"wrong support"),
    });
    fixture.pointer(&changed);
    assert!(fixture.resolve().is_err());
    // Even an old common-source replacement cannot authorize a changed model pin.
    let mut saved: NativeRuntimeManifest =
        serde_json::from_slice(&pinned(&fixture.base).unwrap()).unwrap();
    saved.selected_profile.manifest_sha256 = Sha256Digest::hash(b"wrong model");
    let pin = write(
        &fixture.root.join("bad-model.json"),
        &serde_json::to_vec(&saved).unwrap(),
    );
    fixture.pointer(&fixture.template);
    assert!(
        resolve(
            &fixture.root,
            &saved.execution_host_id,
            &pin,
            &fixture.evidence
        )
        .is_err()
    );
}
#[test]
fn private_pointer_hardlinks_and_reparse_directory_are_not_legacy_absence() {
    let fixture = Fixture::new();
    fixture.pointer(&fixture.template);
    let current = fixture.directory.join("current.json");
    std::fs::hard_link(&current, fixture.root.join("hardlink.json")).unwrap();
    assert!(fixture.resolve().is_err());
    let temp = tempfile::tempdir().unwrap();
    let platform = temp.path().join("platform");
    private_fs::create_directory(&platform).unwrap();
    let target = temp.path().join("target");
    private_fs::create_directory(&target).unwrap();
    let junction = platform.join("native-desktop-tools");
    let result = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()
        .unwrap();
    assert!(result.status.success(), "junction fixture creation failed");
    assert!(
        resolve(
            &platform,
            &fixture.template.execution_host_id,
            &fixture.base,
            &fixture.evidence
        )
        .is_err()
    );
    std::fs::remove_dir(&junction).unwrap();
}
