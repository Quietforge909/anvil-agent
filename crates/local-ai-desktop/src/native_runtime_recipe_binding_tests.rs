use super::tests::recipe;
use super::*;
use crate::native_chat_startup::runtime_recipe_bindings::{
    BindingScope, BindingStore, verify_derived,
};
fn write_pin(path: &Path, bytes: &[u8]) -> NativeSupportingEvidence {
    let mut file = local_ai_host::private_fs::create_file(path, false).unwrap();
    std::io::Write::write_all(&mut file, bytes).unwrap();
    file.sync_all().unwrap();
    drop(file);
    NativeSupportingEvidence {
        path: path.canonicalize().unwrap(),
        sha256: Sha256Digest::hash(bytes),
    }
}

fn private_recipe(
    root: &Path,
    original: &NativeInferenceRecipe,
    generation: &str,
) -> (NativeInferenceRecipe, NativeSupportingEvidence) {
    let mut selected: NativeInferenceRecipe =
        serde_json::from_value(serde_json::to_value(original).unwrap()).unwrap();
    selected.attachment.runtime_generation = generation.into();
    selected.attachment.inference_host_process_id = Some(12345); // Typed fixture; no process claimed or started.
    selected.readiness_source = write_pin(
        &root.join(format!("{generation}-ready.json")),
        br#"{"fixture_readiness_only":true}"#,
    );
    selected.runtime_source = write_pin(
        &root.join(format!("{generation}-runtime.json")),
        br#"{"fixture_runtime_only":true}"#,
    );
    selected.attachment.readiness_evidence_sha256 = selected.readiness_source.sha256;
    selected.attachment.runtime_evidence_sha256 = selected.runtime_source.sha256;
    let pin = write_pin(
        &root.join(format!("{generation}-recipe.json")),
        &serde_json::to_vec_pretty(&selected).unwrap(),
    );
    (selected, pin)
}

#[test]
fn runtime_recipe_binding_retains_exact_generation_and_rollback_cannot_remove_its_successor() {
    let temp = tempfile::tempdir().unwrap();
    local_ai_host::private_fs::restrict(temp.path()).unwrap();
    let root = temp.path().canonicalize().unwrap();
    let original = recipe(&root);
    let original_pin = write_pin(
        &root.join("original.json"),
        &serde_json::to_vec(&original).unwrap(),
    );
    let scope = BindingScope {
        host_id: "H1".into(),
        agent_id: "D1".into(),
        agent_sha256: Sha256Digest::hash(b"accepted-agent-selection"),
        original: original_pin,
    };
    let bindings = root.join("bindings");
    let evidence = root.join("binding-evidence");
    let store = BindingStore::new(bindings.clone(), evidence.clone());
    assert!(store.effective(&scope).unwrap().is_none());
    assert!(!bindings.exists());
    assert!(
        !evidence.exists(),
        "Read-only observation must not create evidence or pointer stores"
    );
    let (selected, pin) = private_recipe(&root, &original, "generation-2");
    store.install(&scope, &pin).unwrap();
    let first_path=std::fs::read_dir(&bindings).unwrap().map(|e|e.unwrap().path()).find(|p|p.extension().is_some_and(|e|e=="json")).unwrap();
    let first = std::fs::read(&first_path).unwrap();
    store.install(&scope, &pin).unwrap();
    assert_eq!(first, std::fs::read(&first_path).unwrap());
    let reopened = BindingStore::new(bindings.clone(), evidence.clone());
    assert_eq!(
        reopened.effective(&scope).unwrap().unwrap().sha256,
        pin.sha256
    );
    let (_, successor) = private_recipe(&root, &original, "generation-3");
    assert!(reopened.install(&scope, &successor).is_err());
    assert!(!reopened.remove_if_current(&scope, &successor).unwrap());
    assert!(reopened.remove_if_current(&scope, &pin).unwrap());
    assert!(reopened.effective(&scope).unwrap().is_none());
    EvidenceStore::open(&evidence)
        .unwrap()
        .verify(Sha256Digest::hash(&first))
        .unwrap();
    reopened.install(&scope, &successor).unwrap();
    assert!(!reopened.remove_if_current(&scope, &pin).unwrap());
    assert_eq!(
        reopened.effective(&scope).unwrap().unwrap().sha256,
        successor.sha256
    );
    let mut changed = scope.clone();
    changed.agent_sha256 = Sha256Digest::hash(b"another-retained-agent");
    assert!(reopened.effective(&changed).unwrap().is_none());
    assert!(reopened.remove_if_current(&scope, &successor).unwrap());
    assert!(
        reopened.effective(&changed).unwrap().is_none(),
        "An explicitly cleared previous profile must not block its accepted successor"
    );
    reopened.install(&changed, &successor).unwrap();
    assert!(
        reopened.effective(&scope).unwrap().is_none(),
        "The retired source selection cannot borrow a different scope's process binding"
    );
    std::fs::write(
        &selected.readiness_source.path,
        b"changed retained observation",
    )
    .unwrap();
    assert!(verify_derived(&scope.original, &pin).is_err());
}

#[test]
fn runtime_recipe_binding_rejects_cache_context_quantization_and_adapter_drift_without_pointer_effects()
 {
    let temp = tempfile::tempdir().unwrap();
    local_ai_host::private_fs::restrict(temp.path()).unwrap();
    let root = temp.path().canonicalize().unwrap();
    let original = recipe(&root);
    let original_pin = write_pin(
        &root.join("original.json"),
        &serde_json::to_vec(&original).unwrap(),
    );
    let (selected, allowed) = private_recipe(&root, &original, "generation-2");
    verify_derived(&original_pin, &allowed).unwrap();
    let original_json = serde_json::to_value(&selected).unwrap();
    let mut variants = Vec::<NativeInferenceRecipe>::new();
    let mut changed: NativeInferenceRecipe = serde_json::from_value(original_json.clone()).unwrap();
    changed.profile.context_size += 1;
    changed.attachment.context_size += 1;
    variants.push(changed);
    let mut changed: NativeInferenceRecipe = serde_json::from_value(original_json.clone()).unwrap();
    changed.profile.identity.quantization = "changed-quantization".into();
    variants.push(changed);
    let mut changed: NativeInferenceRecipe = serde_json::from_value(original_json.clone()).unwrap();
    changed.adapter.exact_token_cache_enabled = !changed.adapter.exact_token_cache_enabled;
    variants.push(changed);
    let mut changed: NativeInferenceRecipe = serde_json::from_value(original_json.clone()).unwrap();
    changed.adapter.llama_cpp_slot = Some(99);
    variants.push(changed);
    let mut changed: NativeInferenceRecipe = serde_json::from_value(original_json.clone()).unwrap();
    changed.attachment.system_fingerprint = "another-fingerprint".into();
    variants.push(changed);
    let mut changed: NativeInferenceRecipe = serde_json::from_value(original_json).unwrap();
    changed.attachment.readiness_evidence_sha256 =
        Sha256Digest::hash(b"not-the-observed-readiness");
    variants.push(changed);
    let scope = BindingScope {
        host_id: "H1".into(),
        agent_id: "D1".into(),
        agent_sha256: Sha256Digest::hash(b"accepted"),
        original: original_pin,
    };
    let path = root.join("uncreated-bindings");
    let store = BindingStore::new(path.clone(), root.join("uncreated-evidence"));
    for (index, variant) in variants.iter().enumerate() {
        let pin = write_pin(
            &root.join(format!("invalid-{index}.json")),
            &serde_json::to_vec(variant).unwrap(),
        );
        assert!(store.install(&scope, &pin).is_err(), "variant {index}");
    }
    assert!(
        !path.exists(),
        "Rejected profile changes create no runtime binding pointer"
    );
}

#[test]
fn runtime_binding_scopes_coexist_with_read_only_legacy_fallback_and_independent_cas() {
    let temp=tempfile::tempdir().unwrap();local_ai_host::private_fs::restrict(temp.path()).unwrap();let root=temp.path().canonicalize().unwrap();
    let original=recipe(&root);let original_pin=write_pin(&root.join("legacy-original.json"),&serde_json::to_vec(&original).unwrap());
    let old=BindingScope{host_id:"H1".into(),agent_id:"D1".into(),agent_sha256:Sha256Digest::hash(b"old bootstrap"),original:original_pin};
    let store=BindingStore::new(root.join("bindings"),root.join("evidence"));let(_,old_derived)=private_recipe(&root,&original,"legacy-generation");store.install(&old,&old_derived).unwrap();
    let old_path=std::fs::read_dir(root.join("bindings")).unwrap().map(|e|e.unwrap().path()).find(|p|p.extension().is_some_and(|e|e=="json")).unwrap();
    let legacy=root.join("bindings/D1.json");std::fs::rename(old_path,&legacy).unwrap();let legacy_bytes=std::fs::read(&legacy).unwrap();
    assert_eq!(store.effective(&old).unwrap().unwrap().sha256,old_derived.sha256);
    let mut next_recipe:NativeInferenceRecipe=serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();next_recipe.profile.context_size+=1024;next_recipe.attachment.context_size+=1024;
    let next=BindingScope{host_id:"H1".into(),agent_id:"D1".into(),agent_sha256:Sha256Digest::hash(b"genuinely separate accepted profile metadata fixture"),original:write_pin(&root.join("next-original.json"),&serde_json::to_vec(&next_recipe).unwrap())};
    let(_,next_derived)=private_recipe(&root,&next_recipe,"registered-generation");assert!(store.effective(&next).unwrap().is_none());store.install(&next,&next_derived).unwrap();
    assert_eq!(std::fs::read(&legacy).unwrap(),legacy_bytes);assert_eq!(store.effective(&old).unwrap().unwrap().sha256,old_derived.sha256);assert_eq!(store.effective(&next).unwrap().unwrap().sha256,next_derived.sha256);
    assert!(!store.remove_if_current(&old,&next_derived).unwrap());assert!(store.remove_if_current(&old,&old_derived).unwrap());assert!(store.effective(&old).unwrap().is_none());assert_eq!(std::fs::read(&legacy).unwrap(),legacy_bytes);
    assert_eq!(store.effective(&next).unwrap().unwrap().sha256,next_derived.sha256);let reopened=BindingStore::new(root.join("bindings"),root.join("evidence"));assert!(reopened.effective(&old).unwrap().is_none());assert!(reopened.effective(&next).unwrap().is_some());
}
