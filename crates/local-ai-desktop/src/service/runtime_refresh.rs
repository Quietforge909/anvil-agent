//! Trusted startup refresh of process evidence, independent of saved model selection.
//! Browser requests cannot provide this catalog or change accepted recipe settings.
use super::*;
use crate::{
    native_chat_coordinator::NativeChatCoordinator,
    native_runtime_profile::NativeSupportingEvidence,
};
use local_ai_core::Sha256Digest;
use std::collections::BTreeSet;

const MAXIMUM_CATALOG_BYTES: u64 = 1024 * 1024;
const JOURNAL: &str = "native-runtime-refresh.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousRefresh {
    version: u16,
    phase: String,
    catalog: NativeSupportingEvidence,
    execution_host_id: String,
    bindings: Vec<Refresh>,
    installed_entries: Vec<usize>,
    inference_started: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Refresh {
    agent_id: String,
    original_recipe_sha256: Sha256Digest,
    derived: NativeSupportingEvidence,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u16,
    execution_host_id: String,
    bindings: Vec<Refresh>,
}

fn read_catalog(pin: &NativeSupportingEvidence, host: &str) -> io::Result<Catalog> {
    if !local_ai_host::is_canonical_path(&pin.path)? || !private_fs::is_owner_private(&pin.path)? {
        return Err(invalid(
            "Runtime refresh catalog requires canonical private owner custody",
        ));
    }
    let root = Root::open(
        pin.path
            .parent()
            .ok_or_else(|| invalid("Missing refresh catalog parent"))?,
    )
    .map_err(io::Error::other)?;
    if !private_fs::is_owner_private(root.path())? {
        return Err(invalid("Runtime refresh catalog parent is not private"));
    }
    let name = pin
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Invalid refresh catalog name"))?;
    let (mut file, before) = root.open_read(name).map_err(io::Error::other)?;
    if before.links != 1 || before.size < 1 || before.size as u64 > MAXIMUM_CATALOG_BYTES {
        return Err(invalid(
            "Runtime refresh catalog exceeds its private bounded contract",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAXIMUM_CATALOG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM_CATALOG_BYTES
        || file_state(&file)? != before
        || Sha256Digest::hash(&bytes) != pin.sha256
    {
        return Err(invalid(
            "Runtime refresh catalog changed or differs from its exact pin",
        ));
    }
    let catalog: Catalog = serde_json::from_slice(&bytes)?;
    if catalog.version != 1
        || catalog.execution_host_id != host
        || catalog.bindings.is_empty()
        || catalog.bindings.len() > 256
    {
        return Err(invalid(
            "Runtime refresh catalog belongs to another host or version",
        ));
    }
    let mut unique = BTreeSet::new();
    for binding in &catalog.bindings {
        crate::owner_ui_registry::validate_agent_id(&binding.agent_id).map_err(io::Error::other)?;
        if !unique.insert((binding.agent_id.clone(), binding.original_recipe_sha256)) {
            return Err(invalid("Duplicate runtime refresh binding"));
        }
    }
    Ok(catalog)
}

fn preflight(coordinator: &NativeChatCoordinator, catalog: &Catalog) -> io::Result<()> {
    if !coordinator.active().is_empty() {
        return Err(invalid(
            "Apply startup runtime refresh before attaching active chat workers",
        ));
    }
    for binding in &catalog.bindings {
        coordinator.verify_runtime_recipe_binding(
            &binding.agent_id,
            binding.original_recipe_sha256,
            &binding.derived,
        )?;
    }
    Ok(())
}

/// A pending installation is recoverable only from its exact original catalog.
/// Do not discard an ambiguous earlier intent when another startup is selected.
fn retained_progress(
    root: &Root,
    pin: &NativeSupportingEvidence,
    catalog: &Catalog,
) -> io::Result<Vec<usize>> {
    let (mut file, before) = match root.open_read(JOURNAL) {
        Ok(value) => value,
        Err(local_ai_host::filesystem::OpenError::Io(error))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(io::Error::other(error)),
    };
    if before.links != 1
        || before.size < 1
        || before.size as u64 > MAXIMUM_CATALOG_BYTES * 2
        || !private_fs::is_owner_private(&root.path().join(JOURNAL))?
    {
        return Err(invalid(
            "Existing runtime refresh journal custody or bound changed",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAXIMUM_CATALOG_BYTES * 2 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM_CATALOG_BYTES * 2 || file_state(&file)? != before {
        return Err(invalid(
            "Existing runtime refresh journal changed while observed",
        ));
    }
    let previous: PreviousRefresh = serde_json::from_slice(&bytes)?;
    let installed = previous.installed_entries.len();
    if previous.version != 1
        || previous.execution_host_id != catalog.execution_host_id
        || previous.inference_started
        || previous.bindings.is_empty()
        || previous.bindings.len() > 256
        || installed > previous.bindings.len()
        || previous.installed_entries.iter().copied().ne(0..installed)
        || !matches!(
            previous.phase.as_str(),
            "prepared" | "installing" | "complete"
        )
        || previous.phase == "prepared" && installed != 0
        || previous.phase == "complete" && installed != previous.bindings.len()
    {
        return Err(invalid(
            "Existing runtime refresh journal identity or progress is invalid",
        ));
    }
    let same = previous.catalog.path == pin.path && previous.catalog.sha256 == pin.sha256;
    if same {
        if serde_json::to_value(&previous.bindings)? != serde_json::to_value(&catalog.bindings)? {
            return Err(invalid(
                "Retained runtime refresh bindings differ from their pinned catalog",
            ));
        }
        return Ok(previous.installed_entries);
    }
    if previous.phase != "complete" {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "An interrupted runtime refresh requires its original exact catalog before another catalog can be selected",
        ));
    }
    Ok(Vec::new())
}

impl NativeService {
    /// A pinned private startup input, never a model/tool/browser authority.
    /// All original recipes and generation-only changes are checked before any
    /// install. Existing different live bindings remain reconciliation errors.
    pub fn with_runtime_refresh(self, pin: &NativeSupportingEvidence) -> io::Result<Self> {
        let owner = self
            .owner_api
            .as_ref()
            .ok_or_else(|| invalid("Attach native owner metadata before runtime refresh"))?;
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| invalid("Attach the complete native startup before runtime refresh"))?;
        let binding = owner.binding();
        let host = binding["execution_host_id"]
            .as_str()
            .ok_or_else(|| invalid("Native owner host binding is unavailable"))?;
        let catalog = read_catalog(pin, host)?;
        let mut installed = retained_progress(&self.root, pin, &catalog)?;
        preflight(&ingress.coordinator, &catalog)?;
        let journal = |phase: &str, installed: &[usize]| json!({"version":1,"phase":phase,"catalog":pin,"execution_host_id":catalog.execution_host_id,"bindings":catalog.bindings,"installed_entries":installed,"inference_started":false});
        publish_private_record(
            &self.root,
            JOURNAL,
            &journal(
                if installed.is_empty() {
                    "prepared"
                } else {
                    "installing"
                },
                &installed,
            ),
        )?;
        for (index, binding) in catalog.bindings.iter().enumerate() {
            // The durable prepared record precedes every idempotent store write;
            // a failed partial install is retried from this same exact catalog.
            ingress.coordinator.install_runtime_recipe(
                &binding.agent_id,
                binding.original_recipe_sha256,
                &binding.derived,
            )?;
            if index == installed.len() {
                installed.push(index);
            }
            publish_private_record(&self.root, JOURNAL, &journal("installing", &installed))?;
        }
        publish_private_record(&self.root, JOURNAL, &journal("complete", &installed))?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_refresh_pending_catalog_cannot_be_replaced_and_exact_retry_preserves_progress() {
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let root = Root::open(temp.path()).unwrap();
        let original = NativeSupportingEvidence {
            path: temp.path().join("original-catalog.json"),
            sha256: Sha256Digest::hash(b"catalog one"),
        };
        let different = NativeSupportingEvidence {
            path: temp.path().join("next-catalog.json"),
            sha256: Sha256Digest::hash(b"catalog two"),
        };
        let catalog = Catalog {
            version: 1,
            execution_host_id: "host".into(),
            bindings: vec![Refresh {
                agent_id: "D1".into(),
                original_recipe_sha256: Sha256Digest::hash(b"original recipe"),
                derived: NativeSupportingEvidence {
                    path: temp.path().join("derived.json"),
                    sha256: Sha256Digest::hash(b"derived recipe"),
                },
            }],
        };
        let journal = |phase: &str, entries: Value| json!({"version":1,"phase":phase,"catalog":original,"execution_host_id":"host","bindings":catalog.bindings,"installed_entries":entries,"inference_started":false});
        for phase in ["prepared", "installing"] {
            publish_private_record(&root, JOURNAL, &journal(phase, json!([]))).unwrap();
            let before = std::fs::read(root.path().join(JOURNAL)).unwrap();
            assert!(
                retained_progress(&root, &original, &catalog)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                retained_progress(&root, &different, &catalog)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(
                std::fs::read(root.path().join(JOURNAL)).unwrap(),
                before,
                "conflicting startup must preserve the exact interrupted intent"
            );
        }
        publish_private_record(&root, JOURNAL, &journal("installing", json!([0]))).unwrap();
        assert_eq!(
            retained_progress(&root, &original, &catalog).unwrap(),
            vec![0]
        );
        assert!(retained_progress(&root, &different, &catalog).is_err());
        publish_private_record(&root, JOURNAL, &journal("complete", json!([0]))).unwrap();
        assert!(
            retained_progress(&root, &different, &catalog)
                .unwrap()
                .is_empty()
        );
        publish_private_record(&root, JOURNAL, &journal("installing", json!([1]))).unwrap();
        assert!(retained_progress(&root, &original, &catalog).is_err());
    }
    fn write_pin(path: &Path, value: &impl Serialize) -> NativeSupportingEvidence {
        let bytes = serde_json::to_vec(value).unwrap();
        let mut file = private_fs::create_file(path, false).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        NativeSupportingEvidence {
            path: path.to_owned(),
            sha256: Sha256Digest::hash(&bytes),
        }
    }
    #[test]
    fn runtime_refresh_keeps_model_context_cache_and_generation_controls_fixed() {
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let original = crate::native_inference_recipe::synthetic_fixture_recipe(temp.path());
        let original_pin = write_pin(&temp.path().join("original-recipe.json"), &original);
        let mut candidate = original.clone();
        candidate.readiness_source = write_pin(
            &temp.path().join("fresh-readiness.json"),
            &json!({"synthetic_new_readiness":true}),
        );
        candidate.runtime_source = write_pin(
            &temp.path().join("fresh-runtime.json"),
            &json!({"synthetic_new_process":true}),
        );
        candidate.attachment.runtime_generation = "synthetic-new-generation".into();
        candidate.attachment.inference_host_process_id = Some(17);
        candidate.attachment.readiness_evidence_sha256 = candidate.readiness_source.sha256;
        candidate.attachment.runtime_evidence_sha256 = candidate.runtime_source.sha256;
        let fresh = write_pin(&temp.path().join("fresh-recipe.json"), &candidate);
        let verify = crate::native_chat_startup::runtime_recipe_bindings::verify_derived;
        verify(&original_pin, &fresh).unwrap();
        let mut changed = candidate.clone();
        changed.generation.sampling.temperature_milli += 1;
        assert!(
            verify(
                &original_pin,
                &write_pin(&temp.path().join("sampling-change.json"), &changed)
            )
            .is_err()
        );
        let mut changed = candidate.clone();
        changed.profile.context_size += 1;
        assert!(
            verify(
                &original_pin,
                &write_pin(&temp.path().join("context-change.json"), &changed)
            )
            .is_err()
        );
        let mut changed = candidate;
        changed.adapter.exact_token_cache_enabled = !changed.adapter.exact_token_cache_enabled;
        assert!(
            verify(
                &original_pin,
                &write_pin(&temp.path().join("cache-change.json"), &changed)
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_refresh_invalid_second_binding_has_no_install_or_model_effects() {
        use crate::native_chat_coordinator::{
            NativeChatWorkerFactory, NativeChatWorkerStartRequest,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Factory(Arc<AtomicUsize>);
        impl NativeChatWorkerFactory for Factory {
            fn verify_runtime_recipe_binding(
                &self,
                agent: &str,
                _original: Sha256Digest,
                _derived: &NativeSupportingEvidence,
            ) -> io::Result<()> {
                if agent == "D1" {
                    Ok(())
                } else {
                    Err(invalid("Unknown original recipe"))
                }
            }
            fn install_runtime_recipe(
                &self,
                _agent: &str,
                _original: Sha256Digest,
                _derived: &NativeSupportingEvidence,
            ) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn prepare(
                &self,
                _request: &NativeChatWorkerStartRequest,
            ) -> io::Result<crate::native_chat_worker::NativeChatWorkerConfig> {
                panic!("Startup refresh must never prepare a model worker")
            }
        }
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let platform = temp.path().join("platform");
        private_fs::create_directory(&platform).unwrap();
        let installs = Arc::new(AtomicUsize::new(0));
        let coordinator = Arc::new(
            NativeChatCoordinator::new(
                "host".into(),
                platform.clone(),
                Arc::new(Factory(installs.clone())),
            )
            .unwrap(),
        );
        let service =
            NativeService::bind(&temp.path().join("owner"), "127.0.0.1:0".parse().unwrap())
                .unwrap()
                .with_owner_registry(&platform, "host")
                .unwrap()
                .with_chat_ingress(NativeChatIngressBinding {
                    coordinator,
                    initial_agent_id: "D1".into(),
                    initial_model: crate::owner_ui_registry::ModelProfileReference {
                        profile_id: "synthetic-never-invoked".into(),
                        context_tokens: 65536,
                        manifest_sha256: Some(Sha256Digest::hash(b"synthetic")),
                    },
                    general_working_directory: platform,
                    owner_iana_zone: "America/Phoenix".into(),
                    initial_access: crate::owner_ui_registry::OwnerAccessMode::Full,
                    initial_thinking: crate::owner_ui_registry::OwnerThinkingEffort::High,
                    connection_id: "synthetic".into(),
                    owner_library: None,
                    runtime_roster: None,
                })
                .unwrap();
        let entry = |agent: &str| json!({"agent_id":agent,"original_recipe_sha256":Sha256Digest::hash(b"original"),"derived":{"path":temp.path().join("never-read"),"sha256":Sha256Digest::hash(b"derived")}});
        let pin = write_pin(
            &temp.path().join("catalog.json"),
            &json!({"version":1,"execution_host_id":"host","bindings":[entry("D1"),entry("D2")]}),
        );
        assert!(service.with_runtime_refresh(&pin).is_err());
        assert_eq!(installs.load(Ordering::SeqCst), 0);
        assert!(
            !temp
                .path()
                .join("owner/native-runtime-refresh.json")
                .exists()
        );
    }
    #[test]
    fn runtime_refresh_catalog_requires_private_exact_host_unique_bounded_input() {
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let path = temp.path().join("refresh.json");
        let binding = json!({"agent_id":"D1","original_recipe_sha256":Sha256Digest::hash(b"original"),"derived":{"path":temp.path().join("derived.json"),"sha256":Sha256Digest::hash(b"derived")}});
        let save = |value: &Value| {
            if path.exists() {
                std::fs::remove_file(&path).unwrap();
            }
            let mut file = private_fs::create_file(&path, false).unwrap();
            file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
            file.sync_all().unwrap();
            NativeSupportingEvidence {
                path: path.clone(),
                sha256: Sha256Digest::hash(&std::fs::read(&path).unwrap()),
            }
        };
        let pin =
            save(&json!({"version":1,"execution_host_id":"host","bindings":[binding.clone()]}));
        assert_eq!(read_catalog(&pin, "host").unwrap().bindings.len(), 1);
        assert!(read_catalog(&pin, "other").is_err());
        let mut wrong = pin;
        wrong.sha256 = Sha256Digest::hash(b"wrong");
        assert!(read_catalog(&wrong, "host").is_err());
        let duplicate = save(
            &json!({"version":1,"execution_host_id":"host","bindings":[binding.clone(),binding]}),
        );
        assert!(read_catalog(&duplicate, "host").is_err());
        let unknown = save(
            &json!({"version":1,"execution_host_id":"host","bindings":[],"override_model":true}),
        );
        assert!(read_catalog(&unknown, "host").is_err());
    }
}
