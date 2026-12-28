//! Explicit owner connector jobs. The intent precedes every remote effect;
//! observation, installation and full-platform qualification stay distinct.
use super::job_transport::{
    NativeRemoteSetupAction, NativeRemoteSetupObservation, NativeRemoteSetupState,
    NativeSetupBundle,
};
use crate::{
    native_launch_authority::qualification::NativeQualificationPurpose,
    native_runtime_profile::NativeSupportingEvidence,
};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[path="native_capacity.rs"]
pub(super) mod native_capacity;

fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn project_remote_download_progress(detail:&Value,projected:&mut Value) {
    if projected.get("download_bytes").is_some()||projected.get("download_total_bytes").is_some(){return;}
    if let (Some(done),Some(total))=(detail["remote"]["download_bytes"].as_u64(),detail["remote"]["download_total_bytes"].as_u64()) {
        if total>0&&done<=total {projected["download_bytes"]=json!(done);projected["download_total_bytes"]=json!(total);}
    }
}

fn ready_trials_enabled(proof: &Value, agents: &Value) -> bool {
    let Some(trials) = proof["trials"].as_array().filter(|rows| !rows.is_empty()) else { return false; };
    let current = |trial: &Value| agents["agents"].as_array().into_iter().flatten().find(|agent|
        agent["id"] == trial["agent_id"] && agent["config_hash"].is_string() && agent["config_hash"] == trial["config_hash"]);
    trials.iter().all(|trial| current(trial).is_some())
        && trials.iter().any(|trial| current(trial).is_some_and(|agent| agent["enabled"] == true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[test]
    fn remote_download_projection_uses_paired_counters_and_preserves_direct_progress() {
        let remote=json!({"remote":{"download_bytes":13560,"download_total_bytes":36000}});
        let mut projected=json!({"observation":remote});project_remote_download_progress(&remote,&mut projected);
        assert_eq!(projected["download_bytes"],13560);assert_eq!(projected["download_total_bytes"],36000);
        let mut direct=json!({"download_bytes":7,"download_total_bytes":10});
        project_remote_download_progress(&remote,&mut direct);assert_eq!(direct,json!({"download_bytes":7,"download_total_bytes":10}));
        for counters in [json!({"download_bytes":1}),json!({"download_total_bytes":10}),json!({"download_bytes":0,"download_total_bytes":0}),json!({"download_bytes":11,"download_total_bytes":10}),json!({"download_bytes":-1,"download_total_bytes":10}),json!({"download_bytes":"1","download_total_bytes":10})] {
            let mut projected=json!({});project_remote_download_progress(&json!({"remote":counters}),&mut projected);assert_eq!(projected,json!({}));
        }
    }

    #[test]
    fn ready_tunnel_recovery_requires_current_configs_and_an_enabled_user() {
        let proof=json!({"trials":[{"agent_id":"M1","config_hash":"one"},{"agent_id":"W1","config_hash":"two"}]});
        let mut agents=json!({"agents":[{"id":"M1","enabled":true,"config_hash":"one"},{"id":"W1","enabled":true,"config_hash":"two"}]});
        assert!(ready_trials_enabled(&proof,&agents));
        agents["agents"][1]["enabled"]=json!(false); assert!(ready_trials_enabled(&proof,&agents));
        agents["agents"][0]["enabled"]=json!(false); assert!(!ready_trials_enabled(&proof,&agents));
        agents["agents"][0]["enabled"]=json!(true);
        agents["agents"][1]["enabled"]=json!(true);agents["agents"][1]["config_hash"]=json!("changed");assert!(!ready_trials_enabled(&proof,&agents));
        assert!(!ready_trials_enabled(&json!({"trials":[]}),&agents));
        assert!(!ready_trials_enabled(&proof,&json!({"agents":[]})));
    }

    #[test]
    fn ssh_v1_source_identity_and_key_json_remain_exact_without_local_fields() {
        let pin=NativeSupportingEvidence{path:PathBuf::from("C:/synthetic-serialization-only"),sha256:Sha256Digest::hash(b"serialization metadata only")};
        let source=NativeConnectorSetupSource{version:1,startup_source:pin.clone(),source_agent_id:"P1".into(),source_commit:"a".repeat(40),bundle:Some(NativeSetupBundle{adapter:pin.clone(),runtime_root:"/opt/local-ai-kv-retention".into(),files:std::collections::BTreeMap::from([("install.py".into(),pin.clone()),("profile.json".into(),pin.clone())])}),model_registration:pin,component_transport:None,local_transport:None,source_identity_sha256:Sha256Digest::from_bytes([0;32])};
        assert_eq!(source.identity().unwrap(),digest(&(source.version,&source.startup_source,&source.source_agent_id,&source.source_commit,source.bundle.as_ref().unwrap(),&source.model_registration,&source.component_transport)).unwrap());
        let serialized=serde_json::to_value(&source).unwrap();assert!(serialized.get("local_transport").is_none());
        let key=Sha256Digest::hash(b"saved SSH key metadata");
        assert_eq!(serde_json::to_vec(&Some(key)).unwrap(),serde_json::to_vec(&key).unwrap());
        let reopened:NativeConnectorSetupSource=serde_json::from_value(serialized).unwrap();assert_eq!(reopened.identity().unwrap(),source.identity().unwrap());
    }
    struct InvalidSourceHost {
        pin: NativeSupportingEvidence,
        remote_calls: AtomicUsize,
        cleanup_calls: AtomicUsize,
        finalize_calls: AtomicUsize,
        control_calls: AtomicUsize,
    }
    impl NativeConnectorJobHost for InvalidSourceHost {
        fn source(
            &self,
            _: &Value,
            _: &NativeQualificationPurpose,
            _: &[NativeConnectorSelectedSlot],
        ) -> io::Result<NativeConnectorSetupSource> {
            let mut source = NativeConnectorSetupSource {
                version: 1,
                startup_source: self.pin.clone(),
                source_agent_id: "D1".into(),
                source_commit: "1".repeat(40),
                bundle: Some(NativeSetupBundle {
                    adapter: self.pin.clone(),
                    runtime_root: "/opt/local-ai-kv-retention".into(),
                    files: std::collections::BTreeMap::from([
                        ("install.py".into(), self.pin.clone()),
                        ("profile.json".into(), self.pin.clone()),
                    ]),
                }),
                model_registration: self.pin.clone(),
                component_transport: None,
                local_transport: None,
                source_identity_sha256: Sha256Digest::from_bytes([0; 32]),
            };
            source.source_identity_sha256 = source.identity()?;
            Ok(source)
        }
        fn remote(
            &self,
            _: &NativeConnectorSetupSource,
            _: &Value,
            _: &str,
            _: NativeRemoteSetupAction,
        ) -> io::Result<NativeRemoteSetupObservation> {
            self.remote_calls.fetch_add(1, Ordering::AcqRel);
            Err(error("No remote process allowed by this component fixture"))
        }
        fn qualify(
            &self,
            _: &NativeConnectorJobIntent,
            _: &NativeSupportingEvidence,
            _: &Path,
        ) -> io::Result<NativeConnectorQualificationObservation> {
            panic!("Invalid complete source must never reach a qualification worker")
        }
        fn cancel_qualification(
            &self,
            _: &NativeConnectorJobIntent,
            _: &NativeSupportingEvidence,
            _: &Path,
        ) -> io::Result<bool> {
            self.cleanup_calls.fetch_add(1, Ordering::AcqRel);
            Ok(true)
        }
        fn finalize_cancelled_qualification(&self,_:&NativeConnectorJobIntent,_:&NativeSupportingEvidence,_:&Path)->io::Result<()> {self.finalize_calls.fetch_add(1,Ordering::AcqRel);Ok(())}
        fn interrupt_qualification(&self,_:&NativeConnectorJobIntent,_:&NativeSupportingEvidence,_:&Path)->io::Result<()> {self.control_calls.fetch_add(1,Ordering::AcqRel);Ok(())}
        fn restore_qualification_fence(&self,_:&NativeConnectorJobIntent,_:&NativeSupportingEvidence,_:&Path)->io::Result<()> {self.control_calls.fetch_add(1,Ordering::AcqRel);Ok(())}
        fn release_pre_dispatch_fence(&self,_:&NativeConnectorJobIntent,_:&NativeSupportingEvidence,root:&Path)->io::Result<()> {
            assert!(!root.join("qualification.json").exists());
            self.control_calls.fetch_add(1,Ordering::AcqRel);Ok(())
        }
    }
    #[test]
    fn invalid_complete_source_cannot_create_job_open_credential_or_reach_remote() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let path = root.join("incomplete.json");
        std::fs::write(&path, b"{}").unwrap();
        let host = Arc::new(InvalidSourceHost {
            pin: NativeSupportingEvidence {
                path,
                sha256: Sha256Digest::hash(b"{}"),
            },
            remote_calls: AtomicUsize::new(0),
            cleanup_calls: AtomicUsize::new(0),
            finalize_calls: AtomicUsize::new(0),
            control_calls: AtomicUsize::new(0),
        });
        let connectors = root.join("connectors");
        registry(&connectors,json!({"action":"key_save","id":"test-key","name":"Synthetic reference only","public_key":"ssh-ed25519 fixture-not-a-credential","fingerprint":"SHA256:fixture","credential_id":"never-opened"})).unwrap();
        registry(&connectors,json!({"action":"save","connector":{"id":"test-pod","name":"Synthetic host","kind":"ssh","role":"worker","configuration":{"host":"example.invalid","port":22,"user":"root","key_id":"test-key"}}})).unwrap();
        let service = Arc::new(
            NativeConnectorJobService::new(
                "component-host".into(),
                &root,
                connectors.clone(),
                root.join("agents"),
                host.clone(),
            )
            .unwrap(),
        );
        assert!(
            service
                .start("test-pod", NativeQualificationPurpose::Setup, vec![])
                .is_err()
        );
        assert_eq!(host.remote_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            registry(&connectors, json!({"action":"list"})).unwrap()["jobs"],
            json!([])
        );
        assert!(!connectors.join("credentials").exists());
    }
    #[test]
    fn actor_reopens_only_its_private_root_without_starting_or_losing_evidence() {
        let temporary = tempfile::tempdir().unwrap();
        let platform = temporary.path().canonicalize().unwrap();
        let host = Arc::new(InvalidSourceHost {
            pin: NativeSupportingEvidence {
                path: platform.join("unused-incomplete-source.json"),
                sha256: Sha256Digest::hash(b"not opened by actor construction"),
            },
            remote_calls: AtomicUsize::new(0),
            cleanup_calls: AtomicUsize::new(0),
            finalize_calls: AtomicUsize::new(0),
            control_calls: AtomicUsize::new(0),
        });
        let connectors = platform.join("connectors");
        let agents = platform.join("agents");
        let first = NativeConnectorJobService::new(
            "owner-host".into(),
            &platform,
            connectors.clone(),
            agents.clone(),
            host.clone(),
        )
        .unwrap();
        let retained = first.root.join("existing-owner-evidence.json");
        fs_write_private(&retained, b"retained exact bytes");
        drop(first);
        let reopened = NativeConnectorJobService::new(
            "owner-host".into(),
            &platform,
            connectors.clone(),
            agents.clone(),
            host.clone(),
        )
        .unwrap();
        reopened
            .validate_binding("owner-host", &platform, &connectors, &agents)
            .unwrap();
        assert!(
            reopened
                .validate_binding("different-owner", &platform, &connectors, &agents)
                .is_err()
        );
        assert_eq!(std::fs::read(retained).unwrap(), b"retained exact bytes");
        assert_eq!(host.remote_calls.load(Ordering::Acquire), 0);
        assert!(reopened.active.lock().unwrap().is_empty());
        assert!(!connectors.exists());
        assert!(!agents.exists());
    }
    fn fs_write_private(path: &Path, bytes: &[u8]) {
        let mut file = private_fs::create_file(path, false).unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    #[test]
    fn explicit_failed_and_completed_job_cleanup_uses_retained_intent_once_without_retrying_work() {
        for retained_phase in ["failed", "ready", "queued"] {
        for selected_slot in [false, true] {
        let temporary = tempfile::tempdir().unwrap();
        let platform = temporary.path().canonicalize().unwrap();
        let connectors = platform.join("connectors");
        registry(&connectors,json!({"action":"key_save","id":"test-key","name":"Synthetic reference","public_key":"ssh-ed25519 fixture-not-a-credential","fingerprint":"SHA256:fixture","credential_id":"never-opened"})).unwrap();
        registry(&connectors,json!({"action":"save","connector":{"id":"test-pod","name":"Synthetic host","kind":"ssh","role":"worker","configuration":{"host":"example.invalid","port":22,"user":"root","key_id":"test-key"}}})).unwrap();
        let host = Arc::new(InvalidSourceHost {
            pin: NativeSupportingEvidence {
                path: platform.join("unused.json"),
                sha256: Sha256Digest::hash(b"never read"),
            },
            remote_calls: AtomicUsize::new(0),
            cleanup_calls: AtomicUsize::new(0),
            finalize_calls: AtomicUsize::new(0),
            control_calls: AtomicUsize::new(0),
        });
        let service = NativeConnectorJobService::new(
            "owner-host".into(),
            &platform,
            connectors.clone(),
            platform.join("agents"),
            host.clone(),
        )
        .unwrap();
        let (connection, key) = service.connection("test-pod").unwrap();
        let job = registry(
            &connectors,
            json!({"action":"job_create","connection_id":"test-pod"}),
        )
        .unwrap();
        let id = job["id"].as_str().unwrap();
        let root = service.job_root(id).unwrap();
        private_fs::create_directory(&root).unwrap();
        // Synthetic historical actor metadata only: no installer/model effects,
        // source admission, or successful qualification is fabricated.
        let intent = NativeConnectorJobIntent {
            version: 1,
            parent_host_id: "owner-host".into(),
            job_id: id.into(),
            operation_id: uuid::Uuid::new_v4().to_string(),
            purpose: NativeQualificationPurpose::Setup,
            connector_registry_root: connectors.clone(),
            agent_registry_root: platform.join("agents"),
            connection_sha256: crate::connectors::configuration_identity(&connection).unwrap(),
            key_reference_sha256: key,
            source: host
                .source(&connection, &NativeQualificationPurpose::Setup, &[])
                .unwrap(),
            connection,
            selected_slots: if selected_slot {vec![NativeConnectorSelectedSlot{id:"D3".into(),config_hash:Sha256Digest::hash(b"saved-slot")}]} else {vec![]},
            enable_after_setup: None,
            capacity_campaign:None,
        };
        let pin = atomic(&root.join("intent.json"), &intent).unwrap();
        atomic(
            &root.join("progress.json"),
            &Progress {
                cancel_requested: true,
                ..Default::default()
            },
        )
        .unwrap();
        if retained_phase == "ready" {
            for phase in ["connecting","inspecting","preparing","installing","starting","verifying","ready"] {
                registry(&connectors,json!({"action":"job_advance","id":id,"phase":phase,"detail":{"intent":pin,"full_platform_verified":true,"successful_turn":1,"profile_sha256":"a".repeat(64)}})).unwrap();
            }
        } else if retained_phase == "failed" {
            registry(&connectors,json!({"action":"job_advance","id":id,"phase":"failed","detail":{"intent":pin,"error":"Synthetic historical failure"}})).unwrap();
        } else {
            registry(&connectors,json!({"action":"job_advance","id":id,"phase":"queued","detail":{"intent":pin}})).unwrap();
        }
        let service=Arc::new(service);
        if retained_phase == "ready" {
            assert_eq!(service.recover().unwrap(),1,"Completed jobs must recover their pending cancellation without relaunching work");
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(3);
            while !service.retained(id).unwrap().2.cancellation_settled {
                assert!(std::time::Instant::now()<deadline,"Pending cleanup was not recovered");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        service.run(id).unwrap();
        service.run(id).unwrap();
        assert_eq!(host.cleanup_calls.load(Ordering::Acquire), if retained_phase == "queued" {0} else {1});
        if retained_phase=="queued" {assert_eq!(host.control_calls.load(Ordering::Acquire),1,"Pre-dispatch cancellation releases its metadata fence exactly once");}
        assert_eq!(host.remote_calls.load(Ordering::Acquire), 0);
        assert!(service.retained(id).unwrap().2.cancellation_settled);
        assert_eq!(host.finalize_calls.load(Ordering::Acquire), if retained_phase == "ready" { 0 } else if retained_phase == "queued" {1} else { 2 });
        assert_eq!(
            registry(&connectors, json!({"action":"job_get","id":id})).unwrap()["phase"],
            if retained_phase == "queued" {"cancelled"} else {retained_phase}
        );
        }
        }
    }

    #[test]
    fn settled_cancelled_job_reentry_only_finalizes_metadata_without_old_controls() {
        // Historical actor metadata fixture only; no installer/model admission.
        let temporary=tempfile::tempdir().unwrap();let platform=temporary.path().canonicalize().unwrap();
        let connectors=platform.join("connectors");
        registry(&connectors,json!({"action":"key_save","id":"test-key","name":"Synthetic reference","public_key":"ssh-ed25519 fixture","fingerprint":"SHA256:fixture","credential_id":"never-opened"})).unwrap();
        registry(&connectors,json!({"action":"save","connector":{"id":"test-pod","name":"Synthetic host","kind":"ssh","role":"worker","configuration":{"host":"fixture.invalid","port":22,"user":"root","key_id":"test-key"}}})).unwrap();
        let host=Arc::new(InvalidSourceHost {pin:NativeSupportingEvidence {path:platform.join("unused.json"),sha256:Sha256Digest::hash(b"not opened")},
            remote_calls:AtomicUsize::new(0),cleanup_calls:AtomicUsize::new(0),finalize_calls:AtomicUsize::new(0),control_calls:AtomicUsize::new(0)});
        let service=Arc::new(NativeConnectorJobService::new("owner-host".into(),&platform,connectors.clone(),platform.join("agents"),host.clone()).unwrap());
        let (connection,key)=service.connection("test-pod").unwrap();let job=registry(&connectors,json!({"action":"job_create","connection_id":"test-pod"})).unwrap();let id=job["id"].as_str().unwrap();
        let root=service.job_root(id).unwrap();private_fs::create_directory(&root).unwrap();
        let intent=NativeConnectorJobIntent {version:1,parent_host_id:"owner-host".into(),job_id:id.into(),operation_id:uuid::Uuid::new_v4().to_string(),purpose:NativeQualificationPurpose::Validate,
            connector_registry_root:connectors.clone(),agent_registry_root:platform.join("agents"),connection_sha256:crate::connectors::configuration_identity(&connection).unwrap(),key_reference_sha256:key,
            source:host.source(&connection,&NativeQualificationPurpose::Validate,&[]).unwrap(),connection,selected_slots:vec![],enable_after_setup:None,capacity_campaign:None};
        let pin=atomic(&root.join("intent.json"),&intent).unwrap();
        atomic(&root.join("progress.json"),&Progress {cancel_requested:true,cancellation_settled:true,..Default::default()}).unwrap();
        for phase in ["connecting","inspecting","preparing","installing","starting","verifying","cancelled"] {
            registry(&connectors,json!({"action":"job_advance","id":id,"phase":phase,"detail":{"intent":pin,"operation_id":intent.operation_id}})).unwrap();
        }
        let before=std::fs::read(&pin.path).unwrap();service.run(id).unwrap();assert_eq!(host.finalize_calls.load(Ordering::Acquire),1);
        service.cancel(id).unwrap();
        let wait=||{let until=std::time::Instant::now()+Duration::from_secs(5);while service.active.lock().unwrap().contains(id){assert!(std::time::Instant::now()<until);std::thread::sleep(Duration::from_millis(5));}};
        wait();service.resume(id).unwrap();wait();
        assert_eq!(host.finalize_calls.load(Ordering::Acquire),3);
        assert_eq!(host.cleanup_calls.load(Ordering::Acquire),0);assert_eq!(host.remote_calls.load(Ordering::Acquire),0);assert_eq!(host.control_calls.load(Ordering::Acquire),0);
        assert_eq!(std::fs::read(&pin.path).unwrap(),before);assert!(service.retained(id).unwrap().2.cancellation_settled);
        assert_eq!(registry(&connectors,json!({"action":"job_get","id":id})).unwrap()["phase"],"cancelled");
    }
    #[test]
    fn recovery_restores_pending_fences_synchronously_before_any_async_worker() {
        struct FenceHost {inner:InvalidSourceHost,fences:AtomicUsize}
        impl NativeConnectorJobHost for FenceHost {
            fn source(&self,c:&Value,p:&NativeQualificationPurpose,s:&[NativeConnectorSelectedSlot])->io::Result<NativeConnectorSetupSource>{self.inner.source(c,p,s)}
            fn remote(&self,s:&NativeConnectorSetupSource,c:&Value,o:&str,a:NativeRemoteSetupAction)->io::Result<NativeRemoteSetupObservation>{self.inner.remote(s,c,o,a)}
            fn qualify(&self,_:&NativeConnectorJobIntent,_:&NativeSupportingEvidence,_:&Path)->io::Result<NativeConnectorQualificationObservation>{panic!("No async qualification may start before synchronous fences")}
            fn restore_qualification_fence(&self,_:&NativeConnectorJobIntent,_:&NativeSupportingEvidence,root:&Path)->io::Result<()> {
                assert!(root.join("qualification-proof.json").exists(),"Completed-proof/no-admission recovery also gets the prepass");
                self.fences.fetch_add(1,Ordering::SeqCst);Err(error("Synthetic synchronous fence hold; no effects"))
            }
        }
        let temp=tempfile::tempdir().unwrap();let platform=temp.path().canonicalize().unwrap();let connectors=platform.join("connectors");
        registry(&connectors,json!({"action":"key_save","id":"test-key","name":"Fixture","public_key":"ssh-ed25519 synthetic","fingerprint":"SHA256:fixture","credential_id":"never-opened"})).unwrap();
        registry(&connectors,json!({"action":"save","connector":{"id":"test-pod","name":"Fixture","kind":"ssh","role":"worker","configuration":{"host":"example.invalid","port":22,"user":"root","key_id":"test-key"}}})).unwrap();
        let host=Arc::new(FenceHost{inner:InvalidSourceHost{pin:NativeSupportingEvidence{path:platform.join("unused.json"),sha256:Sha256Digest::hash(b"not read")},remote_calls:AtomicUsize::new(0),cleanup_calls:AtomicUsize::new(0),finalize_calls:AtomicUsize::new(0),control_calls:AtomicUsize::new(0)},fences:AtomicUsize::new(0)});
        let service=Arc::new(NativeConnectorJobService::new("owner-host".into(),&platform,connectors.clone(),platform.join("agents"),host.clone()).unwrap());
        let(connection,key)=service.connection("test-pod").unwrap();let job=registry(&connectors,json!({"action":"job_create","connection_id":"test-pod"})).unwrap();let id=job["id"].as_str().unwrap();
        let root=service.job_root(id).unwrap();private_fs::create_directory(&root).unwrap();
        let intent=NativeConnectorJobIntent{version:1,parent_host_id:"owner-host".into(),job_id:id.into(),operation_id:uuid::Uuid::new_v4().to_string(),purpose:NativeQualificationPurpose::Validate,connector_registry_root:connectors.clone(),agent_registry_root:platform.join("agents"),connection_sha256:crate::connectors::configuration_identity(&connection).unwrap(),key_reference_sha256:key,source:host.source(&connection,&NativeQualificationPurpose::Validate,&[]).unwrap(),connection,selected_slots:vec![],enable_after_setup:None,capacity_campaign:None};
        let pin=atomic(&root.join("intent.json"),&intent).unwrap();atomic(&root.join("progress.json"),&Progress::default()).unwrap();
        // Deliberately synthetic paused historical metadata, never consumed as
        // real model proof or admitted. This test checks recovery ordering only.
        fs_write_private(&root.join("qualification-proof.json"),b"synthetic paused completed-proof boundary");
        for phase in ["connecting","inspecting","preparing","installing","starting","verifying"] {registry(&connectors,json!({"action":"job_advance","id":id,"phase":phase,"detail":{"intent":pin}})).unwrap();}
        assert_eq!(service.recover().unwrap(),0,"One unavailable fence must not stop the desktop or start its blocked worker");assert_eq!(host.fences.load(Ordering::SeqCst),1);assert!(service.active.lock().unwrap().is_empty());assert_eq!(host.inner.remote_calls.load(Ordering::SeqCst),0);
    }
}
fn digest(value: &impl Serialize) -> io::Result<Sha256Digest> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
fn read(pin: &NativeSupportingEvidence) -> io::Result<Vec<u8>> {
    let root = Root::open(
        pin.path
            .parent()
            .ok_or_else(|| error("Missing pinned source parent"))?,
    )?;
    let name = pin
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| error("Invalid source name"))?;
    let (mut file, before) = root.open_read(name).map_err(error)?;
    if before.links != 1 || before.size < 1 || before.size > 16 * 1024 * 1024 {
        return Err(error("Pinned source exceeds its custody bound"));
    }
    let mut bytes = vec![];
    Read::by_ref(&mut file)
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if file_state(&file)? != before || Sha256Digest::hash(&bytes) != pin.sha256 {
        return Err(error("Pinned job source changed"));
    }
    Ok(bytes)
}
fn atomic(path: &Path, value: &impl Serialize) -> io::Result<NativeSupportingEvidence> {
    let bytes = serde_json::to_vec(value)?;
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or_else(|| error("Missing job parent"))?)?;
    private_fs::restrict(file.path())?;
    file.write_all(&bytes)?;
    file.as_file_mut().sync_all()?;
    file.persist(path).map_err(error)?;
    Ok(NativeSupportingEvidence {
        path: path.canonicalize()?,
        sha256: Sha256Digest::hash(&bytes),
    })
}
fn registry(root: &Path, request: Value) -> io::Result<Value> {
    crate::connectors::execute(root, &serde_json::to_vec(&request)?).map_err(error)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct NativeConnectorSetupSource {
    pub version: u16,
    pub startup_source: NativeSupportingEvidence,
    pub source_agent_id: String,
    pub source_commit: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub bundle: Option<NativeSetupBundle>,
    pub model_registration: NativeSupportingEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_transport: Option<super::activation::NativeServiceAdapter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_transport: Option<super::local_transport::NativeLocalModelTransport>,
    pub source_identity_sha256: Sha256Digest,
}
impl NativeConnectorSetupSource {
    pub(in crate::service) fn new(
        startup_source: NativeSupportingEvidence,
        source_agent_id: String,
        source_commit: String,
        bundle: NativeSetupBundle,
        model_registration: NativeSupportingEvidence,
    ) -> io::Result<Self> {
        let mut result = Self {
            version: 1,
            startup_source,
            source_agent_id,
            source_commit,
            bundle:Some(bundle),
            model_registration,
            component_transport: None,
            local_transport: None,
            source_identity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        result.source_identity_sha256 = result.identity()?;
        result.verify()?;
        Ok(result)
    }
    fn identity(&self) -> io::Result<Sha256Digest> {
        if self.version==2 {
            return digest(&("local-ai.connector.local-source.v2",self.version,&self.startup_source,&self.source_agent_id,&self.source_commit,&self.model_registration,&self.local_transport));
        }
        digest(&(
            self.version,
            &self.startup_source,
            &self.source_agent_id,
            &self.source_commit,
            &self.bundle,
            &self.model_registration,
            &self.component_transport,
        ))
    }
    pub(in crate::service) fn new_local(startup_source:NativeSupportingEvidence,source_agent_id:String,source_commit:String,model_registration:NativeSupportingEvidence,transport:super::local_transport::NativeLocalModelTransport)->io::Result<Self> {
        let mut source=Self {version:2,startup_source,source_agent_id,source_commit,bundle:None,model_registration,component_transport:None,local_transport:Some(transport),source_identity_sha256:Sha256Digest::from_bytes([0;32])};
        source.source_identity_sha256=source.identity()?;source.verify()?;Ok(source)
    }
    pub(in crate::service) fn ssh_bundle(&self)->io::Result<&NativeSetupBundle> {
        self.bundle.as_ref().filter(|_|self.version==1&&self.local_transport.is_none()).ok_or_else(||error("This local source has no SSH installation bundle"))
    }
    pub(in crate::service) fn with_component_transport(
        mut self,
        adapter: super::activation::NativeServiceAdapter,
    ) -> io::Result<Self> {
        self.component_transport = Some(adapter);
        self.source_identity_sha256 = self.identity()?;
        self.verify()?;
        Ok(self)
    }
    pub(in crate::service) fn verify(&self) -> io::Result<()> {
        if !matches!(self.version,1|2) || (self.version==1 && (self.local_transport.is_some()||self.bundle.is_none())) || (self.version==2 && (self.local_transport.is_none()||self.component_transport.is_some()||self.bundle.is_some()))
            || self.source_agent_id.is_empty()
            || self.source_commit.len() != 40
            || !self
                .source_commit
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || self.source_identity_sha256 != self.identity()?

        {
            return Err(error(
                "Setup source identity does not bind its complete native seed and model registration",
            ));
        }
        let startup: crate::native_chat_startup::NativeChatStartupManifest =
            serde_json::from_slice(&read(&self.startup_source)?)?;
        if !startup
            .agents
            .iter()
            .any(|agent| agent.agent_id == self.source_agent_id)
        {
            return Err(error(
                "Complete startup source lacks its selected logical agent",
            ));
        }
        if let Some(adapter) = &self.component_transport {
            if startup.scope != crate::native_chat_startup::NativeStartupScope::ComponentOnly {
                return Err(error(
                    "Component transport cannot authorize a production connector source",
                ));
            }
            if adapter.operation_timeout_ms == 0
                || adapter.operation_timeout_ms > 20000
                || !adapter.working_directory.is_absolute()
            {
                return Err(error(
                    "Component model transport requires a bounded retained adapter",
                ));
            }
            read(&adapter.executable)?;
            for pin in &adapter.supporting_files {
                read(pin)?;
            }
            Root::open(&adapter.working_directory)?;
            if adapter.working_directory.canonicalize()?!=adapter.working_directory{return Err(error("Component adapter working directory must retain its exact canonical path"));}
        }
        if let Some(transport)=&self.local_transport {
            if startup.scope!=crate::native_chat_startup::NativeStartupScope::Production {return Err(error("Production local transport requires the exact Production startup"));}
            transport.verify()?;
        }else {
            let bundle=self.ssh_bundle()?;
            bundle.validate().map_err(|(_, value)| error(value))?;
            if bundle.files.get("profile.json").is_none_or(|p|p.sha256!=self.model_registration.sha256) {return Err(error("SSH bundle profile registration changed"));}
            read(&bundle.adapter)?;
            for pin in bundle.files.values(){read(pin)?;}
        }
        read(&self.model_registration)?;
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct NativeConnectorSelectedSlot {
    pub id: String,
    pub config_hash: Sha256Digest,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct NativeConnectorJobIntent {
    pub version: u16,
    pub parent_host_id: String,
    pub job_id: String,
    pub operation_id: String,
    pub purpose: NativeQualificationPurpose,
    pub connector_registry_root: PathBuf,
    pub agent_registry_root: PathBuf,
    pub connection: Value,
    pub connection_sha256: Sha256Digest,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub key_reference_sha256: Option<Sha256Digest>,
    pub selected_slots: Vec<NativeConnectorSelectedSlot>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub enable_after_setup: Option<NativeConnectorSelectedSlot>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub capacity_campaign:Option<String>,
    pub source: NativeConnectorSetupSource,
}
pub(in crate::service) enum NativeConnectorQualificationObservation {
    Pending {
        detail: Value,
    },
    Ready {
        readiness: NativeSupportingEvidence,
        profile_sha256: Sha256Digest,
    },
    Verified {
        verification: NativeSupportingEvidence,
        successful_turn: u64,
        profile_sha256: Sha256Digest,
    },
}
pub(in crate::service) trait NativeConnectorJobHost: Send + Sync {
    fn report_source_problem(&self,source:&str,detail:&str){eprintln!("Connector setup unavailable ({source}): {detail}");}
    fn local_model_choices(&self)->io::Result<Vec<Value>> {Ok(vec![])}
    fn setup_model_choices(&self)->io::Result<Vec<Value>> {Ok(vec![])}
    fn capacity_reserved_ids(&self)->io::Result<Vec<String>> {Err(error("Explicit owner history identity discovery is not attached"))}
    fn validate_slot_draft(&self,_connection:&Value,_profile:&str,_gpu:&str,_context:u32)->io::Result<Option<String>> {Ok(None)}
    fn slot_profile_bounds(&self,_connection:&Value,_profile:&str,_gpu:&str)->io::Result<Option<Value>> {Ok(None)}
    fn restore_admissions(&self)->io::Result<()> {Ok(())}
    fn admit_capacity_choice(&self,_intent:&NativeConnectorJobIntent,_pin:&NativeSupportingEvidence,_proof:&NativeSupportingEvidence)->io::Result<()> {Err(error("This host has no genuine capacity admission path"))}
    /// Synchronous metadata fence; never starts a worker/model or calls a host.
    fn restore_qualification_fence(&self,_intent:&NativeConnectorJobIntent,_pin:&NativeSupportingEvidence,_root:&Path)->io::Result<()> {Ok(())}
    /// Release only this pending job's metadata fence before any setup effect.
    fn release_pre_dispatch_fence(&self,_intent:&NativeConnectorJobIntent,_pin:&NativeSupportingEvidence,_root:&Path)->io::Result<()> {Ok(())}
    fn source(
        &self,
        connection: &Value,
        purpose: &NativeQualificationPurpose,
        slots: &[NativeConnectorSelectedSlot],
    ) -> io::Result<NativeConnectorSetupSource>;
    fn remote(
        &self,
        source: &NativeConnectorSetupSource,
        connection: &Value,
        operation: &str,
        action: NativeRemoteSetupAction,
    ) -> io::Result<NativeRemoteSetupObservation>;
    /// Setup already published real readiness; owner Enable may now enqueue its ordinary activation.
    fn activate_prepared_slot(&self,intent:&NativeConnectorJobIntent)->io::Result<()> {
        if intent.enable_after_setup.is_some(){return Err(error("Owner activation bridge is unavailable"));}
        Ok(())
    }
    fn qualify(
        &self,
        intent: &NativeConnectorJobIntent,
        intent_pin: &NativeSupportingEvidence,
        job_root: &Path,
    ) -> io::Result<NativeConnectorQualificationObservation>;
    fn verify_qualification(
        &self,
        _intent: &NativeConnectorJobIntent,
        _intent_pin: &NativeSupportingEvidence,
        _verification: &NativeSupportingEvidence,
    ) -> io::Result<()> {
        Err(error(
            "Exact full-platform qualification proof verifier is not attached",
        ))
    }
    /// Fast local admission fence only; remote cleanup remains asynchronous.
    fn interrupt_qualification(
        &self,
        _intent: &NativeConnectorJobIntent,
        _intent_pin: &NativeSupportingEvidence,
        _job_root: &Path,
    ) -> io::Result<()> {
        Err(error(
            "Exact local qualification interruption is not attached",
        ))
    }
    fn cancel_qualification(
        &self,
        _intent: &NativeConnectorJobIntent,
        _intent_pin: &NativeSupportingEvidence,
        _job_root: &Path,
    ) -> io::Result<bool> {
        Err(error(
            "Exact qualification cancellation requires its retained native worker authority",
        ))
    }
    /// Metadata-only completion for already proven native cancellation. Hosts
    /// without native qualification reservations have no additional metadata.
    fn finalize_cancelled_qualification(&self,_intent:&NativeConnectorJobIntent,_pin:&NativeSupportingEvidence,_root:&Path)->io::Result<()> {Ok(())}
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    cancel_requested: bool,
    #[serde(default)]
    cancellation_settled: bool,
    install_requested: bool,
    remote_settled: bool,
    last_error: Option<String>,
}
fn retain_job_error(root:&Path,message:&str)->io::Result<()> {
    let value=json!({"error":message,"historical":true});
    let name=format!("error-{}.json",digest(&value)?);
    if !root.join(&name).try_exists()?{atomic(&root.join(name),&value)?;}
    Ok(())
}
fn clear_retained_error(root:&Path)->io::Result<()> {
    let mut progress:Progress=serde_json::from_slice(&std::fs::read(root.join("progress.json"))?)?;
    if let Some(message)=progress.last_error.take(){
        retain_job_error(root,&message)?;
        atomic(&root.join("progress.json"),&progress)?;
    }
    Ok(())
}
#[cfg(test)]
mod recovered_progress_tests {
    use super::*;
    #[test]
    fn successful_recovery_clears_current_error_and_keeps_history(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path();
        atomic(&root.join("progress.json"),&Progress{last_error:Some("old source mismatch".into()),..Default::default()}).unwrap();
        clear_retained_error(root).unwrap();
        let state:Progress=serde_json::from_slice(&std::fs::read(root.join("progress.json")).unwrap()).unwrap();assert!(state.last_error.is_none());
        let history=std::fs::read_dir(root).unwrap().flatten().find(|p|p.file_name().to_string_lossy().starts_with("error-")).unwrap();
        let value:Value=serde_json::from_slice(&std::fs::read(history.path()).unwrap()).unwrap();assert_eq!(value["error"],"old source mismatch");
        clear_retained_error(root).unwrap();assert_eq!(std::fs::read_dir(root).unwrap().count(),2);
    }
}
pub(in crate::service) struct NativeConnectorJobService {
    parent_host_id: String,
    root: PathBuf,
    connector_root: PathBuf,
    agent_root: PathBuf,
    host: Arc<dyn NativeConnectorJobHost>,
    active: Mutex<BTreeSet<String>>,
    gate: Mutex<()>,
}
impl NativeConnectorJobService {
    pub(in crate::service) fn cancel_for_removal(self:&Arc<Self>,connections:&[String])->io::Result<bool> {
        let mut settled=self.cancel_capacity_for_removal(connections)?;
        let state=registry(&self.connector_root,json!({"action":"list"}))?;
        for job in state["jobs"].as_array().into_iter().flatten().filter(|j|connections.iter().any(|c|j["connection_id"]==*c)) {
            if job["detail"]["kind"]=="paired_device"{continue;}
            let Some(id)=job["id"].as_str()else{continue};
            if matches!(job["phase"].as_str(),Some("ready"|"cancelled")){continue;}
            let(_,_,progress)=self.retained(id)?;
            if !progress.cancel_requested {self.cancel(id)?;settled=false;continue;}
            if !progress.cancellation_settled {
                if let Some(error)=progress.last_error {return Err(io::Error::other(format!("Job {id} cleanup remains unconfirmed: {error}")));}
                settled=false;
            }
        }
        Ok(settled)
    }
    /// Withdraw future dispatch after exact local Stop; never claim remote exit.
    pub(in crate::service) fn withdraw_for_removal(&self,connections:&[String],removal:&str)->io::Result<()> {
        let state=registry(&self.connector_root,json!({"action":"list"}))?;
        for job in state["jobs"].as_array().into_iter().flatten().filter(|j|connections.iter().any(|c|j["connection_id"]==*c)) {
            let Some(id)=job["id"].as_str()else{continue};if matches!(job["phase"].as_str(),Some("ready"|"failed"|"cancelled")){continue;}
            let mut detail=job["detail"].clone();detail["owner_removal"]=json!({"id":removal,"remote_cleanup_claimed":false});
            registry(&self.connector_root,json!({"action":"job_advance","id":id,"phase":"cancelled","detail":detail}))?;
        }Ok(())
    }
    pub(in crate::service) fn local_model_choices(&self)->io::Result<Vec<Value>> {
        self.host.local_model_choices()
    }
    pub(in crate::service) fn setup_model_choices(&self)->io::Result<Vec<Value>> {self.host.setup_model_choices()}

    pub(in crate::service) fn validate_slot_draft(&self,connection:&Value,profile:&str,gpu:&str,context:u32)->io::Result<Option<String>> {
        self.host.validate_slot_draft(connection,profile,gpu,context)
    }
    pub(in crate::service) fn slot_profile_bounds(&self,connection:&Value,profile:&str,gpu:&str)->io::Result<Option<Value>> {
        self.host.slot_profile_bounds(connection,profile,gpu)
    }
    pub(in crate::service) fn new(
        parent_host_id: String,
        platform_root: &Path,
        connector_root: PathBuf,
        agent_root: PathBuf,
        host: Arc<dyn NativeConnectorJobHost>,
    ) -> io::Result<Self> {
        let root = platform_root.join("native-connector-jobs");
        match private_fs::create_directory(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let root = Root::open(&root).map_err(error)?;
        if !private_fs::is_owner_private(root.path())? {
            return Err(error(
                "Connector job root requires retained owner-private custody",
            ));
        }
        Ok(Self {
            parent_host_id,
            root: root.path().to_path_buf(),
            connector_root,
            agent_root,
            host,
            active: Mutex::new(BTreeSet::new()),
            gate: Mutex::new(()),
        })
    }
    pub(in crate::service) fn validate_binding(
        &self,
        host: &str,
        platform: &Path,
        connectors: &Path,
        agents: &Path,
    ) -> io::Result<()> {
        let canonical = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if host != self.parent_host_id
            || canonical(&platform.join("native-connector-jobs")) != self.root
            || canonical(connectors) != canonical(&self.connector_root)
            || canonical(agents) != canonical(&self.agent_root)
        {
            return Err(error(
                "Connector job service belongs to another owner, platform or registry authority",
            ));
        }
        Ok(())
    }
    fn job_root(&self, id: &str) -> io::Result<PathBuf> {
        if id.is_empty()
            || id.len() > 96
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        {
            return Err(error("Invalid retained job identity"));
        }
        Ok(self.root.join(id))
    }
    fn connection(&self, id: &str) -> io::Result<(Value, Option<Sha256Digest>)> {
        let state = registry(&self.connector_root, json!({"action":"list"}))?;
        let connection = state["connections"]
            .as_array()
            .and_then(|r| r.iter().find(|r| r["id"] == id && matches!(r["kind"].as_str(),Some("ssh"|"local"))))
            .cloned()
            .ok_or_else(|| error("Select an existing native model-host connector"))?;
        if connection["kind"]=="local" {return Ok((connection,None));}
        let key = connection["configuration"]["key_id"]
            .as_str()
            .ok_or_else(|| error("Select the saved SSH key"))?;
        let key = state["keys"]
            .as_array()
            .and_then(|r| r.iter().find(|r| r["id"] == key))
            .ok_or_else(|| error("SSH key reference is absent"))?;
        Ok((connection, Some(digest(key)?)))
    }
    pub(in crate::service) fn start(
        self: &Arc<Self>,
        connection_id: &str,
        purpose: NativeQualificationPurpose,
        slots: Vec<NativeConnectorSelectedSlot>,
    ) -> io::Result<Value> {
        self.start_linked(connection_id,purpose,slots,None)
    }
    pub(in crate::service) fn start_enabling(self:&Arc<Self>, connection:&str, slots:Vec<NativeConnectorSelectedSlot>, requested:NativeConnectorSelectedSlot)->io::Result<Value> {
        if !slots.iter().any(|s|s.id==requested.id&&s.config_hash==requested.config_hash) {return Err(error("Owner Enable requires its exact saved allocation in Setup"));}
        if let Ok(id)=self.active_connection_job(connection) {
            let (intent,_,progress)=self.retained(&id)?;
            if !progress.cancel_requested && intent.enable_after_setup.as_ref().is_some_and(|s|s.id==requested.id && s.config_hash==requested.config_hash) {
                return Ok(json!({"job_id":id,"phase":"preparing","enable_after_setup":requested.id,"model_started":false}));
            }
        }
        self.start_linked_enabling(connection,NativeQualificationPurpose::Setup,slots,None,Some(requested))
    }
    pub(in crate::service) fn cancel_pending_enable(self:&Arc<Self>, agent:&str)->io::Result<bool> {
        let state=registry(&self.connector_root,json!({"action":"list"}))?;
        let mut cancelled=false;
        for job in state["jobs"].as_array().into_iter().flatten() {
            if matches!(job["phase"].as_str(),Some("ready"|"failed"|"cancelled")) {continue;}
            let Some(id)=job["id"].as_str().filter(|id|self.contains_job(id)) else {continue};
            let (intent,_,_)=self.retained(id)?;
            if intent.enable_after_setup.as_ref().is_some_and(|s|s.id==agent) {self.cancel(id)?;cancelled=true;}
        }
        Ok(cancelled)
    }
    fn start_linked(self:&Arc<Self>,connection_id:&str,purpose:NativeQualificationPurpose,slots:Vec<NativeConnectorSelectedSlot>,capacity_campaign:Option<String>)->io::Result<Value> {
        self.start_linked_enabling(connection_id,purpose,slots,capacity_campaign,None)
    }
    fn start_linked_enabling(self:&Arc<Self>,connection_id:&str,purpose:NativeQualificationPurpose,slots:Vec<NativeConnectorSelectedSlot>,capacity_campaign:Option<String>,enable_after_setup:Option<NativeConnectorSelectedSlot>)->io::Result<Value> {
        let _gate = self.gate.lock().map_err(error)?;
        if let Some(link)=&capacity_campaign {self.validate_capacity_launch_claim(link)?;}

        let (connection, key) = self.connection(connection_id)?;
        let source = self.host.source(&connection, &purpose, &slots)?;
        source.verify()?;
        if let Some(local)=&source.local_transport {local.verify_connection(&connection)?;}else if connection["kind"]!="ssh" {return Err(error("Local connector requires its genuine selected model-host transport"));}
        if slots.len() > 64 {
            return Err(error("Too many selected qualification slots"));
        }
        let job = registry(
            &self.connector_root,
            json!({"action":"job_create","connection_id":connection_id}),
        )?;
        let id = job["id"]
            .as_str()
            .ok_or_else(|| error("Canonical job receipt has no identity"))?;
        let root = self.job_root(id)?;
        private_fs::create_directory(&root)?;
        let intent = NativeConnectorJobIntent {
            version: if source.local_transport.is_some(){2}else{1},
            parent_host_id: self.parent_host_id.clone(),
            job_id: id.into(),
            operation_id: uuid::Uuid::new_v4().to_string(),
            purpose,
            connector_registry_root: self.connector_root.clone(),
            agent_registry_root: self.agent_root.clone(),
            connection_sha256: crate::connectors::configuration_identity(&connection)
                .map_err(error)?,
            connection,
            key_reference_sha256: key,
            selected_slots: slots,
            enable_after_setup,
            capacity_campaign,
            source,
        };
        let pin = atomic(&root.join("intent.json"), &intent)?;
        atomic(&root.join("progress.json"), &Progress::default())?;
        self.advance(&intent, "queued", json!({"intent":pin}))?;
        self.spawn(id)?;
        Ok(json!({"job_id":id,"phase":"queued","model_started":false}))
    }
    fn retained(
        &self,
        id: &str,
    ) -> io::Result<(NativeConnectorJobIntent, NativeSupportingEvidence, Progress)> {
        let root = self.job_root(id)?;
        let path = root.join("intent.json");
        if !private_fs::is_owner_private(&path)? {
            return Err(error("Job intent custody changed"));
        }
        let pin = NativeSupportingEvidence {
            sha256: Sha256Digest::hash(&std::fs::read(&path)?),
            path,
        };
        let intent: NativeConnectorJobIntent = serde_json::from_slice(&read(&pin)?)?;
        if !matches!(intent.version,1|2) || (intent.version==1 && intent.source.local_transport.is_some()) || (intent.version==2 && (intent.key_reference_sha256.is_some()||intent.source.local_transport.is_none()))
            || intent.job_id != id
            || intent.parent_host_id != self.parent_host_id
            || intent.connector_registry_root != self.connector_root
            || intent.agent_registry_root != self.agent_root
        {
            return Err(error("Job belongs to another native host or registry"));
        }
        let job = registry(&self.connector_root, json!({"action":"job_get","id":id}))?;
        if job["connection_id"] != intent.connection["id"]
            || job["detail"]["intent"]["sha256"] != json!(pin.sha256)
        {
            return Err(error(
                "Job intent differs from its canonical retained registry receipt",
            ));
        }
        let progress_path = root.join("progress.json");
        if !private_fs::is_owner_private(&progress_path)? {
            return Err(error("Job progress custody changed"));
        }
        let progress: Progress = serde_json::from_slice(&std::fs::read(progress_path)?)?;
        Ok((intent, pin, progress))
    }
    fn advance(
        &self,
        intent: &NativeConnectorJobIntent,
        phase: &str,
        detail: Value,
    ) -> io::Result<Value> {
        let pin_path = self.job_root(&intent.job_id)?.join("intent.json");
        let pin = NativeSupportingEvidence {
            sha256: digest(intent)?,
            path: pin_path,
        };
        read(&pin)?;
        let mut projected = json!({"operation_id":intent.operation_id,"qualification_purpose":intent.purpose,"intent":pin,"observation":detail});
        for field in [
            "message",
            "error",
            "needs_reconciliation",
            "download_total_bytes",
            "download_bytes",
        ] {
            if let Some(value) = detail.get(field) {
                projected[field] = value.clone();
            }
        }
        project_remote_download_progress(&detail,&mut projected);
        let observed=registry(
            &self.connector_root,
            json!({"action":"job_advance","id":intent.job_id,"phase":phase,"detail":projected}),
        )?;
        if phase!="failed" && detail["needs_reconciliation"]!=true && detail.get("error").is_none(){
            // advance is also called while the actor gate is held during job
            // creation; avoid recursive locking there (the new state has no error).
            if let Ok(_gate)=self.gate.try_lock(){clear_retained_error(&self.job_root(&intent.job_id)?)?;}
        }
        Ok(observed)
    }
    pub(in crate::service) fn contains_job(&self, id: &str) -> bool {
        self.job_root(id)
            .is_ok_and(|root| root.join("intent.json").is_file())
    }
    pub(in crate::service) fn restore_admissions(&self)->io::Result<()> {self.host.restore_admissions()}
    pub(in crate::service) fn source_problems(&self)->io::Result<Value>{
        let path=self.root.parent().ok_or_else(||error("Connector platform root is absent"))?.join("native-connector-catalog/unavailable-current.json");
        match std::fs::read(&path){Ok(bytes)=>serde_json::from_slice(&bytes).map_err(error),Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(json!([])),Err(e)=>Err(e)}
    }
    pub(in crate::service) fn resume(self: &Arc<Self>, id: &str) -> io::Result<Value> {
        if self.contains_capacity_campaign(id){return self.resume_capacity_campaign(id);}
        let _gate = self.gate.lock().map_err(error)?;
        self.retained(id)?;
        self.spawn(id)?;
        Ok(json!({"job_id":id,"resumed":true}))
    }
    pub(in crate::service) fn cancel(self: &Arc<Self>, id: &str) -> io::Result<Value> {
        if self.contains_capacity_campaign(id){return self.cancel_capacity_campaign(id);}
        let (intent, pin, already_settled) = {
            let _gate = self.gate.lock().map_err(error)?;
            let (intent, pin, mut progress) = self.retained(id)?;
            progress.cancel_requested = true;
            atomic(&self.job_root(id)?.join("progress.json"), &progress)?;
            (intent, pin, progress.cancellation_settled)
        };
        // Never hold the actor mutex while the host fences ordinary ingress.
        let fenced = if already_settled {Ok(())} else {self
            .host
            .interrupt_qualification(&intent, &pin, &self.job_root(id)?)};
        let cleanup = self.spawn(id);
        fenced?;
        cleanup?;
        Ok(json!({"job_id":id,"cancel_requested":true}))
    }
    fn active_connection_job(&self, connection: &str) -> io::Result<String> {
        let state = registry(&self.connector_root, json!({"action":"list"}))?;
        state["jobs"]
            .as_array()
            .and_then(|jobs| {
                jobs.iter().find(|job| {
                    job["connection_id"] == connection
                        && job["phase"]
                            .as_str()
                            .is_some_and(|phase| !matches!(phase, "ready" | "failed" | "cancelled"))
                })
            })
            .and_then(|job| job["id"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                error("This connector has no active setup job; start a new explicit Setup")
            })
    }
    pub(in crate::service) fn resume_connection(
        self: &Arc<Self>,
        connection: &str,
    ) -> io::Result<Value> {
        if self.contains_job(connection) {
            return self.resume(connection);
        }
        let id = self.active_connection_job(connection)?;
        self.resume(&id)
    }
    pub(in crate::service) fn cancel_connection(
        self: &Arc<Self>,
        connection: &str,
    ) -> io::Result<Value> {
        if self.contains_job(connection) {
            return self.cancel(connection);
        }
        let id = self.active_connection_job(connection)?;
        self.cancel(&id)
    }
    /// Startup recovery reuses only an existing owner job and immutable intent.
    /// No status/GET path invokes this or manufactures a replacement job.
    fn enabled_ready_runtime(&self, intent: &NativeConnectorJobIntent, root: &Path) -> io::Result<bool> {
        if intent.source.local_transport.is_some() || intent.source.component_transport.is_some() { return Ok(false); }
        let current = registry(&intent.connector_registry_root, json!({"action":"list"}))?;
        if !current["connections"].as_array().into_iter().flatten().any(|c| c["id"] == intent.connection["id"] && c["configuration"] == intent.connection["configuration"]) { return Ok(false); }
        let Some(agents) = crate::agents::inspect_readonly(&intent.agent_registry_root).map_err(error)? else { return Ok(false); };
        let proof_path = root.join("qualification-proof.json");
        let owner_ready=root.join("owner-ready.json");
        if owner_ready.try_exists()? {
            let value:Value=serde_json::from_slice(&std::fs::read(owner_ready)?)?;
            return Ok(value["variants"].as_array().into_iter().flatten().any(|v|v["startup"]["agents"].as_array().into_iter().flatten().any(|a|agents["agents"].as_array().into_iter().flatten().any(|row|row["id"]==a["agent_id"]&&row["enabled"]==true))));
        }
        let proof: Value = serde_json::from_slice(&std::fs::read(proof_path)?)?;
        Ok(ready_trials_enabled(&proof, &agents))
    }

    pub(in crate::service) fn recover(self: &Arc<Self>) -> io::Result<usize> {
        let state = registry(&self.connector_root, json!({"action":"list"}))?;
        let mut unavailable=BTreeSet::new();
        let mut resumed = 0;
        // Fence all retained pending qualifications before any asynchronous
        // recovery starts or owner ingress is served. This includes a proof
        // whose model retired before the admission journal was created.
        for job in state["jobs"].as_array().into_iter().flatten() {
            if job["detail"]["kind"]=="paired_device"{continue;}
            if job["phase"] == "ready" {
                if let Some(id) = job["id"].as_str() {
                    if let Ok((intent, _pin, progress)) = self.retained(id) {
                        if progress.cancel_requested {
                            if !progress.cancellation_settled { self.spawn(id)?; resumed += 1; }
                            continue;
                        }
                        let enabled=match self.enabled_ready_runtime(&intent,&self.job_root(id)?){Ok(enabled)=>enabled,Err(error)=>{self.host.report_source_problem(id,&error.to_string());continue;}};
                        if !progress.cancel_requested && enabled {
                            // An offline saved host must not block the desktop or another
                            // host's reconnect. Restore exact custody in a separate worker;
                            // completed trials and installation are never replayed.
                            let service = self.clone();
                            let job_id = id.to_owned();
                            std::thread::Builder::new().name(format!("connector-ready-recovery-{id}")).spawn(move || {
                                let result = service.spawn(&job_id);
                                if let Err(error) = result {
                                    if let Ok(root) = service.job_root(&job_id) {
                                        let _ = atomic(&root.join("runtime-recovery-error.json"), &json!({"job_id":job_id,"error":error.to_string(),"qualification_preserved":true}));
                                    }
                                }
                            })?;
                        }
                    }
                }
                continue;
            }
            if job["phase"].as_str().is_none_or(|p|p=="cancelled") {continue;}
            let Some(id)=job["id"].as_str() else{continue};
            if let Ok((intent,pin,progress))=self.retained(id) {
                if progress.cancel_requested&&progress.cancellation_settled {continue;}
                if job["phase"]!="failed"||(progress.cancel_requested&&!progress.cancellation_settled) {
                    if let Err(error)=self.host.restore_qualification_fence(&intent,&pin,&self.job_root(id)?){self.host.report_source_problem(id,&error.to_string());unavailable.insert(id.to_owned());continue;}
                }
            }
        }
        for job in state["jobs"].as_array().into_iter().flatten() {
            if job["detail"]["kind"]=="paired_device"{continue;}
            if job["phase"]
                .as_str()
                .is_none_or(|p| matches!(p, "ready" | "cancelled"))
            {
                continue;
            }
            let Some(id) = job["id"].as_str() else {
                continue;
            };
            if unavailable.contains(id){continue;}
            // A crash before the canonical intent pin was published cannot be
            // interpreted as authority to reconstruct or replay installation.
            if self.retained(id).is_ok_and(|(_, _, progress)| {
                job["phase"] != "failed"
                    || (progress.cancel_requested && !progress.cancellation_settled)
            }) {
                match self.spawn(id){Ok(())=>resumed+=1,Err(error)=>self.host.report_source_problem(id,&error.to_string())}
            }
        }
        self.recover_capacity_campaigns()?;
        Ok(resumed)
    }
    fn spawn(self: &Arc<Self>, id: &str) -> io::Result<()> {
        let (intent,pin,progress)=self.retained(id)?;
        if !(progress.cancel_requested&&progress.cancellation_settled) {
            self.host.restore_qualification_fence(&intent,&pin,&self.job_root(id)?)?;
        }
        let mut active = self.active.lock().map_err(error)?;
        if !active.insert(id.into()) {
            return Ok(());
        }
        let service = self.clone();
        let id = id.to_owned();
        let cleanup = id.clone();
        if let Err(e) = std::thread::Builder::new()
            .name(format!("connector-job-{id}"))
            .spawn(move || {
                let result = service.run(&id);
                if let Err(e) = result {
                    if let Ok((intent, _, mut p)) = service.retained(&id) {
                        if let Ok(_gate) = service.gate.lock() {
                            if let Ok((_, _, mut current)) = service.retained(&id) {
                                current.last_error = Some(e.to_string());
                                if let Ok(root)=service.job_root(&id){let _=retain_job_error(&root,&e.to_string());}
                                let _ = atomic(
                                    &service.job_root(&id).unwrap().join("progress.json"),
                                    &current,
                                );
                            }
                        }
                        let job =
                            registry(&service.connector_root, json!({"action":"job_get","id":id}));
                        if let Ok(job) = job {
                            let phase = job["phase"].as_str().unwrap_or("queued");
                            if !matches!(phase, "ready" | "failed" | "cancelled") {
                                let _ = service.advance(
                                    &intent,
                                    phase,
                                    json!({"needs_reconciliation":true,"message":e.to_string()}),
                                );
                            }
                        }
                    }
                }
                if let Ok(mut active) = service.active.lock() {
                    active.remove(&id);
                }
            })
        {
            active.remove(&cleanup);
            return Err(e);
        }
        Ok(())
    }
    fn run(&self, id: &str) -> io::Result<()> {
        loop {
            let (intent, pin, mut progress) = {
                let _gate = self.gate.lock().map_err(error)?;
                self.retained(id)?
            };
            let job = registry(&self.connector_root, json!({"action":"job_get","id":id}))?;
            let phase = job["phase"]
                .as_str()
                .ok_or_else(|| error("Job phase absent"))?;
            // An owner must be able to cancel a rejected source before setup
            // dispatched anything. Do not reopen that broken source to prove
            // absence already established by the persisted pre-effect intent.
            if phase == "queued" && progress.cancel_requested
                && !progress.install_requested && !progress.remote_settled
                && intent.purpose == NativeQualificationPurpose::Setup
                && !self.job_root(id)?.join("qualification.json").try_exists()?
            {
                let _gate = self.gate.lock().map_err(error)?;
                let (_, _, mut current) = self.retained(id)?;
                if current.cancel_requested && !current.install_requested && !current.remote_settled {
                    self.host.release_pre_dispatch_fence(&intent,&pin,&self.job_root(id)?)?;
                    current.cancellation_settled = true;
                    current.last_error = None;
                    atomic(&self.job_root(id)?.join("progress.json"), &current)?;
                    self.advance(&intent, "cancelled", json!({"installation_started":false,"cancelled_before_dispatch":true}))?;
                    return Ok(());
                }
                continue;
            }
            // Completed qualification already promoted its reservations. Engine
            // retirement preserves that proof and must not use the cancelled-
            // trial reservation finalizer (which deliberately rejects Ready).
            if phase == "ready" && progress.cancellation_settled { return Ok(()); }
            // Historical settled cancellations may predate reservation cleanup.
            // Re-enter only the typed metadata finalizer, never model/fence work.
            if progress.cancel_requested&&progress.cancellation_settled&&matches!(phase,"verifying"|"failed"|"cancelled"|"ready") {
                self.host.finalize_cancelled_qualification(&intent,&pin,&self.job_root(id)?)?;
                if phase=="verifying" {self.advance(&intent,"cancelled",json!({"qualification_stopped":true,"retained_cleanup":true}))?;}
                return Ok(());
            }
            if phase == "cancelled" || (phase == "ready" && !progress.cancel_requested)
                || (phase == "failed" && !progress.cancel_requested)
            {
                return Ok(());
            }
            // Cleanup is bound to the retained job, even if the owner changed
            // or removed its current connector. It never reruns qualification.
            if progress.cancel_requested && matches!(phase, "verifying" | "failed" | "ready") {
                if self
                    .host
                    .cancel_qualification(&intent, &pin, &self.job_root(id)?)?
                {
                    let _gate = self.gate.lock().map_err(error)?;
                    let (_, _, mut current) = self.retained(id)?;
                    current.cancellation_settled = true;
                    atomic(&self.job_root(id)?.join("progress.json"), &current)?;
                    drop(_gate);
                    if phase != "ready" {
                        self.host.finalize_cancelled_qualification(&intent,&pin,&self.job_root(id)?)?;
                    }
                    if phase == "verifying" {
                        self.advance(&intent, "cancelled", json!({"qualification_stopped":true}))?;
                    }
                    // Preserve the retained qualification outcome (Ready or
                    // Failed). Cancelling its exact engine generation must
                    // neither erase its proof nor rerun qualification.
                    return Ok(());
                }
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            let (connection, key) = self.connection(
                intent.connection["id"]
                    .as_str()
                    .ok_or_else(|| error("Connection identity missing"))?,
            )?;
            if crate::connectors::configuration_identity(&connection).map_err(error)?
                != intent.connection_sha256
                || key != intent.key_reference_sha256
            {
                return Err(error(
                    "Saved connector or SSH key reference changed; no remote action was repeated",
                ));
            }
            intent.source.verify()?;
            if phase != "verifying"
                && !progress.cancel_requested
                && intent.purpose != NativeQualificationPurpose::Setup
            {
                let stages = [
                    "queued",
                    "connecting",
                    "inspecting",
                    "preparing",
                    "installing",
                    "starting",
                    "verifying",
                ];
                let at = stages
                    .iter()
                    .position(|p| *p == phase)
                    .ok_or_else(|| error("Invalid qualification phase"))?;
                for next in &stages[at + 1..] {
                    self.advance(&intent,next,json!({"operation":"qualify_existing_native_runtime","installation_started":false}))?;
                }
                continue;
            }
            if phase == "verifying" && !progress.cancel_requested {
                match self.host.qualify(&intent, &pin, &self.job_root(id)?)? {
                    NativeConnectorQualificationObservation::Pending { detail } => {
                        self.advance(&intent, "verifying", detail)?;
                    }
                    NativeConnectorQualificationObservation::Ready { readiness, profile_sha256 } => {
                        let _gate=self.gate.lock().map_err(error)?;
                        if self.retained(id)?.2.cancel_requested {continue;}
                        read(&readiness)?;
                        self.host.activate_prepared_slot(&intent)?;
                        registry(&self.connector_root,json!({"action":"job_advance","id":id,"phase":"ready","detail":{"operation_id":intent.operation_id,"qualification_purpose":intent.purpose,"intent":pin,"setup_ready":true,"model_ready":true,"connector_ready":true,"readiness":readiness,"profile_sha256":profile_sha256,"full_platform_verified":false}}))?;
                        clear_retained_error(&self.job_root(id)?)?;
                        return Ok(());
                    }
                    NativeConnectorQualificationObservation::Verified {
                        verification,
                        successful_turn,
                        profile_sha256,
                    } => {
                        let _gate = self.gate.lock().map_err(error)?;
                        if self.retained(id)?.2.cancel_requested {
                            continue;
                        }
                        read(&verification)?;
                        if successful_turn == 0
                            || profile_sha256 == Sha256Digest::from_bytes([0; 32])
                        {
                            return Err(error(
                                "Qualification lacks its actual successful turn/profile proof",
                            ));
                        }
                        self.host
                            .verify_qualification(&intent, &pin, &verification)?;
                        let detail = json!({"operation_id":intent.operation_id,"qualification_purpose":intent.purpose,"intent":pin,"verification":verification,"full_platform_verified":true,"successful_turn":successful_turn,"profile_sha256":profile_sha256});
                        registry(
                            &self.connector_root,
                            json!({"action":"job_advance","id":id,"phase":"ready","detail":detail}),
                        )?;
                        clear_retained_error(&self.job_root(id)?)?;
                        return Ok(());
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            let observed = self.host.remote(
                &intent.source,
                &intent.connection,
                &intent.operation_id,
                NativeRemoteSetupAction::Status,
            )?;
            if observed.state == NativeRemoteSetupState::Absent && observed.definitive != Some(true)
            {
                return Err(error("Remote process absence was not definitive"));
            }
            atomic(
                &self.job_root(id)?.join("remote-observation.json"),
                &observed,
            )?;
            if progress.cancel_requested {
                if matches!(
                    observed.state,
                    NativeRemoteSetupState::Absent | NativeRemoteSetupState::Settled
                ) {
                    self.advance(&intent, "cancelled", json!({"remote":observed}))?;
                    return Ok(());
                }
                let result = self.host.remote(
                    &intent.source,
                    &intent.connection,
                    &intent.operation_id,
                    NativeRemoteSetupAction::Cancel,
                )?;
                atomic(&self.job_root(id)?.join("cancel-observation.json"), &result)?;
            } else {
                match observed.state {
                    NativeRemoteSetupState::Absent | NativeRemoteSetupState::Preparing
                        if observed.state == NativeRemoteSetupState::Absent
                            || (observed.spawn_intent == Some(false) && observed.process.is_none()) => {
                        // Remote definitive absence proves no preparing/spawn
                        // journal exists. Reuse only this identical operation;
                        // the adapter durably records intent before staging or
                        // Popen and deduplicates same-operation Install.
                        // Preparing without spawn intent is also resumable:
                        // status held that operation's lock, so staging is no
                        // longer running. The adapter checks the same bundle
                        // before continuing the same pre-spawn operation.
                        let stages = [
                            "queued",
                            "connecting",
                            "inspecting",
                            "preparing",
                            "installing",
                        ];
                        let at = stages.iter().position(|p| *p == phase).ok_or_else(|| {
                            error("Remote install disappeared after setup advanced")
                        })?;
                        for next in &stages[at + 1..] {
                            self.advance(&intent, next, json!({"remote":observed}))?;
                        }
                        {
                            let _gate = self.gate.lock().map_err(error)?;
                            let (_, _, current) = self.retained(id)?;
                            if current.cancel_requested {
                                continue;
                            }
                            let mut current = current;
                            current.install_requested = true;
                            atomic(&self.job_root(id)?.join("progress.json"), &current)?;
                        }
                        let launched = self.host.remote(
                            &intent.source,
                            &intent.connection,
                            &intent.operation_id,
                            NativeRemoteSetupAction::Install,
                        )?;
                        atomic(
                            &self.job_root(id)?.join("install-observation.json"),
                            &launched,
                        )?;
                    }
                    NativeRemoteSetupState::Settled => {
                        if observed.result.as_ref().is_none_or(|v| {
                            v.get("status").and_then(Value::as_str) != Some("installed")
                                || v.get("installer_exit_code").and_then(Value::as_i64) != Some(0)
                        }) {
                            self.advance(&intent, "failed", json!({"remote":observed}))?;
                            return Ok(());
                        }
                        {
                            let _gate = self.gate.lock().map_err(error)?;
                            let (_, _, mut current) = self.retained(id)?;
                            current.remote_settled = true;
                            atomic(&self.job_root(id)?.join("progress.json"), &current)?;
                        }
                        let stages = [
                            "queued",
                            "connecting",
                            "inspecting",
                            "preparing",
                            "installing",
                            "starting",
                            "verifying",
                        ];
                        let at = stages
                            .iter()
                            .position(|p| *p == phase)
                            .ok_or_else(|| error("Invalid setup phase"))?;
                        for next in &stages[at + 1..] {
                            self.advance(&intent, next, json!({"remote":observed}))?;
                        }
                    }
                    NativeRemoteSetupState::NeedsReconciliation => {
                        return Err(error(
                            "Remote setup retained ambiguous process custody; resume cannot replay it",
                        ));
                    }
                    _ => {
                        self.advance(&intent, phase, json!({"remote":observed}))?;
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
