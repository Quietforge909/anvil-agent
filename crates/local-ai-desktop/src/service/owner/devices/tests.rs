use super::*;
use std::sync::Arc;

pub(super) fn fixture(host: &str) -> (tempfile::TempDir, Arc<OwnerApi>) {
    let temp = tempfile::tempdir().unwrap();
    let control = temp.path().join("control");
    let metadata = control.join("owner-ui");
    let platform = temp.path().join("platform");
    for path in [&control, &metadata, &platform] {
        private_fs::create_directory(path).unwrap();
    }
    let registry =
        crate::owner_ui_registry::OwnerUiRegistry::open(&metadata, &platform, host).unwrap();
    let owner = Arc::new(OwnerApi::new(registry, host.into(), platform, control));
    owner
        .attach_device_listener(Arc::downgrade(&owner))
        .unwrap();
    (temp, owner)
}
pub(super) fn call(owner: &OwnerApi, value: Value) -> Value {
    let (status, value) = owner.devices_control("POST", &serde_json::to_vec(&value).unwrap());
    assert_eq!(status, 200, "{value}");
    value
}
fn package(owner: &OwnerApi, peer: &str, permissions: Value) -> Value {
    call(
        owner,
        json!({"action":"identity","name":"Owner desktop","endpoint":"http://127.0.0.1:4391"}),
    );
    call(owner,json!({"action":"invite","peer_host_id":peer,"peer_name":"Laptop","permissions":permissions}))["pair_package"].clone()
}

#[test]
fn pairing_does_not_share_master_credential_and_grants_default_to_off() {
    let (_temp, a) = fixture("A");
    let (_other, b) = fixture("B");
    let invite = package(&a, "B", json!({}));
    let token = invite["credential"].as_str().unwrap();
    let authorized = a
        .device_peer_authorized(token)
        .unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(authorized.permissions, DevicePermissions::default());
    assert!(
        !serde_json::to_string(&a.devices_control("GET", b"").1)
            .unwrap()
            .contains(token)
    );
    call(&b, json!({"action":"import_pair","package":invite}));
    let state = b.devices_control("GET", b"").1;
    assert_eq!(state["devices"][0]["outgoing_paired"], true);
    assert_eq!(state["devices"][0]["incoming_paired"], false);
    assert_eq!(state["devices"][0]["granted"]["execution_control"], false);
    assert!(a.device_peer_authorized(&"0".repeat(64)).is_err());
}

#[test]
fn revoking_or_disabling_peer_immediately_blocks_new_scoped_requests() {
    let (_temp, a) = fixture("A");
    let invite = package(&a, "B", json!({"remote_inference":true}));
    let token = invite["credential"].as_str().unwrap();
    let peer = a.devices_control("GET", b"").1["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, value) = a.device_peer_control("POST", "/api/device-peer/status", token, b"{}");
    assert_eq!(status, 200);
    assert_eq!(value["permissions"]["remote_inference"], true);
    assert_eq!(
        a.device_peer_control("POST", "/api/device-peer/control", token, b"{}")
            .0,
        403
    );
    call(&a, json!({"action":"update","id":peer,"enabled":false}));
    assert!(a.device_peer_authorized(token).is_err());
    call(
        &a,
        json!({"action":"update","id":peer,"enabled":true,"permissions":{}}),
    );
    assert_eq!(
        a.device_peer_authorized(token)
            .unwrap_or_else(|e| panic!("{e:?}"))
            .permissions,
        DevicePermissions::default()
    );
    call(&a, json!({"action":"remove","id":peer}));
    assert!(a.device_peer_authorized(token).is_err());
}

#[test]
fn owner_manage_does_not_allow_peer_grant_escalation_or_master_api_fallback() {
    let (_temp, a) = fixture("A");
    let invite = package(
        &a,
        "B",
        json!({"owner_manage":true,"execution_control":true}),
    );
    let token = invite["credential"].as_str().unwrap();
    for route in [
        "/api/native/devices",
        "/api/device-peer/invite",
        "/api/device-peer/owner",
    ] {
        assert_eq!(a.device_peer_control("POST", route, token, b"{}").0, 403);
    }
    let (status, _) = a.device_peer_control(
        "POST",
        "/api/device-peer/control",
        token,
        &serde_json::to_vec(&json!({"route":"/api/native/devices","request":{"action":"invite"}}))
            .unwrap(),
    );
    assert_eq!(status, 403);
}

#[test]
fn endpoint_cannot_hide_credentials_or_redirect_peer_credentials_to_a_path() {
    for endpoint in ["http://127.0.0.1:4391", "https://host.tail123.ts.net:443/"] {
        assert!(endpoint_url(endpoint).is_ok());
    }
    for endpoint in [
        "file:///C:/data",
        "http://user:password@host:80",
        "http://host/api/native/owner",
        "http://host/?token=secret",
    ] {
        assert!(endpoint_url(endpoint).is_err(), "{endpoint}");
    }
}

#[test]
fn peer_listener_only_exposes_scoped_routes_and_actual_pair_transport_works() {
    let (_temp, a) = fixture("A");
    let (_other, b) = fixture("B");
    let port = {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    };
    let address = format!("127.0.0.1:{port}");
    call(
        &a,
        json!({"action":"identity","name":"A","endpoint":format!("http://{address}")}),
    );
    call(&a, json!({"action":"listen","address":address}));
    let invite = call(
        &a,
        json!({"action":"invite","peer_host_id":"B","peer_name":"B","permissions":{}}),
    )["pair_package"]
        .clone();
    call(&b, json!({"action":"import_pair","package":invite}));
    let peer = b.devices_control("GET", b"").1["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let probe = call(&b, json!({"action":"probe","id":peer}));
    assert_eq!(probe["remote"]["host_id"], "A");
    call(&a, json!({"action":"listen","address":null}));
}

#[test]
fn device_export_includes_real_selected_binary_files_and_keeps_other_project_private() {
    let (temp, a) = fixture("A");
    let (_other, b) = fixture("B");
    let source = temp.path().join("project");
    private_fs::create_directory(&source).unwrap();
    std::fs::write(source.join("scene.cs"), b"class Scene {}\n").unwrap();
    std::fs::write(source.join("image.png"), [137, 80, 78, 71]).unwrap();
    let project = a
        .registry
        .lock()
        .unwrap()
        .create_project(crate::owner_ui_registry::NewProject {
            id: "selected-project".into(),
            host_id: "A".into(),
            name: "Scene".into(),
            root: source,
            source_project_id: None,
        })
        .unwrap();
    let key = uuid::Uuid::now_v7().to_string();
    let export = call(
        &a,
        json!({"action":"export_bundle","id":key,"mode":"copy","selection":{"project_id":project.id}}),
    );
    assert_eq!(export["files"], 2);
    let store = DeviceStore::open(&a.control_root).unwrap();
    let stage = store.root.join("exports").join(&key);
    let manifest: bundle::PortableBundleManifest =
        serde_json::from_slice(&std::fs::read(stage.join("manifest.json")).unwrap()).unwrap();
    assert!(manifest.chats.is_empty());
    assert!(manifest.memory.is_empty());
    assert!(
        manifest
            .files
            .iter()
            .any(|file| file.path == "project/image.png")
    );
    assert!(
        b.registry
            .lock()
            .unwrap()
            .projects(false)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn selected_bundle_crosses_scoped_http_and_imports_without_starting_a_model() {
    let (temp, a) = fixture("A");
    let (other, b) = fixture("B");
    let port = {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    };
    call(
        &b,
        json!({"action":"identity","name":"B","endpoint":format!("http://127.0.0.1:{port}")}),
    );
    call(
        &b,
        json!({"action":"listen","address":format!("127.0.0.1:{port}")}),
    );
    let invite=call(&b,json!({"action":"invite","peer_host_id":"A","peer_name":"A","permissions":{"owner_manage":true}}))["pair_package"].clone();
    call(&a, json!({"action":"import_pair","package":invite}));
    let peer = a.devices_control("GET", b"").1["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let project_root = temp.path().join("source");
    private_fs::create_directory(&project_root).unwrap();
    std::fs::write(project_root.join("scene.cs"), b"class Scene {}\n").unwrap();
    let binary = vec![137_u8; 900_000];
    std::fs::write(project_root.join("texture.png"), &binary).unwrap();
    a.registry
        .lock()
        .unwrap()
        .create_project(crate::owner_ui_registry::NewProject {
            id: "selected-project".into(),
            host_id: "A".into(),
            name: "Drone source".into(),
            root: project_root.clone(),
            source_project_id: None,
        })
        .unwrap();
    let key = uuid::Uuid::now_v7().to_string();
    call(
        &a,
        json!({"action":"export_bundle","id":key,"mode":"copy","selection":{"project_id":"selected-project"}}),
    );
    call(&a, json!({"action":"send_bundle","id":key,"peer_id":peer}));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = call(&b, json!({"action":"transfers"}));
        if snapshot["transfers"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["id"] == key && r["state"] == "ready"))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "transfer did not settle: receiver={snapshot}; source={}",
            call(&a, json!({"action":"transfers"}))
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let destination = other.path().join("copied-project");
    let imported = call(
        &b,
        json!({"action":"import_bundle","id":key,"destination":destination,"unique_folder":false}),
    );
    assert_eq!(imported["model_started"], false);
    assert_eq!(imported["transfer"]["state"], "imported");
    assert_eq!(
        std::fs::read(destination.join("scene.cs")).unwrap(),
        b"class Scene {}\n"
    );
    assert_eq!(
        std::fs::read(destination.join("texture.png")).unwrap(),
        binary
    );
    assert!(project_root.join("scene.cs").is_file());
    assert!(b.registry.lock().unwrap().chats(true).unwrap().is_empty());
    call(&b, json!({"action":"listen","address":null}));
}

#[test]
fn transfer_fence_is_explicit_and_scoped_to_the_selected_chat() {
    let (_temp, a) = fixture("A");
    let store = DeviceStore::open(&a.control_root).unwrap();
    assert!(a.device_chat_resume_allowed("C1").is_ok());
    store
        .db
        .execute("INSERT INTO fences VALUES('C1','chosen-transfer')", [])
        .unwrap();
    assert!(a.device_chat_resume_allowed("C1").is_err());
    assert!(a.device_chat_resume_allowed("C2").is_ok());
    store
        .db
        .execute("DELETE FROM fences WHERE chat='C1'", [])
        .unwrap();
    assert!(a.device_chat_resume_allowed("C1").is_ok());
}

#[test]
fn open_workspace_credential_is_returned_only_by_explicit_owner_action() {
    let (_temp, a) = fixture("A");
    let (_other, b) = fixture("B");
    let package = package(&a, "B", json!({"execution_control":true}));
    let token = package["credential"].as_str().unwrap().to_owned();
    call(&b, json!({"action":"import_pair","package":package}));
    let state = b.devices_control("GET", b"").1;
    let id = state["devices"][0]["id"].as_str().unwrap();
    assert!(!state.to_string().contains(&token));
    let opened = call(&b, json!({"action":"open_peer","id":id}));
    assert!(
        opened["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/#device_connect={token}"))
    );
    assert_eq!(opened["model_started"], false);
    call(&b, json!({"action":"update","id":id,"enabled":false}));
    assert_eq!(
        b.devices_control(
            "POST",
            &serde_json::to_vec(&json!({"action":"open_peer","id":id})).unwrap()
        )
        .0,
        422
    );
}
#[test]
fn existing_corrupt_transfer_database_cannot_silently_remove_a_chat_fence() {
    let (_temp, a) = fixture("A");
    let path = a.control_root.join("device-sharing/devices.sqlite3");
    std::fs::write(path, b"corrupt existing transfer state").unwrap();
    let error = a.device_chat_resume_allowed("selected-chat").unwrap_err();
    assert!(error.to_string().contains("selected-chat"));
}

#[test]
fn selecting_a_parent_folder_never_exports_native_control_credentials() {
    let (temp, owner) = fixture("A");
    let parent = temp.path().canonicalize().unwrap();
    std::fs::write(
        parent.join("owner-project-file.txt"),
        b"keep ordinary owner project data",
    )
    .unwrap();
    let secret = b"synthetic-native-owner-master-secret";
    std::fs::write(owner.control_root.join("native-service.key"), secret).unwrap();
    let project = owner
        .registry
        .lock()
        .unwrap()
        .create_project(crate::owner_ui_registry::NewProject {
            id: "parent-project".into(),
            host_id: "A".into(),
            name: "Parent".into(),
            root: parent,
            source_project_id: None,
        })
        .unwrap();
    let key = uuid::Uuid::now_v7().to_string();
    let result = call(
        &owner,
        json!({"action":"export_bundle","id":key,"mode":"copy","selection":{"project_id":project.id}}),
    );
    assert!(result["excluded"].as_array().unwrap().iter().any(|value| {
        value
            .as_str()
            .unwrap()
            .contains("native runtime credentials/control")
    }));
    let store = DeviceStore::open(&owner.control_root).unwrap();
    let stage = store.root.join("exports").join(&key);
    let manifest: bundle::PortableBundleManifest =
        serde_json::from_slice(&std::fs::read(stage.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest
            .files
            .iter()
            .any(|file| file.path == "project/owner-project-file.txt")
    );
    assert!(
        !manifest
            .files
            .iter()
            .any(|file| file.path.starts_with("project/control/"))
    );
    for file in &manifest.files {
        assert_ne!(
            std::fs::read(bundle::payload_path(&stage, file)).unwrap(),
            secret
        );
    }
}

#[test]
fn authenticated_probe_refreshes_changed_remote_permissions_without_granting_local_access() {
    let (_temp, a) = fixture("A");
    let (_other, b) = fixture("B");
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    drop(socket);
    call(
        &a,
        json!({"action":"identity","name":"A","endpoint":format!("http://{address}")}),
    );
    call(&a, json!({"action":"listen","address":address}));
    let invite = call(
        &a,
        json!({"action":"invite","peer_host_id":"B","peer_name":"B","permissions":{}}),
    )["pair_package"]
        .clone();
    call(&b, json!({"action":"import_pair","package":invite}));
    let source_id = a.devices_control("GET", b"").1["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let target_id = b.devices_control("GET", b"").1["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    call(
        &a,
        json!({"action":"update","id":source_id,"permissions":{"remote_inference":true,"execution_control":true}}),
    );
    let result = call(&b, json!({"action":"probe","id":target_id}));
    assert_eq!(result["device"]["available"]["remote_inference"], true);
    assert_eq!(result["device"]["available"]["execution_control"], true);
    assert_eq!(result["device"]["granted"]["remote_inference"], false);
    assert_eq!(
        b.devices_control("GET", b"").1["devices"][0]["available"]["remote_inference"],
        true
    );
    call(
        &a,
        json!({"action":"update","id":source_id,"permissions":{}}),
    );
    let result = call(&b, json!({"action":"probe","id":target_id}));
    assert_eq!(result["device"]["available"]["remote_inference"], false);
    call(&a, json!({"action":"listen","address":null}));
}
