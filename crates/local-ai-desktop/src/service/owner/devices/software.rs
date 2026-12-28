use super::{DeviceAuthorization, DeviceStore, OwnerApi, Reply, Result, response, transport};
use base64::{Engine, engine::general_purpose::STANDARD};
use local_ai_core::Sha256Digest;
use local_ai_host::private_fs;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

const CHUNK: usize = 384 * 1024;
const MAX_BACKEND: u64 = 1024 * 1024 * 1024;
const BACKEND: &str = "local-ai-desktop-backend.exe";

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    bytes: u64,
    sha256: Sha256Digest,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    platform: String,
    members: Vec<Member>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Packet {
    Begin {
        manifest: Manifest,
    },
    Chunk {
        id: String,
        member: usize,
        offset: u64,
        data: String,
    },
    Finish {
        id: String,
    },
}

fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn validate(manifest: &Manifest) -> Result<()> {
    if manifest.platform != platform() || !cfg!(windows) {
        return Err("This update is for a different desktop platform".into());
    }
    let mut names = std::collections::BTreeSet::new();
    let mut asset_bytes = 0;
    for member in &manifest.members {
        if !names.insert(member.name.as_str()) {
            return Err("Duplicate software file".into());
        }
        if member.name == BACKEND {
            if member.bytes == 0 || member.bytes > MAX_BACKEND {
                return Err("Invalid desktop backend size".into());
            }
        } else {
            let asset = member
                .name
                .strip_prefix("assets/")
                .ok_or("Unexpected software path")?;
            if !crate::frontend_assets::DESKTOP_ASSET_PATHS.contains(&asset)
                || member.bytes > crate::frontend_assets::MAX_FRONTEND_ASSET_BYTES
            {
                return Err("Unexpected desktop asset".into());
            }
            asset_bytes += member.bytes;
        }
    }
    if !names.contains(BACKEND)
        || !names.contains("assets/index.html")
        || asset_bytes > crate::frontend_assets::MAX_FRONTEND_INVENTORY_BYTES
    {
        return Err("The software update is incomplete or too large".into());
    }
    Ok(())
}

fn identifier(manifest: &Manifest) -> Result<String> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(manifest)?).to_string())
}

fn directory(path: &Path) -> Result<()> {
    if !path.exists() {
        if let Err(error) = private_fs::create_directory(path) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
    }
    Ok(())
}

fn staging(store: &DeviceStore, peer: &str, id: &str) -> Result<PathBuf> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || uuid::Uuid::parse_str(peer).is_err()
    {
        return Err("Invalid software transfer identity".into());
    }
    let root = store.root.join("software-updates");
    directory(&root)?;
    let peer = root.join(peer);
    directory(&peer)?;
    let stage = peer.join(id);
    directory(&stage)?;
    Ok(stage)
}

fn retained_manifest(stage: &Path) -> Result<Manifest> {
    Ok(serde_json::from_slice(&fs::read(
        stage.join("manifest.json"),
    )?)?)
}

fn digest(path: &Path) -> Result<Sha256Digest> {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0; CHUNK];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(Sha256Digest::from_bytes(hash.finalize().into()))
}

fn destination(stage: &Path, member: &Member) -> Result<PathBuf> {
    let path = stage.join(&member.name);
    if let Some(asset) = member.name.strip_prefix("assets/") {
        let assets = stage.join("assets");
        directory(&assets)?;
        if let Some((subdir, _)) = asset.split_once('/') {
            directory(&assets.join(subdir))?;
        }
    }
    Ok(path)
}

fn receive(store: &DeviceStore, peer: &str, packet: Packet) -> Result<Value> {
    let _lock = RECEIVE.lock().map_err(|_| "Software staging unavailable")?;
    match packet {
        Packet::Begin { manifest } => {
            validate(&manifest)?;
            let id = identifier(&manifest)?;
            let stage = staging(store, peer, &id)?;
            let pin = stage.join("manifest.json");
            if pin.exists() {
                if retained_manifest(&stage)? != manifest {
                    return Err("The retained software manifest differs".into());
                }
            } else {
                let mut file = private_fs::create_file(&pin, false)?;
                file.write_all(&serde_json::to_vec(&manifest)?)?;
                file.sync_all()?;
            }
            let received = manifest
                .members
                .iter()
                .map(|member| fs::metadata(stage.join(&member.name)).map_or(0, |m| m.len()))
                .collect::<Vec<_>>();
            Ok(json!({"id":id,"received":received,"ready":stage.join("ready").exists()}))
        }
        Packet::Chunk {
            id,
            member,
            offset,
            data,
        } => {
            let stage = staging(store, peer, &id)?;
            let manifest = retained_manifest(&stage)?;
            let member = manifest
                .members
                .get(member)
                .ok_or("Unknown software file")?;
            let bytes = STANDARD.decode(data)?;
            let end = offset
                .checked_add(bytes.len() as u64)
                .ok_or("Invalid update offset")?;
            if bytes.is_empty() || bytes.len() > CHUNK || end > member.bytes {
                return Err("Invalid software transfer chunk".into());
            }
            let path = destination(&stage, member)?;
            super::bundle::receive_chunk(&path, offset, &bytes, member.bytes)?;
            Ok(json!({"received":end}))
        }
        Packet::Finish { id } => {
            let stage = staging(store, peer, &id)?;
            if stage.join("ready").exists() {
                return Ok(json!({"id":id,"ready":true}));
            }
            let manifest = retained_manifest(&stage)?;
            for member in manifest.members {
                let path = destination(&stage, &member)?;
                if member.bytes == 0 && !path.exists() {
                    private_fs::create_file(&path, false)?.sync_all()?;
                }
                if fs::metadata(&path)?.len() != member.bytes || digest(&path)? != member.sha256 {
                    return Err(format!("Software transfer incomplete: {}", member.name).into());
                }
            }
            crate::frontend_assets::FrontendAssets::open(&stage.join("assets"))?;
            if !stage.join("ready").exists() {
                private_fs::create_file(&stage.join("ready"), false)?.sync_all()?;
            }
            Ok(json!({"id":id,"ready":true}))
        }
    }
}

fn send(
    store: &DeviceStore,
    peer_id: &str,
    assets: &crate::frontend_assets::FrontendAssets,
) -> Result<Value> {
    let peer = store.peer(peer_id)?;
    if !peer.available.software_updates {
        return Err("The paired device must allow software updates".into());
    }
    let exe = std::env::current_exe()?;
    let mut paths = vec![exe.clone()];
    let mut members = vec![Member {
        name: BACKEND.into(),
        bytes: fs::metadata(&exe)?.len(),
        sha256: digest(&exe)?,
    }];
    for asset in crate::frontend_assets::DESKTOP_ASSET_PATHS {
        let value = assets.serve_get(&format!("/{asset}"))?;
        members.push(Member {
            name: format!("assets/{asset}"),
            bytes: value.bytes.len() as u64,
            sha256: value.sha256,
        });
        paths.push(assets.root_path().join(asset));
    }
    let manifest = Manifest {
        platform: platform(),
        members,
    };
    validate(&manifest)?;
    let id = identifier(&manifest)?;
    let state = transport::call(
        &peer,
        "software",
        &json!({"action":"begin","manifest":manifest}),
    )?;
    let mut buffer = vec![0; CHUNK];
    let total = manifest
        .members
        .iter()
        .map(|member| member.bytes)
        .sum::<u64>();
    let mut sent = state["received"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .sum::<u64>();
    progress(
        store,
        peer_id,
        json!({"state":"sending","build":&id[..12],"bytes":sent,"total":total}),
    )?;
    if state["ready"] != true {
        for (index, path) in paths.iter().enumerate() {
            let mut file = fs::File::open(path)?;
            let mut offset = state["received"][index]
                .as_u64()
                .ok_or("Peer did not report retained update bytes")?;
            if offset > manifest.members[index].bytes {
                return Err("Invalid retained update length".into());
            }
            file.seek(SeekFrom::Start(offset))?;
            while offset < manifest.members[index].bytes {
                let length =
                    usize::try_from((manifest.members[index].bytes - offset).min(CHUNK as u64))?;
                file.read_exact(&mut buffer[..length])?;
                let result = transport::call(
                    &peer,
                    "software",
                    &json!({
                        "action":"chunk","id":id,"member":index,"offset":offset,"data":STANDARD.encode(&buffer[..length])
                    }),
                )?;
                offset += length as u64;
                if result["received"].as_u64() != Some(offset) {
                    return Err("Peer did not retain the update chunk".into());
                }
                sent += length as u64;
                if sent == total
                    || sent / (4 * 1024 * 1024) != (sent - length as u64) / (4 * 1024 * 1024)
                {
                    progress(
                        store,
                        peer_id,
                        json!({"state":"sending","build":&id[..12],"bytes":sent,"total":total}),
                    )?;
                }
            }
        }
        transport::call(&peer, "software", &json!({"action":"finish","id":id}))?;
    }
    Ok(
        json!({"id":id,"state":"staged","peer_id":peer_id,"build":&id[..12],"bytes":total,"total":total}),
    )
}

fn progress(store: &DeviceStore, peer: &str, status: Value) -> Result<()> {
    store.db.execute(
        "INSERT INTO software_progress VALUES (?1, ?2) ON CONFLICT(peer) DO UPDATE SET record=excluded.record",
        rusqlite::params![peer, status.to_string()],
    )?;
    Ok(())
}

fn saved_progress(store: &DeviceStore, peer: &str) -> Result<Value> {
    let record: Option<String> = store.db.query_row(
        "SELECT record FROM software_progress WHERE peer=?1",
        [peer],
        |row| row.get(0),
    ).optional()?;
    Ok(record
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({})))
}

fn interrupted(store: &DeviceStore, peer: &str, error: String) -> Result<Value> {
    let mut status = saved_progress(store, peer)?;
    status["state"] = json!("interrupted");
    status["error"] = json!(error);
    Ok(status)
}

pub(super) fn outgoing(store: &DeviceStore) -> Result<Value> {
    let live = ACTIVE
        .lock()
        .map_err(|_| "Software transfer status unavailable")?
        .clone();
    let mut statement = store
        .db
        .prepare("SELECT peer,record FROM software_progress")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut statuses = serde_json::Map::new();
    for row in rows {
        let (peer, record) = row?;
        let mut status: Value = serde_json::from_str(&record)?;
        if status["state"] == "sending" && !live.contains(&(store.root.clone(), peer.clone())) {
            status["state"] = "interrupted".into();
        }
        statuses.insert(peer, status);
    }
    Ok(Value::Object(statuses))
}

pub(super) fn incoming(store: &DeviceStore) -> Result<Vec<Value>> {
    let mut updates = Vec::new();
    let running = std::env::current_exe()?.canonicalize()?;
    for peer in store
        .peers()?
        .into_iter()
        .filter(|peer| peer.enabled && peer.granted.software_updates)
    {
        let root = store.root.join("software-updates").join(&peer.id);
        if !root.is_dir() {
            continue;
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() || !entry.path().join("ready").is_file() {
                continue;
            }
            let manifest = retained_manifest(&entry.path())?;
            let id = identifier(&manifest)?;
            if entry.file_name() != id.as_str() {
                continue;
            }
            let installed = entry
                .path()
                .join(BACKEND)
                .canonicalize()
                .is_ok_and(|file| file == running);
            updates.push(
                json!({"id":id,"peer_id":peer.id,"peer_name":peer.name,
                "state":if installed { "installed" } else { "staged" },
                "can_rollback":installed && entry.path().join("previous-native-backend-config.json").is_file(),
                "bytes":manifest.members.iter().map(|member|member.bytes).sum::<u64>()}),
            );
        }
    }
    Ok(updates)
}

static RECEIVE: std::sync::Mutex<()> = std::sync::Mutex::new(());
static ACTIVE: std::sync::Mutex<Vec<(PathBuf, String)>> = std::sync::Mutex::new(Vec::new());

impl OwnerApi {
    pub(super) fn stage_peer_software(&self, store: &DeviceStore, peer: &str) -> Result<Value> {
        let assets: Arc<_> = self
            .device_frontend
            .lock()
            .map_err(|_| "Desktop assets are unavailable")?
            .clone()
            .ok_or("Desktop assets are unavailable")?;
        let record = store.peer(peer)?;
        if !record.enabled || !record.available.software_updates {
            return Err("The enabled paired device must allow software updates".into());
        }
        let key = (store.root.clone(), peer.to_owned());
        let mut active = ACTIVE
            .lock()
            .map_err(|_| "Software transfer status unavailable")?;
        if active.contains(&key) {
            return Ok(json!({"state":"sending"}));
        }
        let mut status = saved_progress(store, peer)?;
        if status["state"] == "interrupted" || status["state"] == "sending" {
            status["state"] = json!("sending");
            status.as_object_mut().unwrap().remove("error");
        } else {
            status = json!({"state":"sending"});
        }
        progress(store, peer, status)?;
        active.push(key.clone());
        let control = self.control_root.clone();
        let worker = std::thread::Builder::new()
            .name("paired-software-transfer".into())
            .spawn(move || {
                if let Ok(store) = DeviceStore::open(&control) {
                    let status = send(&store, &key.1, &assets).unwrap_or_else(|error| {
                        let message = error.to_string();
                        interrupted(&store, &key.1, message.clone())
                            .unwrap_or_else(|_| json!({"state":"interrupted","error":message}))
                    });
                    let _ = progress(&store, &key.1, status);
                }
                if let Ok(mut active) = ACTIVE.lock() {
                    active.retain(|value| value != &key);
                }
            });
        if let Err(error) = worker {
            active.retain(|value| value != &(store.root.clone(), peer.to_owned()));
            return Err(error.into());
        }
        Ok(json!({"state":"sending"}))
    }

    pub(super) fn receive_peer_software(&self, auth: &DeviceAuthorization, body: &[u8]) -> Reply {
        if !auth.permissions.software_updates {
            return (
                403,
                json!({"error":"This device has not granted software update access"}),
            );
        }
        response((|| {
            let store = DeviceStore::open(&self.control_root)?;
            receive(&store, &auth.peer_id, serde_json::from_slice(body)?)
        })())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn interrupted_transfer_keeps_the_last_reported_byte_count() {
        let (_directory, owner) = super::super::tests::fixture("update-progress");
        let store = DeviceStore::open(&owner.control_root).unwrap();
        progress(&store, "peer", json!({"state":"sending","bytes":4096,"total":8192,"build":"fixture"})).unwrap();

        let status = interrupted(&store, "peer", "Device went offline".into()).unwrap();

        assert_eq!(status["state"], "interrupted");
        assert_eq!(status["bytes"], 4096);
        assert_eq!(status["total"], 8192);
        assert_eq!(status["build"], "fixture");
        assert_eq!(status["error"], "Device went offline");
    }

    #[test]
    fn software_transfer_resumes_after_peer_listener_disconnects() {
        use super::super::tests::{call, fixture};
        use local_ai_host::private_fs;
        use std::net::TcpListener;
        use std::time::{Duration, Instant};

        let (_target_directory, target) = fixture("update-target");
        let (_source_directory, source) = fixture("update-source");
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let address = format!("127.0.0.1:{port}");
        call(&target, json!({"action":"identity","name":"Update target","endpoint":format!("http://{address}")}));
        call(&target, json!({"action":"listen","address":address}));
        let invite = call(&target, json!({"action":"invite","peer_host_id":"update-source",
            "peer_name":"Update source","permissions":{"software_updates":true}}));
        call(&source, json!({"action":"import_pair","package":invite["pair_package"]}));
        let source_store = DeviceStore::open(&source.control_root).unwrap();
        let peer = source_store.peers().unwrap().remove(0);
        let target_store = DeviceStore::open(&target.control_root).unwrap();
        let target_peer = target_store.peers().unwrap().remove(0);
        let payload = b"staged software";
        let mut members = vec![Member { name: BACKEND.into(), bytes: payload.len() as u64,
            sha256: Sha256Digest::hash(payload) }];
        members.extend(crate::frontend_assets::DESKTOP_ASSET_PATHS.iter().map(|asset| Member {
            name: format!("assets/{asset}"), bytes: 0, sha256: Sha256Digest::hash(b""),
        }));
        let begin = json!({"action":"begin","manifest":Manifest { platform: platform(), members }});
        let started = transport::call(&peer, "software", &begin).unwrap();
        let id = started["id"].as_str().unwrap();
        let chunk = |offset, bytes: &[u8]| json!({"action":"chunk","id":id,
            "member":0,"offset":offset,"data":STANDARD.encode(bytes)});
        let first = transport::call(&peer, "software", &chunk(0, &payload[..6])).unwrap();
        assert_eq!(first["received"], 6);

        call(&target, json!({"action":"listen","address":null}));
        let deadline = Instant::now() + Duration::from_secs(3);
        while TcpListener::bind(&address).is_err() {
            assert!(Instant::now() < deadline, "old listener did not close");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(transport::call(&peer, "software", &begin).is_err());
        call(&target, json!({"action":"listen","address":address}));

        let resumed = transport::call(&peer, "software", &begin).unwrap();
        assert_eq!(resumed["id"], id);
        assert_eq!(resumed["received"][0], 6);
        let last = transport::call(&peer, "software", &chunk(6, &payload[6..])).unwrap();
        assert_eq!(last["received"], payload.len());
        let receipt = transport::call(&peer, "software", &json!({"action":"finish","id":id})).unwrap();
        assert_eq!(receipt["ready"], true);
        let stage = staging(&target_store, &target_peer.id, id).unwrap();
        assert_eq!(fs::read(stage.join(BACKEND)).unwrap(), payload);
        assert!(private_fs::is_owner_private(&stage).unwrap());
    }

    #[test]
    fn software_delivery_resumes_and_preserves_installation_state() {
        let (directory, owner) = super::super::tests::fixture("update-target");
        let permission = super::super::DevicePermissions::default();
        let peer_id = uuid::Uuid::new_v4().to_string();
        let mut auth = DeviceAuthorization {
            peer_id: peer_id.clone(),
            peer_host_id: "update-source".into(),
            permissions: permission,
        };
        let payload = b"staged backend bytes";
        let mut manifest = Manifest {
            platform: platform(),
            members: vec![Member {
                name: BACKEND.into(),
                bytes: payload.len() as u64,
                sha256: Sha256Digest::hash(payload),
            }],
        };
        manifest.members.extend(
            crate::frontend_assets::DESKTOP_ASSET_PATHS
                .iter()
                .map(|asset| Member {
                    name: format!("assets/{asset}"),
                    bytes: 0,
                    sha256: Sha256Digest::hash(b""),
                }),
        );
        let send = |auth: &DeviceAuthorization, value: Value| {
            owner.receive_peer_software(auth, &serde_json::to_vec(&value).unwrap())
        };
        let begin = json!({"action":"begin","manifest":manifest});
        assert_eq!(send(&auth, begin.clone()).0, 403);
        auth.permissions.software_updates = true;
        let (code, started) = send(&auth, begin.clone());
        assert_eq!(code, 200, "{started}");
        let id = started["id"].as_str().unwrap();
        let chunk = |offset: u64, bytes: &[u8]| {
            json!({
                "action":"chunk","id":id,"member":0,"offset":offset,"data":STANDARD.encode(bytes)
            })
        };
        assert_eq!(send(&auth, chunk(0, &payload[..5])).1["received"], 5);
        assert_eq!(send(&auth, chunk(0, &payload[..5])).0, 200);
        assert_eq!(send(&auth, chunk(0, b"other")).0, 422);
        assert_eq!(send(&auth, begin.clone()).1["received"][0], 5);
        assert_eq!(send(&auth, json!({"action":"finish","id":id})).0, 422);
        assert_eq!(send(&auth, chunk(5, &payload[5..])).0, 200);
        let (code, done) = send(&auth, json!({"action":"finish","id":id}));
        assert_eq!(code, 200, "{done}");
        assert_eq!(done["ready"], true);
        assert_eq!(send(&auth, begin).1["ready"], true);
        let store = DeviceStore::open(&owner.control_root).unwrap();
        let stage = staging(&store, &peer_id, id).unwrap();
        assert_eq!(fs::read(stage.join(BACKEND)).unwrap(), payload);
        assert!(stage.starts_with(directory.path().canonicalize().unwrap()));
        assert!(!stage.join("native-backend-config.json").exists());
    }
}
