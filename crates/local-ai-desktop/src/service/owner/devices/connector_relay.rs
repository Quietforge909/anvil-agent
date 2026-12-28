//! Loopback native connector for an explicitly paired device. Native request
//! bodies and SSE bytes are forwarded once; the destination owns tools/state.
use super::*;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct RelaySpec {
    pub connection_id: String,
    pub local_agent_id: String,
    pub registry_root: PathBuf,
    pub config_hash: Sha256Digest,
    pub peer_id: String,
    pub source_agent_id: String,
    pub address: SocketAddr,
}
struct Running {
    stop: Arc<AtomicBool>,
    address: SocketAddr,
    spec: RelaySpec,
    thread: Option<std::thread::JoinHandle<()>>,
}
#[derive(Default)]
pub(in crate::service) struct DeviceRelayRegistry {
    pub(super) owner: Mutex<Weak<OwnerApi>>,
    pub(super) setup_active: Mutex<std::collections::BTreeSet<String>>,
    running: Mutex<BTreeMap<String, Running>>,
}
#[derive(Clone)]
struct Claim {
    chat: String,
    id: String,
}
impl DeviceRelayRegistry {
    pub(super) fn attach(&self, owner: Weak<OwnerApi>) {
        *self.owner.lock().unwrap() = owner;
    }
    pub(super) fn start(&self, spec: &RelaySpec) -> io::Result<SocketAddr> {
        let mut all = self
            .running
            .lock()
            .map_err(|_| io::Error::other("Paired relay registry unavailable"))?;
        if let Some(running) = all.get(&spec.local_agent_id) {
            if running.spec == *spec {
                return Ok(running.address);
            }
        }
        if let Some(mut old) = all.remove(&spec.local_agent_id) {
            old.stop.store(true, Ordering::Release);
            if let Some(thread) = old.thread.take() {
                let _ = thread.join();
            }
        }
        let listener = TcpListener::bind(spec.address)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let owner = self
            .owner
            .lock()
            .map_err(|_| io::Error::other("Paired owner reference unavailable"))?
            .clone();
        let mut spec = spec.clone();
        spec.address = address;
        let local_id = spec.local_agent_id.clone();
        let retained_spec = spec.clone();
        let thread = std::thread::spawn(move || {
            let claim = Arc::new(Mutex::new(None::<Claim>));
            while !stop_thread.load(Ordering::Acquire) {
                let Some(owner) = owner.upgrade() else {
                    break;
                };
                // Source leases follow the real local chat lease, including
                // ordinary auto release/rebind; no clock-based claim expiry.
                if let Ok(mut current) = claim.try_lock()
                    && current.is_some()
                {
                    if let Ok(active) = local_chat(&spec) {
                        if current
                            .as_ref()
                            .is_some_and(|c| Some(&c.chat) != active.as_ref())
                        {
                            if let Some(old) = current.as_ref() {
                                if release(&owner, &spec, &old.id).is_ok() {
                                    *current = None;
                                }
                            }
                        }
                    }
                }
                match listener.accept() {
                    Ok((mut stream, remote)) if remote.ip().is_loopback() => {
                        let owner = Arc::downgrade(&owner);
                        let spec = spec.clone();
                        let claim = claim.clone();
                        std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let committed = AtomicBool::new(false);
                            let result = serve(&owner, &spec, &claim, &mut stream, &committed);
                            if let Err(error) = result {
                                if !committed.load(Ordering::Acquire) {
                                    let _ = reply(
                                        &mut stream,
                                        503,
                                        &json!({"error":error.to_string(),"request_replayed":false}),
                                    );
                                }
                            }
                        });
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100))
                    }
                    Err(_) => break,
                }
            }
            if let (Some(owner), Ok(current)) = (owner.upgrade(), claim.lock()) {
                if let Some(current) = current.as_ref() {
                    let _ = release(&owner, &spec, &current.id);
                }
            }
        });
        all.insert(
            local_id,
            Running {
                stop,
                address,
                spec: retained_spec,
                thread: Some(thread),
            },
        );
        Ok(address)
    }
}
impl Drop for DeviceRelayRegistry {
    fn drop(&mut self) {
        if let Ok(all) = self.running.lock() {
            for running in all.values() {
                running.stop.store(true, Ordering::Release);
            }
        }
    }
}
fn local_chat(spec: &RelaySpec) -> io::Result<Option<String>> {
    let state = crate::agents::inspect_readonly(&spec.registry_root).map_err(io::Error::other)?;
    let row = state
        .as_ref()
        .and_then(|s| s["agents"].as_array())
        .and_then(|rows| rows.iter().find(|row| row["id"] == spec.local_agent_id));
    let Some(row) = row else { return Ok(None) };
    if row["enabled"] != true || row["config_hash"] != serde_json::to_value(spec.config_hash)? {
        return Ok(None);
    }
    Ok(row["chat_id"].as_str().map(str::to_owned))
}
fn peer(owner: &OwnerApi, spec: &RelaySpec) -> Result<StoredPeer> {
    let peer = DeviceStore::open(&owner.control_root)?.peer(&spec.peer_id)?;
    if !peer.enabled || !peer.available.remote_inference {
        return Err("Paired model access is disabled".into());
    }
    Ok(peer)
}
fn release(owner: &OwnerApi, spec: &RelaySpec, id: &str) -> Result<Value> {
    let mut peer = DeviceStore::open(&owner.control_root)?.peer(&spec.peer_id)?;
    peer.enabled = true;
    transport::call(
        &peer,
        "inference",
        &json!({"action":"release","claim_id":id}),
    )
}
fn reply(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    write!(
        stream,
        "HTTP/1.1 {status} Device relay\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )?;
    stream.write_all(&bytes)
}
fn request(stream: &mut TcpStream) -> io::Result<(String, String, String, Vec<u8>)> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    let (head, method, path, conversation, length) = loop {
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return Err(io::Error::other("Native request interrupted"));
        }
        bytes.extend_from_slice(&buffer[..n]);
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut request = httparse::Request::new(&mut headers);
        if let httparse::Status::Complete(head) = request.parse(&bytes).map_err(io::Error::other)? {
            if head > 16_384 {
                return Err(io::Error::other("Native header exceeds its bound"));
            }
            let method = request.method.unwrap_or("").to_owned();
            let path = request.path.unwrap_or("").to_owned();
            if !matches!(method.as_str(), "GET" | "POST")
                || !path.starts_with('/')
                || path.contains(['\r', '\n'])
            {
                return Err(io::Error::other("Invalid native route"));
            }
            let lengths = request
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
                .collect::<Vec<_>>();
            if lengths.len() > 1
                || request
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("transfer-encoding"))
            {
                return Err(io::Error::other("Use one exact native body length"));
            }
            let length = lengths
                .first()
                .map(|h| {
                    std::str::from_utf8(h.value)
                        .map_err(io::Error::other)?
                        .parse::<usize>()
                        .map_err(io::Error::other)
                })
                .transpose()?
                .unwrap_or(0);
            if length > 60 * 1024 * 1024 {
                return Err(io::Error::other(
                    "Native body exceeds paired inference bound",
                ));
            }
            let conversations = request
                .headers
                .iter()
                .filter(|header| header.name.eq_ignore_ascii_case("x-conversation-id"))
                .collect::<Vec<_>>();
            if conversations.len() > 1 {
                return Err(io::Error::other("Use one native conversation header"));
            }
            let conversation = conversations
                .first()
                .map(|header| {
                    std::str::from_utf8(header.value)
                        .map(str::to_owned)
                        .map_err(io::Error::other)
                })
                .transpose()?
                .unwrap_or_default();
            if conversation.len() > 512
                || !conversation
                    .bytes()
                    .all(|b| b.is_ascii() && !b.is_ascii_control())
            {
                return Err(io::Error::other("Invalid native conversation header"));
            }
            break (head, method, path, conversation, length);
        }
        if bytes.len() > 16_384 {
            return Err(io::Error::other("Native header exceeds its bound"));
        }
    };
    let mut body = bytes[head..].to_vec();
    if body.len() > length {
        return Err(io::Error::other("Native request exceeds declared body"));
    }
    while body.len() < length {
        let maximum = (length - body.len()).min(buffer.len());
        let n = stream.read(&mut buffer[..maximum])?;
        if n == 0 {
            return Err(io::Error::other("Native body interrupted"));
        }
        body.extend_from_slice(&buffer[..n]);
    }
    Ok((method, path, conversation, body))
}
fn ensure_claim(
    owner: &OwnerApi,
    spec: &RelaySpec,
    current: &Mutex<Option<Claim>>,
    stream: &mut TcpStream,
    source: &StoredPeer,
) -> io::Result<String> {
    let chat = local_chat(spec)?.ok_or_else(|| {
        io::Error::other("Start a chat on this local slot before using paired inference")
    })?;
    let mut current = current
        .lock()
        .map_err(|_| io::Error::other("Paired claim unavailable"))?;
    if current.as_ref().is_some_and(|claim| claim.chat != chat) {
        release(&owner, spec, &current.as_ref().unwrap().id)
            .map_err(|e| io::Error::other(e.to_string()))?;
        *current = None;
    }
    if current.is_none() {
        let mut activation_job_id = None::<String>;
        loop {
            let result=transport::call(&source,"inference",&json!({"action":"claim","agent_id":spec.source_agent_id,"session_id":chat,"activation_job_id":activation_job_id})).map_err(|e|io::Error::other(e.to_string()))?;
            if result["ready"] == false {
                activation_job_id = result["activation"]["job"]["id"]
                    .as_str()
                    .or_else(|| result["activation"]["id"].as_str())
                    .map(str::to_owned)
                    .or(activation_job_id);
                // This only observes the same source activation job and
                // UUID. Source profile startup policy decides completion
                // or failure; no generation or command is replayed.
                if local_chat(spec)?.as_deref() != Some(chat.as_str()) {
                    return Err(io::Error::other(
                        "This local chat stopped while the selected source model was starting",
                    ));
                }
                stream.set_nonblocking(true)?;
                let mut byte = [0; 1];
                let connected = match stream.peek(&mut byte) {
                    Ok(0) => false,
                    Ok(_) => true,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
                    Err(_) => false,
                };
                stream.set_nonblocking(false)?;
                if !connected {
                    return Err(io::Error::other(
                        "Chat connection closed while the selected source model was starting",
                    ));
                }
                std::thread::sleep(Duration::from_millis(
                    result["retry_after_ms"]
                        .as_u64()
                        .unwrap_or(500)
                        .clamp(100, 2000),
                ));
                continue;
            }
            let id = result["claim_id"]
                .as_str()
                .ok_or_else(|| io::Error::other("Source did not return its selected chat claim"))?;
            *current = Some(Claim {
                chat: chat.clone(),
                id: id.into(),
            });
            break;
        }
    }
    Ok(current.as_ref().unwrap().id.clone())
}
fn explicitly_unforwarded_claim(value: &Value) -> bool {
    value["code"] == "inference_claim_unavailable" && value["request_forwarded"] == false
}
fn serve(
    owner: &Weak<OwnerApi>,
    spec: &RelaySpec,
    current: &Mutex<Option<Claim>>,
    stream: &mut TcpStream,
    committed: &AtomicBool,
) -> io::Result<()> {
    let (method, path, conversation, body) = request(stream)?;
    let owner = owner
        .upgrade()
        .ok_or_else(|| io::Error::other("Desktop service closed"))?;
    let source = peer(&owner, spec).map_err(|e| io::Error::other(e.to_string()))?;
    let probe = method == "GET" && matches!(path.as_str(), "/health" | "/v1/models");
    let mut claim_id = if probe {
        String::new()
    } else {
        ensure_claim(&owner, spec, current, stream, &source)?
    };
    let body = String::from_utf8(body).map_err(io::Error::other)?;
    let envelope_for = |claim: &str| {
        serde_json::to_vec(
            &json!({"action":"forward","agent_id":spec.source_agent_id,"claim_id":claim,"method":method,"path":path,"body":body,"conversation_id":conversation}),
        )
    };
    let envelope = envelope_for(&claim_id)?;
    if envelope.len() > 64 * 1024 * 1024 {
        return Err(io::Error::other(
            "Native envelope exceeds paired request bound",
        ));
    }
    let endpoint = endpoint_url(
        source
            .endpoint
            .as_deref()
            .ok_or_else(|| io::Error::other("Paired address absent"))?,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    let credential = source
        .outgoing_credential
        .as_deref()
        .ok_or_else(|| io::Error::other("Pair this device first"))?;
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(10)))
        .build()
        .new_agent();
    let mut response = agent
        .post(format!("{endpoint}/api/device-peer/inference"))
        .header("Authorization", format!("Device {credential}"))
        .header("Content-Type", "application/json")
        .send(&envelope)
        .map_err(io::Error::other)?;
    if response.status().as_u16() == 409 && !probe {
        let bytes = response
            .body_mut()
            .with_config()
            .limit(1_048_576)
            .read_to_vec()
            .map_err(io::Error::other)?;
        let rejection: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if explicitly_unforwarded_claim(&rejection) {
            // A source backend restart explicitly rejected this request
            // BEFORE contacting native inference. Reclaim only this session;
            // an ambiguous native failure or partial stream is never retried.
            {
                let mut guard = current
                    .lock()
                    .map_err(|_| io::Error::other("Paired claim unavailable"))?;
                if guard.as_ref().is_some_and(|c| c.id == claim_id) {
                    *guard = None;
                }
            }
            claim_id = ensure_claim(&owner, spec, current, stream, &source)?;
            response = agent
                .post(format!("{endpoint}/api/device-peer/inference"))
                .header("Authorization", format!("Device {credential}"))
                .header("Content-Type", "application/json")
                .send(&envelope_for(&claim_id)?)
                .map_err(io::Error::other)?;
        } else {
            committed.store(true, Ordering::Release);
            write!(
                stream,
                "HTTP/1.1 409 Device inference\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            )?;
            stream.write_all(&bytes)?;
            return Ok(());
        }
    }
    // ureq de-chunks transport only; exact native JSON/SSE content is not
    // parsed, buffered as a whole, rewritten or retried.
    committed.store(true, Ordering::Release);
    write!(
        stream,
        "HTTP/1.1 {} Device inference\r\nConnection: close\r\n",
        response.status().as_u16()
    )?;
    for (name, value) in response.headers() {
        if matches!(
            name.as_str(),
            "content-type" | "cache-control" | "x-request-id"
        ) {
            write!(
                stream,
                "{}: {}\r\n",
                name,
                value.to_str().map_err(io::Error::other)?
            )?;
        }
    }
    write!(stream, "\r\n")?;
    stream.flush()?;
    let mut reader = response.body_mut().as_reader();
    let mut buffer = [0; 16_384];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        stream.write_all(&buffer[..n])?;
        stream.flush()?;
    }
    Ok(())
}
impl OwnerApi {
    pub(in crate::service) fn attach_device_relays(&self, owner: Weak<OwnerApi>) -> io::Result<()> {
        self.device_relays.attach(owner);
        let folder = self.control_root.join("device-sharing/relays");
        let entries = match std::fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for file in entries.flatten() {
            if file.path().extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let result = (|| -> io::Result<()> {
                let spec: RelaySpec = serde_json::from_slice(&std::fs::read(file.path())?)?;
                self.device_relays.start(&spec)?;
                Ok(())
            })();
            if let Err(error) = result {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn read_http(stream: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        let head = loop {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
            if let Some(index) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let headers = String::from_utf8_lossy(&bytes[..head]);
        let length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while bytes.len() - head < length {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
        }
        (bytes[..head].to_vec(), bytes[head..].to_vec())
    }
    fn answer(stream: &mut TcpStream, value: &Value) {
        let body = serde_json::to_vec(value).unwrap();
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
        stream.write_all(&body).unwrap();
    }
    #[test]
    fn native_stream_is_forwarded_once_with_exact_prompt_and_claim_follows_chat_lease() {
        let (_temp, owner) = super::super::tests::fixture("DEST");
        owner.attach_device_relays(Arc::downgrade(&owner)).unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = upstream.local_addr().unwrap();
        let token = "7".repeat(64);
        let peer_id = uuid::Uuid::now_v7().to_string();
        let store = DeviceStore::open(&owner.control_root).unwrap();
        store
            .save(&StoredPeer {
                id: peer_id.clone(),
                host_id: "SOURCE".into(),
                name: "Source".into(),
                endpoint: Some(format!("http://{address}")),
                revision: 1,
                enabled: true,
                granted: DevicePermissions::default(),
                available: DevicePermissions {
                    remote_inference: true,
                    ..Default::default()
                },
                incoming_sha256: None,
                outgoing_credential: Some(token.clone()),
            })
            .unwrap();
        let registry = owner.control_root.join("test-agents");
        let slot = json!({"id":"D9","connection_id":"paired-model","gpu":"W1","profile":"source-model","context_tokens":65536,"role":"worker","temporary":false});
        let hash = crate::agents::slot_configuration_identity(&slot).unwrap();
        crate::agents::create_slot_if_absent(&registry, slot).unwrap();
        crate::agents::execute(
            &registry,
            &serde_json::to_vec(&json!({"action":"enable","id":"D9","enabled":true})).unwrap(),
        )
        .unwrap();
        let chat = uuid::Uuid::new_v4().to_string();
        crate::agents::execute(
            &registry,
            &serde_json::to_vec(&json!({"action":"lease","id":"D9","chat_id":chat})).unwrap(),
        )
        .unwrap();
        let spec = RelaySpec {
            connection_id: "paired-model".into(),
            local_agent_id: "D9".into(),
            registry_root: registry.clone(),
            config_hash: hash,
            peer_id,
            source_agent_id: "W1".into(),
            address: "127.0.0.1:0".parse().unwrap(),
        };
        let relay = owner.device_relays.start(&spec).unwrap();
        let claim_id = uuid::Uuid::new_v4().to_string();
        let claim_returned = claim_id.clone();
        let expected_chat = chat.clone();
        let prompt =
            "{\"prompt\":\"exact \\u96ea and \\\"quoted\\\" text\",\"id_slot\":1,\"stream\":true}"
                .to_owned();
        let expected_prompt = prompt.clone();
        let payload =
            b"data: {\"content\":\"one\"}\n\ndata: {\"content\":\"two\"}\n\ndata: [DONE]\n\n"
                .to_vec();
        let expected_payload = payload.clone();
        let (sent, received) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            for step in 0..7 {
                let (mut stream, _) = upstream.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let (headers, body) = read_http(&mut stream);
                assert!(String::from_utf8_lossy(&headers).contains(&format!("Device {token}")));
                let envelope: Value = serde_json::from_slice(&body).unwrap();
                match step {
                    0 => {
                        assert_eq!(envelope["path"], "/health");
                        assert_eq!(envelope["claim_id"], "");
                        answer(&mut stream, &json!({"status":"ok"}));
                    }
                    1 => {
                        assert_eq!(envelope["action"], "claim");
                        reply(&mut stream,202,&json!({"ready":false,"activation":{"job":{"id":"existing-source-job"}},"retry_after_ms":100})).unwrap();
                    }
                    2 | 4 => {
                        assert_eq!(envelope["action"], "claim");
                        assert_eq!(envelope["session_id"], expected_chat);
                        if step == 2 {
                            assert_eq!(envelope["activation_job_id"], "existing-source-job");
                        }
                        answer(&mut stream, &json!({"claim_id":claim_returned}));
                    }
                    3 => {
                        assert_eq!(envelope["action"], "forward");
                        assert_eq!(envelope["body"], expected_prompt);
                        assert_eq!(envelope["conversation_id"], "owner-exact-conversation");
                        reply(&mut stream,409,&json!({"code":"inference_claim_unavailable","request_forwarded":false})).unwrap();
                    }
                    5 => {
                        assert_eq!(envelope["action"], "forward");
                        assert_eq!(envelope["claim_id"], claim_returned);
                        assert_eq!(envelope["body"], expected_prompt);
                        assert_eq!(envelope["conversation_id"], "owner-exact-conversation");
                        assert_eq!(envelope["path"], "/completion");
                        write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").unwrap();
                        for chunk in payload.chunks(19) {
                            write!(stream, "{:x}\r\n", chunk.len()).unwrap();
                            stream.write_all(chunk).unwrap();
                            stream.write_all(b"\r\n").unwrap();
                            stream.flush().unwrap();
                        }
                        stream.write_all(b"0\r\n\r\n").unwrap();
                    }
                    6 => {
                        assert_eq!(envelope["action"], "release");
                        assert_eq!(envelope["claim_id"], claim_returned);
                        answer(&mut stream, &json!({"released":true}));
                        sent.send(()).unwrap();
                    }
                    _ => unreachable!(),
                }
            }
        });
        let mut health = TcpStream::connect(relay).unwrap();
        health
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut result = String::new();
        health.read_to_string(&mut result).unwrap();
        assert!(result.ends_with("{\"status\":\"ok\"}"));
        let mut native = TcpStream::connect(relay).unwrap();
        native
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(native,"POST /completion HTTP/1.1\r\nHost: localhost\r\nX-Conversation-Id: owner-exact-conversation\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",prompt.len(),prompt).unwrap();
        let mut response = Vec::new();
        native.read_to_end(&mut response).unwrap();
        let head = response.windows(4).position(|v| v == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(&response[head..], expected_payload);
        crate::agents::execute(
            &registry,
            &serde_json::to_vec(&json!({"action":"release","id":"D9","chat_id":chat})).unwrap(),
        )
        .unwrap();
        received.recv_timeout(Duration::from_secs(5)).unwrap();
        server.join().unwrap();
    }
    #[test]
    fn only_an_explicit_pre_forward_claim_loss_can_reclaim_without_replaying_native_work() {
        assert!(explicitly_unforwarded_claim(
            &json!({"code":"inference_claim_unavailable","request_forwarded":false})
        ));
        for value in [
            json!({"code":"inference_claim_unavailable","request_forwarded":true}),
            json!({"code":"inference_claim_unavailable"}),
            json!({"code":"native_failure","request_forwarded":false}),
            Value::Null,
        ] {
            assert!(!explicitly_unforwarded_claim(&value));
        }
    }
    #[test]
    fn malformed_native_framing_is_rejected_before_any_source_call() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .write_all(
                    b"POST /completion HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na",
                )
                .unwrap();
        });
        let (mut stream, _) = socket.accept().unwrap();
        assert!(
            request(&mut stream)
                .unwrap_err()
                .to_string()
                .contains("one exact")
        );
        writer.join().unwrap();
    }
}
