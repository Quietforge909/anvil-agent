//! Device-specific steps on the existing connector job registry. The desktop
//! backend dispatches/resumes them; renderer lifetime never owns model setup.
use super::*;
fn registry(owner: &OwnerApi, value: Value) -> Result<Value> {
    let (_, root) = owner
        .native_control_roots()
        .map_err(|(_, v)| v.to_string())?;
    Ok(
        crate::connectors::execute(&root, &serde_json::to_vec(&value)?)
            .map_err(|e| e.to_string())?,
    )
}
fn jobs(owner: &OwnerApi) -> Result<Vec<Value>> {
    Ok(registry(owner, json!({"action":"list"}))?["jobs"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}
fn job(owner: &OwnerApi, id: &str) -> Result<Value> {
    registry(owner, json!({"action":"job_get","id":id}))
}
fn advance(owner: &OwnerApi, id: &str, phase: &str, detail: Value) -> Result<Value> {
    registry(
        owner,
        json!({"action":"job_advance","id":id,"phase":phase,"detail":detail}),
    )
}
fn detail(connection: &Value, source_job: Option<String>, message: &str) -> Value {
    json!({"kind":"paired_device","connection":connection,"connection_sha256":crate::connectors::configuration_identity(connection).ok(),"activation_job_id":source_job,"message":message})
}
impl OwnerApi {
    pub(super) fn start_device_setup(&self, connection: &Value) -> Result<Value> {
        let connection_id = connection["id"]
            .as_str()
            .ok_or("Connection identity missing")?;
        if let Some(existing) = jobs(self)?.into_iter().find(|job| {
            job["connection_id"] == connection_id
                && !matches!(
                    job["phase"].as_str(),
                    Some("ready" | "failed" | "cancelled")
                )
        }) {
            self.device_relays.enqueue_setup(
                existing["id"]
                    .as_str()
                    .ok_or("Setup job identity missing")?,
            )?;
            return Ok(
                json!({"job":existing,"background":true,"message":"The selected source model is being prepared in the background"}),
            );
        }
        let created = registry(
            self,
            json!({"action":"job_create","connection_id":connection_id}),
        )?;
        let id = created["id"].as_str().ok_or("Setup job identity missing")?;
        advance(
            self,
            id,
            "queued",
            detail(
                connection,
                None,
                "Preparing the selected paired model; tools and workspace remain on this device",
            ),
        )?;
        self.device_relays.enqueue_setup(id)?;
        Ok(
            json!({"job":job(self,id)?,"background":true,"message":"Starting selected source model in the background"}),
        )
    }
    pub(super) fn cancel_device_setup(&self, id: &str) -> Result<Option<Value>> {
        let _gate = self
            .ingress_gate
            .lock()
            .map_err(|_| "Owner lifecycle unavailable")?;
        let selected = jobs(self)?.into_iter().find(|job| {
            (job["id"] == id || job["connection_id"] == id)
                && job["detail"]["kind"] == "paired_device"
                && !matches!(
                    job["phase"].as_str(),
                    Some("ready" | "failed" | "cancelled")
                )
        });
        let Some(selected) = selected else {
            return Ok(None);
        };
        let mut detail = selected["detail"].clone();
        detail["message"] = json!(
            "Local setup cancelled; shared source model preparation is not interrupted or replayed"
        );
        let id = selected["id"]
            .as_str()
            .ok_or("Setup job identity missing")?;
        advance(self, id, "cancelled", detail)?;
        Ok(Some(json!({"job":job(self,id)?,"cancelled":true})))
    }
    pub(in crate::service) fn recover_device_setup(&self) -> Result<usize> {
        let mut count = 0;
        for job in jobs(self)? {
            if job["detail"]["kind"] == "paired_device"
                && !matches!(
                    job["phase"].as_str(),
                    Some("ready" | "failed" | "cancelled")
                )
            {
                self.device_relays
                    .enqueue_setup(job["id"].as_str().ok_or("Setup job identity missing")?)?;
                count += 1;
            }
        }
        Ok(count)
    }
    pub(super) fn run_device_setup_step(&self, id: &str) -> Result<Option<Duration>> {
        let selected = job(self, id)?;
        if matches!(
            selected["phase"].as_str(),
            Some("ready" | "failed" | "cancelled")
        ) {
            return Ok(None);
        }
        let connection = selected["detail"]["connection"].clone();
        let connection_id = connection["id"]
            .as_str()
            .ok_or("Saved paired setup connection missing")?;
        let (_, root) = self
            .native_control_roots()
            .map_err(|(_, v)| v.to_string())?;
        let snapshot = crate::connectors::inspect_readonly(&root)
            .map_err(|e| e.to_string())?
            .ok_or("Connection was removed")?;
        let current = snapshot["connections"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == connection_id))
            .ok_or("Connection was removed")?;
        if crate::connectors::configuration_identity(current)?
            != crate::connectors::configuration_identity(&connection)?
        {
            return Err("The selected paired device changed; no old setup was applied".into());
        }
        let peer_id = connection["configuration"]["peer_id"]
            .as_str()
            .ok_or("Select a paired device")?;
        let source_id = connection["configuration"]["source_agent_id"]
            .as_str()
            .ok_or("Select a source model slot")?;
        let stages = [
            "queued",
            "connecting",
            "inspecting",
            "preparing",
            "installing",
            "starting",
            "verifying",
            "ready",
        ];
        let phase = selected["phase"].as_str().ok_or("Setup phase missing")?;
        if !matches!(phase, "starting" | "verifying") {
            let index = stages
                .iter()
                .position(|value| *value == phase)
                .ok_or("Unknown paired setup phase")?;
            let next = stages[index + 1];
            let message = match next {
                "connecting" => "Opening the selected scoped device connection",
                "inspecting" => "Using the source device's enabled model slot",
                "preparing" => {
                    "Keeping this device's full native tools, memory and project runtime"
                }
                "installing" => {
                    "Using the existing source model; no model installation is required"
                }
                _ => "Starting the selected source model",
            };
            advance(self, id, next, detail(&connection, None, message))?;
            return Ok(Some(Duration::ZERO));
        }
        let peer = DeviceStore::open(&self.control_root)?.peer(peer_id)?;
        let source_job = selected["detail"]["activation_job_id"]
            .as_str()
            .map(str::to_owned);
        let prepared = transport::call(
            &peer,
            "inference",
            &json!({"action":"prepare","agent_id":source_id,"activation_job_id":source_job}),
        )?;
        if prepared["ready"] == false {
            let activation = prepared["activation"].clone();
            let job_id = activation["job"]["id"]
                .as_str()
                .or_else(|| activation["id"].as_str())
                .map(str::to_owned);
            let mut next = detail(
                &connection,
                job_id,
                "Starting selected source model; this operation continues with the desktop backend when the window is hidden",
            );
            next["activation"] = activation;
            if selected["detail"] != next {
                advance(self, id, phase, next)?;
            }
            return Ok(Some(Duration::from_millis(
                prepared["retry_after_ms"]
                    .as_u64()
                    .unwrap_or(500)
                    .clamp(100, 2000),
            )));
        }
        if phase == "starting" {
            advance(
                self,
                id,
                "verifying",
                detail(
                    &connection,
                    source_job,
                    "Source model is ready; connecting the complete local tool runtime",
                ),
            )?;
        }
        // Owner cancellation wins before any local catalog publication.
        if job(self, id)?["phase"] == "cancelled" {
            return Ok(None);
        }
        let catalog = self.paired_device_models(peer_id)?;
        let descriptor: super::model_export::PairedModelDescriptor = serde_json::from_value(
            catalog["models"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["agent_id"] == source_id))
                .ok_or("The source model slot became unavailable")?
                .clone(),
        )?;
        self.setup_paired_connection(&connection, peer_id, &descriptor, id)?;
        Ok(None)
    }
    pub(super) fn device_setup_job_active(&self, id: &str) -> Result<bool> {
        Ok(!matches!(
            job(self, id)?["phase"].as_str(),
            Some("ready" | "failed" | "cancelled")
        ))
    }
    pub(super) fn finish_device_setup(
        &self,
        id: &str,
        model: &crate::owner_ui_registry::ModelProfileReference,
        result: &Value,
    ) -> Result<()> {
        let selected = job(self, id)?;
        if selected["phase"] != "verifying" {
            return Err("Selected paired setup stopped before publication".into());
        }
        let mut ready = selected["detail"].clone();
        ready["message"] =
            json!("Paired model ready; this device keeps its own tools and project data");
        ready["setup_ready"] = json!(true);
        ready["model_ready"] = json!(true);
        ready["connector_ready"] = json!(true);
        ready["profile_sha256"] = serde_json::to_value(model.manifest_sha256)?;
        ready["result"] = result.clone();
        advance(self, id, "ready", ready)?;
        Ok(())
    }
    pub(super) fn fail_device_setup(&self, id: &str, error: &str) {
        if let Ok(current) = job(self, id) {
            if matches!(
                current["phase"].as_str(),
                Some("ready" | "failed" | "cancelled")
            ) {
                return;
            }
            let mut detail = current["detail"].clone();
            detail["error"] = json!(error);
            detail["message"] = json!(error);
            let _ = advance(self, id, "failed", detail);
        }
    }
}
impl super::connector_relay::DeviceRelayRegistry {
    pub(super) fn enqueue_setup(&self, id: &str) -> Result<()> {
        let mut active = self
            .setup_active
            .lock()
            .map_err(|_| "Paired setup queue unavailable")?;
        if !active.insert(id.into()) {
            return Ok(());
        }
        let owner = self
            .owner
            .lock()
            .map_err(|_| "Desktop reference unavailable")?
            .clone();
        let id = id.to_owned();
        std::thread::Builder::new()
            .name(format!("connector-device-setup-{id}"))
            .spawn(move || {
                loop {
                    let Some(owner) = owner.upgrade() else {
                        break;
                    };
                    let delay = match owner.run_device_setup_step(&id) {
                        Ok(None) => {
                            if let Ok(mut active) = owner.device_relays.setup_active.lock() {
                                active.remove(&id);
                            }
                            break;
                        }
                        Ok(Some(delay)) => delay,
                        Err(error) => {
                            owner.fail_device_setup(&id, &error.to_string());
                            if let Ok(mut active) = owner.device_relays.setup_active.lock() {
                                active.remove(&id);
                            }
                            break;
                        }
                    };
                    drop(owner);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                }
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };
    fn receive(stream: &mut TcpStream) -> Value {
        // Windows accepts inherit the listener's nonblocking state. Match
        // production transport before applying the bounded read timeout.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        let head = loop {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
            if let Some(i) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let headers = String::from_utf8_lossy(&bytes[..head]);
        let length = headers
            .lines()
            .find_map(|line| {
                line.to_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|v| v.parse::<usize>().ok())
            })
            .unwrap();
        while bytes.len() - head < length {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
        }
        serde_json::from_slice(&bytes[head..]).unwrap()
    }
    fn wait_for_prepare(
        received: &std::sync::mpsc::Receiver<Value>,
        owner: &OwnerApi,
        id: &str,
        stage: &str,
    ) -> Value {
        let start = std::time::Instant::now();
        let mut progress = false;
        let mut timeline = Vec::new();
        let mut prior = String::new();
        loop {
            match received.recv_timeout(Duration::from_millis(100)) {
                Ok(request) => {
                    eprintln!(
                        "Device setup fixture {stage} source handshake after {:?}; {timeline:?}",
                        start.elapsed()
                    );
                    return request;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!(
                    "Device setup fixture {stage} source disconnected after {:?}; job={:?}; progress={timeline:?}",
                    start.elapsed(),
                    job(owner, id)
                ),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            let observed = job(owner, id);
            let snapshot = match &observed {
                Ok(value) => value.to_string(),
                Err(error) => format!("job observation failed: {error}"),
            };
            if snapshot != prior {
                timeline.push(format!("{}ms: {snapshot}", start.elapsed().as_millis()));
                prior = snapshot;
            }
            if let Ok(value) = &observed {
                let phase = value["phase"].as_str().unwrap_or("");
                if matches!(
                    phase,
                    "connecting"
                        | "inspecting"
                        | "preparing"
                        | "installing"
                        | "starting"
                        | "verifying"
                ) {
                    progress = true;
                }
                assert!(
                    !matches!(phase, "failed" | "cancelled" | "ready"),
                    "Device setup fixture {stage} settled before its source handshake; job={value}; progress={timeline:?}"
                );
            }
            // Only observed work earns the longer parallel-suite allowance;
            // an unscheduled queue or a terminal error still fails promptly.
            let budget = if progress {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(8)
            };
            assert!(
                start.elapsed() < budget,
                "Device setup fixture {stage} did not reach source within {budget:?}; job={observed:?}; active={:?}; progress={timeline:?}",
                owner
                    .device_relays
                    .setup_active
                    .try_lock()
                    .map(|active| active.contains(id))
            );
        }
    }
    #[test]
    fn pending_source_setup_runs_without_renderer_and_restores_the_same_job_after_backend_restart()
    {
        let (_temp, owner) = super::super::tests::fixture("DEST");
        owner.attach_device_relays(Arc::downgrade(&owner)).unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let address = upstream.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (sent, received) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                match upstream.accept() {
                    Ok((mut stream, _)) => {
                        let request = receive(&mut stream);
                        assert_eq!(request["action"], "prepare");
                        sent.send(request).unwrap();
                        let body=serde_json::to_vec(&json!({"ready":false,"activation":{"job":{"id":"source-job-123","status":"loading"}},"retry_after_ms":500})).unwrap();
                        write!(stream,"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                        stream.write_all(&body).unwrap();
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        });
        let peer = StoredPeer {
            id: "paired-source".into(),
            host_id: "SOURCE".into(),
            name: "Desktop".into(),
            endpoint: Some(format!("http://{address}")),
            revision: 1,
            enabled: true,
            granted: DevicePermissions::default(),
            available: DevicePermissions {
                remote_inference: true,
                ..Default::default()
            },
            incoming_sha256: None,
            outgoing_credential: Some("8".repeat(64)),
        };
        DeviceStore::open(&owner.control_root)
            .unwrap()
            .save(&peer)
            .unwrap();
        let connection = json!({"id":"paired-model","kind":"device","role":"worker","name":"Source model","configuration":{"peer_id":peer.id,"source_agent_id":"W1"}});
        let (_, root) = owner.native_control_roots().unwrap();
        crate::connectors::execute(
            &root,
            &serde_json::to_vec(&json!({"action":"save","connector":connection})).unwrap(),
        )
        .unwrap();
        let started = owner.start_device_setup(&connection).unwrap();
        let id = started["job"]["id"].as_str().unwrap().to_owned();
        assert_eq!(started["background"], true);
        let first = wait_for_prepare(&received, &owner, &id, "initial");
        assert!(first["activation_job_id"].is_null());
        let weak = Arc::downgrade(&owner);
        let control = owner.control_root.clone();
        let platform = owner.platform_root.clone();
        drop(owner);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while weak.strong_count() > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "Old backend did not settle its current metadata observation"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // A new backend reads the same connector receipt; no page or owner
        // Resume click is needed and no source model operation is restarted.
        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &control.join("owner-ui"),
            &platform,
            "DEST",
        )
        .unwrap();
        let resumed = Arc::new(OwnerApi::new(registry, "DEST".into(), platform, control));
        resumed
            .attach_device_relays(Arc::downgrade(&resumed))
            .unwrap();
        assert_eq!(resumed.recover_device_setup().unwrap(), 1);
        let request = wait_for_prepare(&received, &resumed, &id, "restored");
        assert_eq!(request["activation_job_id"], "source-job-123");
        assert_eq!(job(&resumed, &id).unwrap()["id"], id);
        assert_eq!(jobs(&resumed).unwrap().len(), 1);
        assert!(resumed.cancel_device_setup(&id).unwrap().is_some());
        assert!(resumed.cancel_device_setup(&id).unwrap().is_none());
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !resumed
            .device_relays
            .setup_active
            .lock()
            .unwrap()
            .is_empty()
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(job(&resumed, &id).unwrap()["phase"], "cancelled");
        stop.store(true, Ordering::Release);
        server.join().unwrap();
    }
}
