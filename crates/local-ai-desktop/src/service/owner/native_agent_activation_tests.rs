//! CPU-only lifecycle fixtures. The HTTP responder and sleeper process are
//! explicitly synthetic; no model qualification, GPU or external host is used.
use super::*;

#[cfg(windows)]
#[test]
fn reboot_reconciliation_requires_an_exact_local_wsl_generation() {
    let birth = "a34b5d69-a252-416f-86c3-9314b5b643bb:559028";
    assert!(!different_linux_boot(birth, "a34b5d69-a252-416f-86c3-9314b5b643bb"));
    assert!(different_linux_boot(birth, "e7c1e063-0706-4041-a3d2-be44091a7ff8"));
    assert!(!different_linux_boot("unscoped:123", "e7c1e063-0706-4041-a3d2-be44091a7ff8"));
    assert!(!different_linux_boot(birth, "unavailable"));
    let mut adapter = NativeServiceAdapter {
        executable: NativeSupportingEvidence { path: PathBuf::from(r"C:\Windows\System32\wsl.exe"), sha256: Sha256Digest::hash(b"fixture") },
        arguments: ["--distribution", "Ubuntu-24.04", "--user", "localuser", "--exec", "/usr/bin/python3.12", "adapter.py", "--lifecycle-admission", "fixture"].into_iter().map(str::to_owned).collect(),
        supporting_files: vec![], environment: BTreeMap::new(), working_directory: PathBuf::from(r"C:\"), operation_timeout_ms: 1000,
    };
    assert_eq!(wsl_boot_probe_arguments(&adapter, birth).unwrap(), ["--distribution", "Ubuntu-24.04", "--user", "localuser", "--exec", "/bin/cat", "/proc/sys/kernel/random/boot_id"]);
    adapter.arguments.retain(|a| a != "--lifecycle-admission");
    assert!(wsl_boot_probe_arguments(&adapter, birth).is_none());
}
use std::{
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread,
};

#[derive(Default)]
struct Host {
    idle: AtomicBool,
    bindings: Mutex<BTreeMap<String, NativeServiceBindingReceipt>>,
    binds: AtomicUsize,
    removal_registry: Mutex<Option<PathBuf>>,
    stop_calls:AtomicUsize,
    verify_unavailable:AtomicBool,
    stop_pause:Mutex<Option<(std::sync::mpsc::Sender<()>,std::sync::mpsc::Receiver<()>)>>,
}
impl NativeAgentActivationHost for Host {
    fn stop_work_for_removal(&self,_:&[String],_:&[String])->io::Result<bool>{
        self.stop_calls.fetch_add(1,Ordering::SeqCst);
        if let Some((entered,release))=self.stop_pause.lock().unwrap().take(){entered.send(()).unwrap();release.recv_timeout(Duration::from_secs(5)).map_err(fail)?;}
        Ok(self.idle.load(Ordering::SeqCst))
    }
    fn remove_metadata(&self,record:&crate::native_owner_retirement::Record)->io::Result<()> {
        let root=self.removal_registry.lock().unwrap().clone().ok_or_else(||fail("Fixture removal registry absent"))?;
        agents::invalidate_configurations(&root,&record.affected_slots.iter().map(|s|(s.id.clone(),s.config_hash)).collect::<Vec<_>>(),"synthetic removal fixture").map_err(fail)?;
        for slot in &record.requested_slots {agents::execute(&root,&serde_json::to_vec(&json!({"action":"remove","id":slot.id}))?).map_err(fail)?;}
        Ok(())
    }
    fn verify(&self, d: &NativeAgentServiceDescriptor) -> io::Result<()> {
        if self.verify_unavailable.load(Ordering::SeqCst){return Err(fail("Synthetic stale service descriptor"));}
        if d.execution_host_id != "H1" {
            return Err(fail("Wrong fixture host"));
        }
        Ok(())
    }
    fn idle(&self, _: &NativeAgentServiceDescriptor) -> io::Result<bool> {
        Ok(self.idle.load(Ordering::SeqCst))
    }
    fn bind(&self, r: &NativeServiceBindingRequest) -> io::Result<NativeServiceBindingReceipt> {
        let receipt = NativeServiceBindingReceipt {
            version: 1,
            descriptor_sha256: r.descriptor_sha256,
            process_sha256: digest(&r.process)?,
            readiness_sha256: r.readiness_sha256,
            runtime_bindings: r
                .service
                .members
                .iter()
                .map(|m| (m.agent_id.clone(), m.runtime_manifest_sha256))
                .collect(),
        };
        self.binds.fetch_add(1, Ordering::SeqCst);
        self.bindings
            .lock()
            .unwrap()
            .insert(r.process.operation_id.clone(), receipt.clone());
        Ok(receipt)
    }
    fn observe_binding(
        &self,
        r: &NativeServiceBindingRequest,
    ) -> io::Result<Option<NativeServiceBindingReceipt>> {
        Ok(self
            .bindings
            .lock()
            .unwrap()
            .get(&r.process.operation_id)
            .cloned()
            .map(|mut receipt| {
                receipt.readiness_sha256 = r.readiness_sha256;
                receipt
            }))
    }
    fn unbind(
        &self,
        r: &NativeServiceBindingRequest,
        _: &NativeServiceBindingReceipt,
    ) -> io::Result<()> {
        self.bindings
            .lock()
            .unwrap()
            .remove(&r.process.operation_id);
        Ok(())
    }
}
struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    paths: Arc<Mutex<Vec<String>>>,
}
impl Server {
    fn start(alias: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let flag = stop.clone();
        let seen = paths.clone();
        let alias = alias.to_owned();
        let worker = thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut data = Vec::new();
                        while !data.ends_with(b"\r\n\r\n") {
                            let mut b = [0];
                            if stream.read_exact(&mut b).is_err() {
                                break;
                            }
                            data.push(b[0]);
                            if data.len() > 16384 {
                                break;
                            }
                        }
                        let wire = String::from_utf8_lossy(&data);
                        let path = wire
                            .lines()
                            .next()
                            .unwrap_or("")
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .to_owned();
                        seen.lock().unwrap().push(path.clone());
                        let body = if path == "/health" {
                            json!({"status":"ok"})
                        } else {
                            json!({"data":[{"id":alias}]})
                        }
                        .to_string();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(body.as_bytes());
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            address,
            stop,
            thread: Some(worker),
            paths,
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

#[cfg(windows)]
const SCRIPT: &str = r#"$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$q=[Console]::In.ReadToEnd()|ConvertFrom-Json
$file=$env:LOCAL_AI_ACTIVATION_FIXTURE
$current=if(Test-Path -LiteralPath $file){Get-Content -Raw -LiteralPath $file|ConvertFrom-Json}else{$null}
function Emit($value){[Console]::Out.Write(($value|ConvertTo-Json -Compress -Depth 8))}
if(Test-Path -LiteralPath ($file+'.unreachable')){throw 'Synthetic unreachable lifecycle adapter'}
if(Test-Path -LiteralPath ($file+'.absent')){Emit @{state='absent';operation_id=$q.operation_id;definitive=$false};exit 0}
if($q.action -eq 'start'){
 if($current){Emit @{state='running';receipt=$current};exit 0}
 if(Test-Path -LiteralPath ($file+'.reject-start')){
  [IO.File]::AppendAllText($env:LOCAL_AI_FIXTURE_START_LOG,($q.operation_id+[Environment]::NewLine))
  exit 17
 }
 $process=Get-Process -Id ([int]$env:LOCAL_AI_FIXTURE_ENGINE_PID)
 $current=@{version=1;operation_id=$q.operation_id;service_id=$q.service_id;descriptor_sha256=$q.descriptor_sha256;engine_identity_sha256=$q.engine_identity_sha256;process_id=$process.Id;start_identity=$process.StartTime.ToUniversalTime().Ticks.ToString()}
 [IO.File]::WriteAllText($file,($current|ConvertTo-Json -Compress))
 [IO.File]::AppendAllText($env:LOCAL_AI_FIXTURE_START_LOG,($q.operation_id+[Environment]::NewLine))
 if($env:LOCAL_AI_FIXTURE_LOST_RESPONSE -eq '1'){exit 17}
 Emit @{state='running';receipt=$current};exit 0
}
if(-not $current){Emit @{state='absent';operation_id=$q.operation_id;definitive=$true};exit 0}
if($current.operation_id -ne $q.operation_id){throw 'Different exact operation'}
$process=Get-Process -Id $current.process_id -ErrorAction SilentlyContinue
if(-not $process){Emit @{state='exited';receipt=$current};exit 0}
if($process.StartTime.ToUniversalTime().Ticks.ToString() -ne $current.start_identity){throw 'Different process birth'}
if($q.action -eq 'stop'){
 Stop-Process -Id $current.process_id -Force
 Remove-Item -LiteralPath $file
 Emit @{state='absent';operation_id=$q.operation_id;definitive=$true};exit 0
}
if($q.action -ne 'observe'){throw 'Unknown operation'}
Emit @{state='running';receipt=$current}
"#;

#[cfg(windows)]
struct OwnedChild(Child);
#[cfg(windows)]
impl std::ops::Deref for OwnedChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}
#[cfg(windows)]
impl std::ops::DerefMut for OwnedChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}
#[cfg(windows)]
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[cfg(windows)]
struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    registry: PathBuf,
    host: Arc<Host>,
    server: Server,
    engine: Option<OwnedChild>,
    pins: BTreeMap<String, NativeSupportingEvidence>,
    service: Arc<NativeAgentActivationService>,
    hashes: BTreeMap<String, Sha256Digest>,
}
#[cfg(windows)]
impl Fixture {
    fn new(ids: &[&str], response_lost: bool, alias: &str) -> Self {
        use std::os::windows::process::CommandExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        local_ai_host::private_fs::restrict(&root).unwrap();
        let registry = root.join("agents");
        let records = root.join("activation");
        let workspace = root.join("adapter");
        directory(&workspace).unwrap();
        let program = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/WindowsPowerShell/v1.0/powershell.exe")
            .canonicalize()
            .unwrap();
        let engine = OwnedChild(
            Command::new(local_ai_host::shell_path(&program).unwrap())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Start-Sleep -Seconds 600",
                ])
                .creation_flags(0x08000000)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        for id in ids {
            agents::execute(&registry,&serde_json::to_vec(&json!({"action":"save","agent":{"id":id,"connection_id":"fixture","gpu":"CPU-only","profile":"synthetic-no-model","context_tokens":65536,"role":"worker"}})).unwrap()).unwrap();
        }
        agents::execute(&registry,&serde_json::to_vec(&json!({"action":"verify","ids":ids,"evidence":root.join("synthetic-component-evidence"),"min_free_mib":1024,"successful_turns":ids.len(),"source_commit":"0000000000000000000000000000000000000000","runtime_fingerprints":["synthetic CPU lifecycle fixture; no model qualification"]})).unwrap()).unwrap();
        let rows = agents::inspect_readonly(&registry).unwrap().unwrap();
        let mut hashes = BTreeMap::new();
        let mut members = Vec::new();
        for row in rows["agents"].as_array().unwrap() {
            let id = row["id"].as_str().unwrap().to_owned();
            let hash = row["config_hash"].as_str().unwrap().parse().unwrap();
            hashes.insert(id.clone(), hash);
            members.push(NativeAgentServiceMember {
                agent_id: id,
                connection_id: "fixture".into(),
                gpu: "CPU-only".into(),
                config_hash: hash,
                model: ModelProfileReference {
                    profile_id: "synthetic-no-model".into(),
                    context_tokens: 65536,
                    manifest_sha256: Some(Sha256Digest::hash(b"synthetic-profile")),
                },
                runtime_manifest_sha256: Sha256Digest::hash(b"synthetic-runtime"),
                inference_recipe_sha256: Sha256Digest::hash(b"synthetic-recipe"),
                behavior_profile_sha256: Sha256Digest::hash(b"synthetic-behavior"),
            });
        }
        let server = Server::start(alias);
        let host = Arc::new(Host::default());
        *host.removal_registry.lock().unwrap()=Some(registry.clone());
        host.idle.store(true, Ordering::SeqCst);
        let script = workspace.join("adapter.ps1");
        let mut script_file = private_fs::create_file(&script, false).unwrap();
        script_file.write_all(SCRIPT.as_bytes()).unwrap();
        script_file.sync_all().unwrap();
        drop(script_file);
        let mut environment = BTreeMap::new();
        for name in [
            "SystemRoot",
            "WINDIR",
            "ProgramData",
            "TEMP",
            "TMP",
            "USERPROFILE",
        ] {
            if let Ok(value) = std::env::var(name) {
                environment.insert(name.into(), value);
            }
        }
        environment.insert(
            "LOCAL_AI_ACTIVATION_FIXTURE".into(),
            local_ai_host::shell_path(&workspace)
                .unwrap()
                .join("process.json")
                .to_string_lossy()
                .into_owned(),
        );
        environment.insert(
            "LOCAL_AI_FIXTURE_START_LOG".into(),
            local_ai_host::shell_path(&workspace)
                .unwrap()
                .join("starts.txt")
                .to_string_lossy()
                .into_owned(),
        );
        environment.insert(
            "LOCAL_AI_FIXTURE_ENGINE_PID".into(),
            engine.id().to_string(),
        );
        if response_lost {
            environment.insert("LOCAL_AI_FIXTURE_LOST_RESPONSE".into(), "1".into());
        }
        let descriptor = NativeAgentServiceDescriptor {
            version: 1,
            service_id: "cpu-fixture".into(),
            execution_host_id: "H1".into(),
            members,
            engine_identity_sha256: Sha256Digest::hash(&std::fs::read(&program).unwrap()),
            adapter: NativeServiceAdapter {
                executable: NativeSupportingEvidence {
                    path: program,
                    sha256: Sha256Digest::hash(
                        &std::fs::read(
                            PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                                .join("System32/WindowsPowerShell/v1.0/powershell.exe"),
                        )
                        .unwrap(),
                    ),
                },
                arguments: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    SCRIPT.into(),
                ],
                supporting_files: vec![NativeSupportingEvidence {
                    path: script,
                    sha256: Sha256Digest::hash(SCRIPT.as_bytes()),
                }],
                environment,
                working_directory: workspace.clone(),
                operation_timeout_ms: 20000,
            },
            readiness: NativeServiceReadiness {
                address: server.address,
                model_alias: "cpu-fixture-alias".into(),
                bearer_token_file: None,
            },
            retained_process: None,
            retained_process_source: None,
        };
        let descriptor_file = root.join("descriptor.json");
        let bytes = serde_json::to_vec(&descriptor).unwrap();
        let mut file = private_fs::create_file(&descriptor_file, false).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let pins = BTreeMap::from([(
            "cpu-fixture".into(),
            NativeSupportingEvidence {
                path: descriptor_file,
                sha256: Sha256Digest::hash(&bytes),
            },
        )]);
        let service = NativeAgentActivationService::open(
            &records,
            registry.clone(),
            "H1".into(),
            pins.clone(),
            host.clone(),
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            registry,
            host,
            server,
            engine: Some(engine),
            pins,
            service,
            hashes,
        }
    }
    fn run_to(&self, id: &str, phase: fn(&Phase) -> bool) {
        for _ in 0..24 {
            self.service.tick().unwrap();
            let job = self.service.load(id).unwrap();
            if phase(&job.phase) {
                return;
            }
            if matches!(job.phase, Phase::NeedsAttention | Phase::Failed) {
                panic!("activation stopped: {}", public_job(&job));
            }
        }
        panic!("CPU fixture did not reach expected phase");
    }
    fn enqueue(&self, id: &str) -> String {
        self.service.enqueue(id, self.hashes[id]).unwrap()["job"]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    fn enabled(&self, id: &str) -> bool {
        agents::inspect_readonly(&self.registry).unwrap().unwrap()["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()["enabled"]
            == true
    }
    fn starts(&self) -> usize {
        std::fs::read_to_string(self.root.join("adapter/starts.txt"))
            .unwrap_or_default()
            .lines()
            .count()
    }
}
#[cfg(windows)]
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.engine.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(windows)]
#[test]
fn one_empty_actor_accepts_committed_descriptor_metadata_idempotently_without_launching() {
    let f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
    let root=f.root.join("dynamic-empty-actor");
    let actor=NativeAgentActivationService::open(&root,f.registry.clone(),"H1".into(),BTreeMap::new(),f.host.clone()).unwrap();
    assert_eq!(actor.snapshot().unwrap()["setup_available"],false);
    actor.admit_descriptor(&f.pins["cpu-fixture"]).unwrap();actor.admit_descriptor(&f.pins["cpu-fixture"]).unwrap();
    assert_eq!(actor.snapshot().unwrap()["setup_available"],true);assert_eq!(f.starts(),0);
    let mut other=actor.selected("D1").unwrap().descriptor;other.service_id="other-synthetic-service".into();
    let bytes=serde_json::to_vec(&other).unwrap();let path=f.root.join("other-descriptor.json");
    let mut file=private_fs::create_file(&path,false).unwrap();file.write_all(&bytes).unwrap();drop(file);
    assert!(actor.admit_descriptor(&NativeSupportingEvidence{path,sha256:Sha256Digest::hash(&bytes)}).is_err());
    drop(actor);
    let restored=NativeAgentActivationService::open(&root,f.registry.clone(),"H1".into(),BTreeMap::new(),f.host.clone()).unwrap();
    restored.admit_descriptor(&f.pins["cpu-fixture"]).unwrap();restored.tick().unwrap();assert_eq!(f.starts(),0,"Restore/status have no owner activation job to run");
}

#[cfg(windows)]
#[test]
fn missing_launch_response_and_definitive_absence_settle_before_an_explicit_retry() {
    let f = Fixture::new(&["D1"], false, "cpu-fixture-alias");
    let marker = f.root.join("adapter/process.json.reject-start");
    std::fs::write(&marker, b"fail before readiness").unwrap();
    let first = f.enqueue("D1");
    f.run_to(&first, |phase| matches!(phase, Phase::Failed));
    let failed = f.service.load(&first).unwrap();
    assert!(failed.cleanup_confirmed);
    assert!(failed.message.contains("Model launch ended before readiness"));
    assert!(!f.enabled("D1"));
    assert_eq!(f.starts(), 1);
    for _ in 0..3 {
        f.service.tick().unwrap();
    }
    assert_eq!(f.service.load(&first).unwrap().revision, failed.revision);
    assert_eq!(f.starts(), 1);
    std::fs::remove_file(marker).unwrap();
    let second = f.enqueue("D1");
    f.run_to(&second, |phase| matches!(phase, Phase::Complete));
    assert_ne!(f.service.load(&second).unwrap().operation_id, failed.operation_id);
    assert_eq!(f.starts(), 2);
    assert!(f.enabled("D1"));
}

#[cfg(windows)]
#[test]
fn actual_bounded_adapter_readiness_and_shared_group_resume_use_one_owned_cpu_process() {
    let mut f = Fixture::new(&["D1", "D2"], true, "cpu-fixture-alias");
    let first = f.enqueue("D1");
    let second = f.enqueue("D2");
    assert_ne!(first, second);
    assert_eq!(
        f.service.load(&second).unwrap().dependency.as_deref(),
        Some(first.as_str())
    );
    f.run_to(&first, |p| matches!(p, Phase::Complete));
    f.run_to(&second, |p| matches!(p, Phase::Complete));
    assert!(f.enabled("D1") && f.enabled("D2"));
    assert_eq!(
        f.starts(),
        1,
        "ambiguous launch response must be observed, never replayed"
    );
    assert_eq!(f.host.binds.load(Ordering::SeqCst), 1);
    let process = f.service.load(&first).unwrap().process.unwrap();
    f.service = NativeAgentActivationService::open(
        &f.root.join("activation"),
        f.registry.clone(),
        "H1".into(),
        f.pins.clone(),
        f.host.clone(),
    )
    .unwrap();
    assert!(f.service.load(&first).unwrap().process.as_ref() == Some(&process));
    assert!(f.service.disable("D1").unwrap()["service_retained"] == true);
    assert!(!f.enabled("D1"));
    assert!(f.engine.as_mut().unwrap().try_wait().unwrap().is_none());
    f.service.disable("D2").unwrap();
    f.run_to(&first, |p| matches!(p, Phase::Cancelled));
    assert!(!f.enabled("D2"));
    assert!(f.engine.as_mut().unwrap().wait().unwrap().success() == false);
    assert!(
        f.server
            .paths
            .lock()
            .unwrap()
            .iter()
            .all(|p| p == "/health" || p == "/v1/models")
    );
    assert!(f.host.bindings.lock().unwrap().is_empty());
}
#[cfg(windows)]
#[test]
fn busy_disable_removes_eligibility_requests_stop_and_preserves_shared_engine(){
    let mut f=Fixture::new(&["D1","D2"],false,"cpu-fixture-alias");
    for id in ["D1","D2"]{agents::execute(&f.registry,&serde_json::to_vec(&json!({"action":"enable","id":id,"enabled":true})).unwrap()).unwrap();}
    f.host.idle.store(false,Ordering::SeqCst);
    let state=f.service.disable("D1").unwrap();
    assert!(!f.enabled("D1"));assert!(f.enabled("D2"));assert_eq!(state["work_settled"],false);assert_eq!(state["cleanup_pending"],true);
    assert_eq!(state["service_retained"],true);assert_eq!(f.host.stop_calls.load(Ordering::SeqCst),1);
    assert!(f.engine.as_mut().unwrap().try_wait().unwrap().is_none(),"Another enabled member keeps the engine");
    f.host.idle.store(true,Ordering::SeqCst);assert_eq!(f.service.disable("D1").unwrap()["work_settled"],true);
}
#[cfg(windows)]
#[test]
fn concurrent_disable_fences_enable_for_only_its_agent(){
    let f=Fixture::new(&["D1","D2"],false,"cpu-fixture-alias");
    let guard=f.service.begin_disable("D1").unwrap();
    assert!(f.service.disable_pending("D1").unwrap());assert!(!f.service.disable_pending("D2").unwrap());
    assert!(f.service.enqueue("D1",f.hashes["D1"]).unwrap_err().to_string().contains("Disable"));
    drop(guard);assert!(!f.service.disable_pending("D1").unwrap());
}
#[cfg(windows)]
#[test]
fn disable_beats_async_enable_while_owner_stop_is_waiting(){
    let mut f=Fixture::new(&["D1","D2"],false,"cpu-fixture-alias");
    let job=f.enqueue("D1");f.run_to(&job,|phase|matches!(phase,Phase::Enable));
    agents::execute(&f.registry,&serde_json::to_vec(&json!({"action":"enable","id":"D2","enabled":true})).unwrap()).unwrap();
    f.host.idle.store(false,Ordering::SeqCst);
    let(entered_tx,entered_rx)=std::sync::mpsc::channel();let(release_tx,release_rx)=std::sync::mpsc::channel();
    *f.host.stop_pause.lock().unwrap()=Some((entered_tx,release_rx));
    let service=f.service.clone();let disabling=thread::spawn(move||service.disable("D1"));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!f.enabled("D1"),"Eligibility is already off while exact Stop is pending");
    f.service.tick().unwrap();assert!(!f.enabled("D1"),"A previously queued Enable must not turn it back on");
    assert!(f.enabled("D2"));assert!(f.engine.as_mut().unwrap().try_wait().unwrap().is_none());
    f.host.idle.store(true,Ordering::SeqCst);release_tx.send(()).unwrap();
    assert_eq!(disabling.join().unwrap().unwrap()["enabled"],false);assert!(!f.enabled("D1"));
}
#[cfg(windows)]
#[test]
fn disable_eligibility_does_not_depend_on_missing_or_stale_service_descriptor(){
    for stale in [false,true]{
        let mut f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
        agents::execute(&f.registry,&serde_json::to_vec(&json!({"action":"enable","id":"D1","enabled":true})).unwrap()).unwrap();
        let actor=if stale{f.host.verify_unavailable.store(true,Ordering::SeqCst);f.service.clone()}else{NativeAgentActivationService::open(&f.root.join("empty-actor"),f.registry.clone(),"H1".into(),BTreeMap::new(),f.host.clone()).unwrap()};
        let state=actor.disable("D1").unwrap();assert_eq!(state["enabled"],false);assert!(!f.enabled("D1"));
        assert_eq!(state["cleanup_pending"],true);assert!(state["cleanup_error"].is_string());assert_eq!(f.host.stop_calls.load(Ordering::SeqCst),1);
        assert!(f.engine.as_mut().unwrap().try_wait().unwrap().is_none(),"No process cleanup is invented without verified ownership");
    }
}

#[cfg(windows)]
#[test]
fn owner_ensure_retires_only_definitely_absent_owned_generation_and_retries_after_restart() {
    let mut f = Fixture::new(&["D1", "D2"], false, "cpu-fixture-alias");
    let first = f.enqueue("D1");
    f.run_to(&first, |p| matches!(p, Phase::Complete));
    let old = f.service.load(&first).unwrap();
    assert_eq!(f.service.ensure_activation("D1", f.hashes["D1"]).unwrap()["ready"], true);
    assert_eq!(f.starts(), 1);
    let marker = f.root.join("adapter/process.json.unreachable");
    std::fs::write(&marker, b"fixture").unwrap();
    assert!(f.service.ensure_activation("D1", f.hashes["D1"]).is_err());
    assert!(!f.service.load(&first).unwrap().cleanup_confirmed);
    std::fs::remove_file(marker).unwrap();
    let uncertain = f.root.join("adapter/process.json.absent");
    std::fs::write(&uncertain, b"fixture").unwrap();
    let uncertain_result = f.service.ensure_activation("D1", f.hashes["D1"]).unwrap();
    f.run_to(uncertain_result["job"]["id"].as_str().unwrap(), |p| matches!(p, Phase::Failed));
    assert!(!f.service.load(&first).unwrap().cleanup_confirmed);
    assert_eq!(f.starts(), 1);
    assert!(!f.host.bindings.lock().unwrap().is_empty());
    std::fs::remove_file(uncertain).unwrap();
    // Fixture adapter declares absence. This only manipulates fixture receipts;
    // the bounded synthetic sleeper is disposed by Fixture, not a real model.
    std::fs::remove_file(f.root.join("adapter/process.json")).unwrap();
    let result = f.service.ensure_activation("D1", f.hashes["D1"]).unwrap();
    let replacement = result["job"]["id"].as_str().unwrap().to_owned();
    f.run_to(&replacement, |p| matches!(p, Phase::RetiringGeneration));
    f.host.idle.store(false, Ordering::SeqCst);
    f.service.tick().unwrap();
    assert!(!f.host.bindings.lock().unwrap().is_empty());
    assert_eq!(f.starts(), 1);
    f.host.idle.store(true, Ordering::SeqCst);
    f.service = NativeAgentActivationService::open(&f.root.join("activation"), f.registry.clone(), "H1".into(), f.pins.clone(), f.host.clone()).unwrap();
    // Repeat retirement after interruption, including an already-unbound CAS.
    let request = binding_request(&f.service.selected("D1").unwrap(), &old).unwrap();
    f.host.unbind(&request, old.binding.as_ref().unwrap()).unwrap();
    f.run_to(&replacement, |p| matches!(p, Phase::Complete));
    assert!(f.service.load(&first).unwrap().cleanup_confirmed);
    assert_ne!(f.service.load(&replacement).unwrap().operation_id, old.operation_id);
    assert_eq!(f.starts(), 2);
    assert_eq!(f.service.ensure_activation("D1", f.hashes["D1"]).unwrap()["ready"], true);
    assert_eq!(f.starts(), 2);
}

#[cfg(windows)]
#[test]
fn retained_owner_start_waiters_survive_restart_without_replaying_claims_and_stop_cancels() {
    let mut f = Fixture::new(&["D1"], false, "cpu-fixture-alias");
    let job = f.enqueue("D1");
    let intent = NativeOwnerStartIntent {chat_id:"fixture-chat".into(),selection_sha256:Sha256Digest::hash(b"exact saved selection"),agent_id:"D1".into(),config_hash:f.hashes["D1"],owner_request_id:"explicit-send-1".into(),stop_fence:None};
    f.service.defer_owner_start(&job, intent.clone()).unwrap();
    f.service.defer_owner_start(&job, intent.clone()).unwrap();
    let mut another_send=intent.clone();another_send.owner_request_id="explicit-send-2".into();
    assert_eq!(f.service.defer_owner_start(&job,another_send).unwrap()["coalesced"],true);
    assert!(f.service.claim_owner_start(&job, &intent).is_err());
    let mut wrong = intent.clone(); wrong.selection_sha256 = Sha256Digest::hash(b"wrong selection");
    assert!(f.service.defer_owner_start(&job, wrong).is_err());
    let mut wrong_config = intent.clone(); wrong_config.config_hash = Sha256Digest::hash(b"wrong config");
    assert!(f.service.defer_owner_start(&job, wrong_config).is_err());
    f.run_to(&job, |p| matches!(p, Phase::Complete));
    assert_eq!(f.service.owner_start_waiters().unwrap()["entries"].as_array().unwrap().len(),1);
    let claim = f.service.claim_owner_start(&job, &intent).unwrap();
    f.service = NativeAgentActivationService::open(&f.root.join("activation"),f.registry.clone(),"H1".into(),f.pins.clone(),f.host.clone()).unwrap();
    assert_eq!(f.service.owner_start_waiters().unwrap()["entries"][0]["needs_reconciliation"],true);
    assert!(f.service.claim_owner_start(&job, &intent).is_err());
    assert!(f.service.settle_owner_start(&job, &intent,"wrong-token").is_err());
    f.service.cancel_owner_starts(&intent.chat_id).unwrap();
    assert!(f.service.settle_owner_start(&job, &intent,&claim).is_err());
    assert!(f.service.owner_start_waiters().unwrap()["entries"].as_array().unwrap().is_empty());
    let mut next = intent.clone(); next.owner_request_id = "explicit-resume-2".into();
    f.service.defer_owner_start(&job,next.clone()).unwrap();
    let token = f.service.claim_owner_start(&job,&next).unwrap();
    f.service.settle_owner_start(&job,&next,&token).unwrap();
    f.service.settle_owner_start(&job,&next,&token).unwrap();
    assert!(f.service.owner_start_waiters().unwrap()["entries"].as_array().unwrap().is_empty());
    assert_eq!(f.starts(),1,"waiter APIs never launch inference or another service");
    let instance=uuid::Uuid::new_v4();
    let old_fence=serde_json::from_value(json!({"instance_id":instance,"generation":0})).unwrap();
    let new_fence=serde_json::from_value(json!({"instance_id":instance,"generation":2})).unwrap();
    let mut old=intent.clone();old.owner_request_id="same-pending-prompt".into();old.stop_fence=Some(old_fence);
    f.service.defer_owner_start(&job,old.clone()).unwrap();
    f.service.cancel_owner_starts_before(&old.chat_id,&new_fence).unwrap();
    let mut latest=old.clone();latest.stop_fence=Some(new_fence.clone());
    f.service.defer_owner_start(&job,latest.clone()).unwrap();
    f.service.cancel_owner_starts_before(&old.chat_id,&new_fence).unwrap();
    f.service.cancel_owner_start(&old).unwrap();
    assert_eq!(f.service.owner_start_waiters().unwrap()["entries"].as_array().unwrap().len(),1,"late Stop/defer cleanup must preserve newer explicit Resume");
    let retained:NativeOwnerStartIntent=serde_json::from_value(f.service.owner_start_waiters().unwrap()["entries"][0]["waiter"]["intent"].clone()).unwrap();
    assert_eq!(retained,latest);
}

#[cfg(windows)]
#[test]
fn registered_owner_api_defers_coalesces_drains_once_and_preserves_newer_resume_after_stop() {
    use crate::{native_chat_coordinator::{NativeChatCoordinator,NativeChatWorkerFactory,NativeChatWorkerStartRequest},native_chat_worker::NativeChatWorkerConfig,owner_ui_registry::{OwnerUiRegistry,NewChat,SelectTarget},service::owner::{OwnerApi,NativeChatIngressBinding}};
    struct ComponentFactory {manifest:crate::native_chat_startup::NativeChatStartupManifest,calls:Arc<Mutex<Vec<String>>>,output:PathBuf,pause:Mutex<Option<(std::sync::mpsc::Sender<()>,std::sync::mpsc::Receiver<()>)>>}
    impl NativeChatWorkerFactory for ComponentFactory {
        fn chat_model_selection(&self,chat:&crate::owner_ui_registry::ChatRecord)->io::Result<crate::native_chat_startup::NativeChatModelSelection> {
            Ok(crate::native_chat_startup::NativeChatModelSelection {version:1,execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,revision:1,logical_agent:self.manifest.agents[0].clone(),variant:crate::native_chat_startup::NativeModelVariant {version:1,source_sha256:Sha256Digest::hash(b"CPU-only registered owner flow fixture; no model qualification"),startup:self.manifest.clone(),source_agent_id:"D1".into()},previous_sha256:None,owner_request_id:None})
        }
        fn prepare(&self,request:&NativeChatWorkerStartRequest)->io::Result<NativeChatWorkerConfig> {
            if let Some((entered,release))=self.pause.lock().unwrap().take() {
                entered.send(()).unwrap();release.recv().unwrap();
            }
            let text=request.first_message.as_ref().unwrap().text.clone();
            self.calls.lock().unwrap().push(text.clone());
            std::fs::write(&self.output,text)?;
            Err(fail("CPU-only launch-boundary fixture; no model or native worker turn"))
        }
    }
    let f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
    let (_startup_temp,mut manifest,_)=crate::native_chat_startup::tests::fixture();
    let app=manifest.platform_config.state.directory.clone();
    let member=f.service.selected("D1").unwrap().descriptor.members[0].clone();
    let agent=&mut manifest.agents[0];
    agent.connection_id=Some(member.connection_id.clone());agent.model=member.model.clone();
    agent.runtime_manifest.sha256=member.runtime_manifest_sha256;agent.inference_recipe.sha256=member.inference_recipe_sha256;agent.behavior_profile.manifest_sha256=member.behavior_profile_sha256;
    agent.launch_authority=Some(crate::native_launch_authority::NativeLaunchSelection::Registered {registry_root:f.registry.clone(),agent_id:"D1".into(),expected_config_hash:member.config_hash});
    manifest.defaults.initial_model=member.model.clone();manifest.defaults.connection_id=member.connection_id.clone();
    let metadata=f.root.join("owner-metadata");directory(&metadata).unwrap();
    let control=f.root.join("owner-control");directory(&control).unwrap();
    let mut registry=OwnerUiRegistry::open(&metadata,&app,"H1").unwrap();
    let chat=registry.create_chat(NewChat {id:uuid::Uuid::new_v4().to_string(),name:"Registered CPU flow".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(manifest.defaults.general_working_directory.clone()),conversation_id:None,model:Some(member.model.clone()),created_ms:1}).unwrap();
    let owner=Arc::new(OwnerApi::new(registry,"H1".into(),app.clone(),control));
    let calls=Arc::new(Mutex::new(Vec::new()));let output=f.root.join("launch-effect.txt");
    let factory=Arc::new(ComponentFactory {manifest:manifest.clone(),calls:calls.clone(),output:output.clone(),pause:Mutex::new(None)});
    let coordinator=Arc::new(NativeChatCoordinator::new("H1".into(),app.clone(),factory.clone()).unwrap());
    owner.attach_chat_ingress(NativeChatIngressBinding {coordinator,initial_agent_id:"D1".into(),initial_model:member.model,general_working_directory:manifest.defaults.general_working_directory.clone(),owner_iana_zone:"America/Phoenix".into(),initial_access:crate::owner_ui_registry::OwnerAccessMode::Limited,initial_thinking:crate::owner_ui_registry::OwnerThinkingEffort::High,connection_id:"fixture".into(),owner_library:None,runtime_roster:None}).unwrap();
    // Explicit synthetic host/service fixture, never a production authority admission.
    *owner.agent_activations.lock().unwrap()=Some(f.service.clone());
    let send=|text:&str| {let request_id=uuid::Uuid::new_v4().to_string();owner.chat_control("POST","/api/messages",&serde_json::to_vec(&json!({"action":"add","chat_id":chat.id,"id":request_id,"request_id":request_id,"text":text,"create_goal":false,"project":"General","execution_host_id":"H1","thinking_effort":"high","attachments":[],"connection_id":"fixture"})).unwrap())};
    assert_eq!(send("first saved prompt").0,200);
    assert_eq!(send("second saved prompt").0,200);
    assert!(calls.lock().unwrap().is_empty());
    assert_eq!(f.service.owner_start_waiters().unwrap()["entries"].as_array().unwrap().len(),1);
    // Reopen only the coordinator: durable waiters remain, but this backend
    // has never seen the chat and has no slot. Stop must still cancel them.
    let previous=owner.chat_ingress().unwrap();
    let rebooted=Arc::new(NativeChatCoordinator::new("H1".into(),app,factory.clone()).unwrap());
    assert!(rebooted.snapshot(&chat).unwrap().is_none());
    let replacement=NativeChatIngressBinding {coordinator:rebooted.clone(),initial_agent_id:previous.initial_agent_id.clone(),initial_model:previous.initial_model.clone(),general_working_directory:previous.general_working_directory.clone(),owner_iana_zone:previous.owner_iana_zone.clone(),initial_access:previous.initial_access,initial_thinking:previous.initial_thinking,connection_id:previous.connection_id.clone(),owner_library:None,runtime_roster:None};
    *owner.ingress.lock().unwrap()=Some(Arc::new(replacement));
    let stop=owner.chat_control("POST","/api/stop",&serde_json::to_vec(&json!({"chat_id":chat.id})).unwrap());assert_eq!(stop.0,200);
    assert!(f.service.owner_start_waiters().unwrap()["entries"].as_array().unwrap().is_empty());
    assert_eq!(rebooted.snapshot(&chat).unwrap().unwrap().stop_requested,true);
    assert!(calls.lock().unwrap().is_empty(),"Stop with no prior slot cannot prepare a worker");
    assert_eq!(owner.chat_control("POST","/api/resume",&serde_json::to_vec(&json!({"chat_id":chat.id})).unwrap()).0,200);
    let entries=f.service.owner_start_waiters().unwrap();let job=entries["entries"][0]["job_id"].as_str().unwrap();
    f.run_to(job,|p|matches!(p,Phase::Complete));
    // Exercise the actual coordinator preparing state, not a hand-made status.
    let (entered_rx,release_tx,preparing)= {
        let (entered_tx,entered_rx)=std::sync::mpsc::channel();let (release_tx,release_rx)=std::sync::mpsc::channel();
        *factory.pause.lock().unwrap()=Some((entered_tx,release_rx));
        let binding=owner.chat_ingress().unwrap();let reservation=binding.coordinator.reserve_start(&chat).unwrap();
        let root=owner.registry.lock().unwrap().chat_resource_root(&chat.id).unwrap();
        let live_owner=owner.clone();let live_chat=chat.clone();
        let preparing=std::thread::spawn(move||live_owner.start_retained_ready(&binding,&live_chat,&root,reservation));
        (entered_rx,release_tx,preparing)
    };
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(rebooted.snapshot(&chat).unwrap().unwrap().preparing);
    owner.tick_pending_owner_starts().unwrap();
    let pending=f.service.owner_start_waiters().unwrap();
    assert_eq!(pending["entries"][0]["waiter"]["state"],"pending");
    assert_eq!(pending["entries"][0]["needs_reconciliation"],false,"unlaunched continuation stays retryable while another preparation is active");
    release_tx.send(()).unwrap();assert!(preparing.join().unwrap().is_err());
    owner.tick_pending_owner_starts().unwrap();
    owner.tick_pending_owner_starts().unwrap();
    assert_eq!(&*calls.lock().unwrap(),&["first saved prompt","first saved prompt"],"one independent preparing call and exactly one deferred attempt");
    assert_eq!(std::fs::read_to_string(output).unwrap(),"first saved prompt");
    let waiting=f.service.owner_start_waiters().unwrap();
    assert_eq!(waiting["entries"][0]["needs_reconciliation"],true,"ambiguous prepare result never blindly replays");
    let root=owner.registry.lock().unwrap().chat_resource_root(&chat.id).unwrap();
    let queued=crate::chat_queue::execute(&root.join("owner-prompts.sqlite"),&serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap()).unwrap();
    let texts:Vec<_>=queued["items"].as_array().unwrap().iter().map(|v|v["prompt"]["text"].as_str().unwrap()).collect();
    assert_eq!(texts,["first saved prompt","second saved prompt"]);
}
#[cfg(windows)]
#[test]
fn wrong_ready_alias_never_binds_or_enables_and_failure_cleans_exact_owned_process() {
    let mut f = Fixture::new(&["D1"], false, "different-model");
    let id = f.enqueue("D1");
    f.run_to(&id, |p| matches!(p, Phase::Readiness));
    f.service.tick().unwrap();
    assert!(matches!(
        f.service.load(&id).unwrap().phase,
        Phase::Cancelling
    ));
    assert!(!f.enabled("D1"));
    assert_eq!(f.host.binds.load(Ordering::SeqCst), 0);
    f.run_to(&id, |p| matches!(p, Phase::Failed));
    assert!(f.service.load(&id).unwrap().cleanup_confirmed);
    assert!(f.engine.as_mut().unwrap().wait().unwrap().success() == false);
}
#[cfg(windows)]
#[test]
fn stale_configuration_and_changed_script_are_rejected_before_adapter_effects() {
    let f = Fixture::new(&["D1"], false, "cpu-fixture-alias");
    let stale = Sha256Digest::hash(b"not selected");
    assert!(f.service.enqueue("D1", stale).is_err());
    assert!(f.service.jobs().unwrap().is_empty());
    assert_eq!(f.starts(), 0);
    std::fs::write(f.root.join("adapter/adapter.ps1"), "throw 'changed'").unwrap();
    assert!(f.service.enqueue("D1", f.hashes["D1"]).is_err());
    assert!(f.service.jobs().unwrap().is_empty());
    assert!(!f.enabled("D1"));
}
#[cfg(windows)]
#[test]
fn owner_enable_requires_current_configuration_but_not_qualification_proof() {
    let f = Fixture::new(&["D1"], false, "cpu-fixture-alias");
    let selected = f.service.selected("D1").unwrap();
    let (hash, proof) = f.service.proof(&selected, "D1").unwrap();
    assert!(
        agents::enable_if_current(
            &f.registry,
            "D1",
            hash,
            Sha256Digest::hash(b"changed proof")
        )
        .is_ok()
    );
    assert!(f.enabled("D1"));
    agents::execute(&f.registry,&serde_json::to_vec(&json!({"action":"enable","id":"D1","enabled":false})).unwrap()).unwrap();
    agents::execute(&f.registry,&serde_json::to_vec(&json!({"action":"save","agent":{"id":"D1","connection_id":"fixture","gpu":"CPU-only","profile":"synthetic-no-model","context_tokens":66560,"role":"worker"}})).unwrap()).unwrap();
    assert!(agents::enable_if_current(&f.registry, "D1", hash, proof).is_err());
    assert!(!f.enabled("D1"));
    assert_eq!(f.starts(), 0);
}
#[cfg(windows)]
#[test]
fn idle_wait_and_cancel_before_launch_do_not_create_engine_or_binding_effects() {
    let f = Fixture::new(&["D1"], false, "cpu-fixture-alias");
    f.host.idle.store(false, Ordering::SeqCst);
    let id = f.enqueue("D1");
    f.service.tick().unwrap();
    f.service.tick().unwrap();
    assert!(matches!(
        f.service.load(&id).unwrap().phase,
        Phase::WaitingIdle
    ));
    assert_eq!(f.starts(), 0);
    f.service.cancel(&id).unwrap();
    f.run_to(&id, |p| matches!(p, Phase::Cancelled));
    assert_eq!(f.starts(), 0);
    assert_eq!(f.host.binds.load(Ordering::SeqCst), 0);
    assert!(!f.enabled("D1"));
}

#[cfg(windows)]
#[test]
fn explicit_same_member_supersession_requires_exact_prior_idle_and_preserves_receipts() {
    let f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
    let old=f.pins["cpu-fixture"].clone();
    let stale=f.service.selected("D1").unwrap();
    let mut next=f.service.selected("D1").unwrap().descriptor;next.service_id="replacement-cpu-fixture".into();
    let bytes=serde_json::to_vec(&next).unwrap();let path=f.root.join("replacement-descriptor.json");
    private_fs::create_file(&path,false).unwrap().write_all(&bytes).unwrap();
    let pin=NativeSupportingEvidence{path,sha256:Sha256Digest::hash(&bytes)};
    assert!(f.service.stage_descriptor(&pin,&[]).is_err());
    f.host.idle.store(false,Ordering::SeqCst);
    assert!(f.service.stage_descriptor(&pin,&[old.clone()]).is_err(),"Busy group cannot be replaced");
    f.host.idle.store(true,Ordering::SeqCst);
    f.service.fence_pending_qualification(&["D1".into()],next.readiness.address).unwrap();
    f.service.stage_descriptor(&pin,&[old.clone()]).unwrap();f.service.stage_descriptor(&pin,&[old.clone()]).unwrap();
    assert_eq!(f.service.selected("D1").unwrap().pin.sha256,pin.sha256);
    assert!(f.service.check_selected_current(&stale).is_err(),"A Send preselected before supersession cannot enqueue the old descriptor afterward");
    f.service.check_selected_current(&f.service.selected("D1").unwrap()).unwrap();
    assert_eq!(pinned(&old,true,MAX_JSON).unwrap().len(),std::fs::metadata(&old.path).unwrap().len() as usize);
    assert_eq!(f.starts(),0,"Staging/replacing metadata cannot launch a model or task");
}

#[cfg(windows)]
#[test]
fn fresh_qualification_retirement_fences_claims_and_stops_only_owned_idle_cpu_generation() {
    let mut f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
    let job=f.enqueue("D1");f.run_to(&job,|p|matches!(p,Phase::Complete));
    let intent=NativeOwnerStartIntent{chat_id:"retirement-fixture-chat".into(),selection_sha256:Sha256Digest::hash(b"selection"),agent_id:"D1".into(),config_hash:f.hashes["D1"],owner_request_id:"explicit-send".into(),stop_fence:None};
    f.service.defer_owner_start(&job,intent.clone()).unwrap();
    let selected=f.service.selected("D1").unwrap();
    assert!(f.service.retire_for_qualification(&["D1".into()],selected.descriptor.readiness.address).is_err());
    let claim=f.service.claim_owner_start(&job,&intent).unwrap();
    assert!(f.service.retire_for_qualification(&["D1".into()],selected.descriptor.readiness.address).is_err(),"Claimed work is not silently replayed or replaced");
    f.service.settle_owner_start(&job,&intent,&claim).unwrap();
    f.service.retiring_services.lock().unwrap().insert(selected.descriptor.service_id.clone());
    assert!(f.service.ensure_activation("D1",f.hashes["D1"]).is_err());
    assert!(f.service.defer_owner_start(&job,intent.clone()).is_err());
    f.service.retiring_services.lock().unwrap().clear();
    f.service.retire_for_qualification(&["D1".into()],selected.descriptor.readiness.address).unwrap();
    let retired=f.service.load(&job).unwrap();assert!(retired.cleanup_confirmed);assert!(matches!(retired.phase,Phase::Cancelled));
    assert!(matches!(adapter(&selected,&retired,"observe").unwrap(),NativeServiceObservation::Absent{definitive:true,..}));
    assert_eq!(f.starts(),1);assert!(selected.pin.path.exists(),"Previous descriptor/proof evidence remains");
    assert!(f.service.ensure_activation("D1",f.hashes["D1"]).is_err(),"Old warm service stays fenced throughout fresh qualification");
    f.service=NativeAgentActivationService::open(&f.root.join("activation"),f.registry.clone(),"H1".into(),f.pins.clone(),f.host.clone()).unwrap();
    // This synchronous metadata-only step runs before any connector async
    // advance, including a completed proof whose admission was not saved.
    f.service.fence_pending_qualification(&["D1".into()],selected.descriptor.readiness.address).unwrap();
    assert!(f.service.ensure_activation("D1",f.hashes["D1"]).is_err(),"Immediate Send cannot restart old engine before qualifier advance");
    f.service.restore_qualification_fence(&["D1".into()],selected.descriptor.readiness.address).unwrap();
    assert!(f.service.ensure_activation("D1",f.hashes["D1"]).is_err(),"Restart reuses confirmed retirement, never restarts the old engine");
    f.service.release_qualification_fence(&["D1".into()],selected.descriptor.readiness.address).unwrap();
    f.service.check_selected_current(&selected).unwrap();assert_eq!(f.starts(),1);
}

#[test]
#[cfg(windows)]
fn owner_removal_stops_exact_shared_cpu_generation_keeps_peer_off_and_cannot_resurrect_on_reopen() {
 let fixture=Fixture::new(&["D1","D2"],false,"cpu-fixture-alias");
 let service=&fixture.service;
 let activation=service.ensure_activation("D1",fixture.hashes["D1"]).unwrap();
 let id=activation["job"]["id"].as_str().unwrap();
 for _ in 0..20 {service.tick().unwrap();if matches!(service.load(id).unwrap().phase,Phase::Complete){break;}}
 assert!(matches!(service.load(id).unwrap().phase,Phase::Complete));
 let before=std::fs::read_dir(&fixture.registry).unwrap().count();assert!(before>0);
 let removal=service.request_removal(vec!["D1".into()],None).unwrap();let removal_id=removal["id"].as_str().unwrap();
 assert!(service.ensure_activation("D2",fixture.hashes["D2"]).is_err(),"Cohort fenced synchronously before asynchronous cleanup");
 for _ in 0..16 {service.tick().unwrap();if service.resume_removal(removal_id).unwrap()["metadata_removed"]==true {break;}}
 let result=service.resume_removal(removal_id).unwrap();assert_eq!(result["metadata_removed"],true,"{result}");assert_eq!(result["status"],"complete","{result}");
 let rows=agents::inspect_readonly(&fixture.registry).unwrap().unwrap();let rows=rows["agents"].as_array().unwrap();assert_eq!(rows.len(),1);assert_eq!(rows[0]["id"],"D2");assert_eq!(rows[0]["enabled"],false);assert_eq!(rows[0]["verified"],false);
 assert!(fixture.host.bindings.lock().unwrap().is_empty());
 let reopened=NativeAgentActivationService::open(service.root(),fixture.registry.clone(),"H1".into(),fixture.pins.clone(),fixture.host.clone()).unwrap();
 assert!(reopened.ensure_activation("D1",fixture.hashes["D1"]).is_err());assert!(reopened.ensure_activation("D2",fixture.hashes["D2"]).is_err());
 assert_eq!(reopened.request_removal(vec!["D1".into()],None).unwrap()["id"],removal["id"]);
 assert!(agents::reserved_short_ids_readonly(&fixture.registry).unwrap().contains("D1"));
}

#[test]
#[cfg(windows)]
fn owner_removal_reopen_fences_before_tick_and_stale_intent_cannot_delete_changed_owner_slot() {
 let fixture=Fixture::new(&["D1"],false,"cpu-fixture-alias");
 let removal=fixture.service.request_removal(vec!["D1".into()],None).unwrap();let id=removal["id"].as_str().unwrap();
 let reopened=NativeAgentActivationService::open(fixture.service.root(),fixture.registry.clone(),"H1".into(),fixture.pins.clone(),fixture.host.clone()).unwrap();
 assert!(reopened.ensure_activation("D1",fixture.hashes["D1"]).is_err(),"Retained fence is restored before any asynchronous tick");assert_eq!(fixture.starts(),0);
 assert!(reopened.stage_descriptor(fixture.pins.values().next().unwrap(),&[]).is_err(),"An asynchronous qualifier cannot republish behind owner removal");
 // Simulate a conflicting external owner revision; the stale intent must stop.
 agents::execute(&fixture.registry,&serde_json::to_vec(&json!({"action":"save","agent":{"id":"D1","connection_id":"fixture","gpu":"CPU-only","profile":"synthetic-no-model","context_tokens":75776,"role":"worker"}})).unwrap()).unwrap();
 for _ in 0..4 {reopened.tick().unwrap();}
 let state=reopened.resume_removal(id).unwrap();assert_eq!(state["metadata_removed"],false);assert!(state["message"].as_str().unwrap().contains("changed"),"{state}");
 let rows=agents::inspect_readonly(&fixture.registry).unwrap().unwrap();assert_eq!(rows["agents"][0]["context_tokens"],75776);assert_eq!(fixture.starts(),0);
}

#[cfg(windows)]
#[test]
fn owner_enable_prepares_missing_or_edited_descriptor_without_starting_model() {
    let f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
    assert!(!f.service.needs_owner_setup("D1",f.hashes["D1"]).unwrap());
    assert!(f.service.needs_owner_setup("D2",Sha256Digest::hash(b"new owner slot")).unwrap());
    assert!(f.service.needs_owner_setup("D1",Sha256Digest::hash(b"edited owner allocation")).unwrap());
    let empty=NativeAgentActivationService::open(&f.root.join("empty-setup-check"),f.registry.clone(),"H1".into(),BTreeMap::new(),f.host.clone()).unwrap();
    assert!(empty.needs_owner_setup("D1",f.hashes["D1"]).unwrap());
    assert_eq!(f.starts(),0,"Setup selection checks must not launch an engine");
}

#[cfg(windows)]
#[test]
fn pre_dispatch_setup_cancellation_releases_only_its_job_fence_without_launching() {
    let f=Fixture::new(&["D1"],false,"cpu-fixture-alias");
    let selected=f.service.selected("D1").unwrap();
    let ids=vec!["D1".into()];let address=selected.descriptor.readiness.address;
    let queued=f.enqueue("D1");
    f.service.fence_pending_qualification_job("cancelled-before-dispatch",&ids,address).unwrap();
    assert!(f.service.ensure_activation("D1",f.hashes["D1"]).is_err());
    for _ in 0..3 {f.service.tick().unwrap();}
    assert!(matches!(f.service.load(&queued).unwrap().phase,Phase::Queued),"Pending setup fences an already queued activation as well as new starts");
    f.service.fence_pending_qualification_job("successor-setup",&ids,address).unwrap();
    f.service.release_pending_qualification_job("cancelled-before-dispatch").unwrap();
    f.service.release_pending_qualification_job("cancelled-before-dispatch").unwrap();
    assert!(f.service.check_selected_current(&selected).is_err(),"Repeated old cancellation preserves the successor's fence");
    f.service.release_pending_qualification_job("successor-setup").unwrap();
    f.service.check_selected_current(&selected).unwrap();
    f.service.ensure_activation("D1",f.hashes["D1"]).unwrap();
    // A separate exact retirement/removal fence is never owned by this job.
    f.service.fence_pending_qualification(&ids,address).unwrap();
    f.service.fence_pending_qualification_job("another-cancelled-setup",&ids,address).unwrap();
    f.service.release_pending_qualification_job("another-cancelled-setup").unwrap();
    assert!(f.service.check_selected_current(&selected).is_err());
    assert_eq!(f.starts(),0,"Metadata cancellation cannot launch a model");
    assert_eq!(f.host.binds.load(Ordering::SeqCst),0);assert!(!f.enabled("D1"));
}
