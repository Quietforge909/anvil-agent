//! Direct-program custody. Private control files are separate from child pipes.
use super::super::project_access::{GrantRole, ProjectAccessLease, ScopedGrantSource};
use super::*;
use crate::process::{
    scoped_windows::{ScopedIo, ScopedNetwork},
    scoped_windows_execution::{ScopedBoundedReceipt, ScopedExecutionProof},
};
use local_ai_host::{
    filesystem::Root, private_fs, windows_job::WindowsJob, windows_security_handle as native,
};
use local_ai_isolation::{BoundedCommandReceipt, BoundedCommandTermination, BoundedStreamReceipt};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::windows::io::OwnedHandle,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn retain(evidence: &EvidenceStore, value: &impl Serialize) -> io::Result<Sha256Digest> {
    Ok(evidence
        .put_bytes(&serde_json::to_vec(value)?)
        .map_err(other)?
        .sha256)
}
fn put(root: &Root, name: &str, value: &impl Serialize) -> io::Result<()> {
    super::super::write(root, name, value, root.path().join(name).exists()).map_err(other)
}
fn get(root: &Root, name: &str) -> io::Result<Option<Value>> {
    super::super::read_optional(root, name)
        .map(|v| v.map(|(value, _)| value))
        .map_err(other)
}
fn adapter(
    launcher: &NativeScopedWindowsLauncher,
    root: &Root,
    action: &str,
    container: &str,
) -> io::Result<Value> {
    let access = launcher
        .profile
        .project_access
        .as_ref()
        .ok_or_else(|| error("The scoped grant adapter is unavailable"))?;
    let _image = verify_executable(&access.adapter).map_err(other)?;
    let mut command = Command::new(&access.adapter.path);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, job) = WindowsJob::spawn(&mut command)?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| error("Scoped adapter input missing"))?;
    input.write_all(&serde_json::to_vec(
        &json!({"action":action,"chat":container}),
    )?)?;
    input.write_all(b"\n")?;
    drop(input);
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| error("Scoped adapter output missing"))?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        out.by_ref()
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let begin = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if begin.elapsed() > Duration::from_secs(30) {
            job.terminate(Duration::from_secs(5))?;
            let _ = child.wait();
            return Err(error(
                "Scoped container adapter timed out; retained intent requires recovery",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    };
    job.terminate(Duration::from_secs(5))?;
    let bytes = reader
        .join()
        .map_err(|_| error("Scoped adapter reader failed"))??;
    if bytes.len() > 1024 * 1024 {
        return Err(error("Scoped adapter output exceeded its bound"));
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    put(
        root,
        &format!("{action}.json"),
        &json!({"adapter":access.adapter,"response":value,"success":status.success()}),
    )?;
    if !status.success()
        || value.get("error").is_some()
        || value["version"] != 1
        || value["chat"] != container
    {
        return Err(error(
            "Scoped container adapter did not confirm its exact operation",
        ));
    }
    Ok(value)
}

#[derive(Default)]
struct Capture {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    total: u64,
    error: Option<String>,
}
impl Capture {
    fn append(&mut self, bytes: &[u8], maximum: usize) {
        self.total = self.total.saturating_add(bytes.len() as u64);
        let head = (maximum + 1) / 2;
        let tail = maximum / 2;
        for b in bytes {
            if self.head.len() < head {
                self.head.push(*b)
            } else if tail > 0 {
                if self.tail.len() == tail {
                    self.tail.pop_front();
                }
                self.tail.push_back(*b);
            }
        }
    }
    fn receipt(&self) -> io::Result<BoundedStreamReceipt> {
        if let Some(message) = &self.error {
            return Err(error(message));
        }
        Ok(BoundedStreamReceipt {
            head: self.head.clone(),
            tail: self.tail.iter().copied().collect(),
            total_bytes: self.total,
            truncated: self.total > (self.head.len() + self.tail.len()) as u64,
        })
    }
}
fn capture(mut file: File, maximum: u64) -> (Arc<Mutex<Capture>>, JoinHandle<()>) {
    let state = Arc::new(Mutex::new(Capture::default()));
    let output = state.clone();
    let reader = thread::spawn(move || {
        let mut bytes = [0u8; 8192];
        loop {
            match file.read(&mut bytes) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut state) = output.lock() {
                        state.append(&bytes[..n], usize::try_from(maximum).unwrap_or(usize::MAX));
                    }
                }
                Err(e) => {
                    if let Ok(mut state) = output.lock() {
                        state.error = Some(e.to_string());
                    }
                    break;
                }
            }
        }
    });
    (state, reader)
}

pub(super) struct Program {
    invocation: ScopedInvocation,
    seed: LauncherSeed,
    evidence: EvidenceStore,
    root: Root,
    child: Child,
    job: WindowsJob,
    leases: Vec<ProjectAccessLease>,
    proof: ScopedExecutionProof,
    start: Instant,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    captures: Option<(
        Arc<Mutex<Capture>>,
        Arc<Mutex<Capture>>,
        JoinHandle<()>,
        JoinHandle<()>,
    )>,
    cancelled: bool,
    finished: bool,
}
impl Program {
    pub fn launch(
        launcher: &NativeScopedWindowsLauncher,
        invocation: &ScopedInvocation,
        bounded: bool,
    ) -> io::Result<Self> {
        let verified_preflight=super::preflight::verify(launcher,invocation)?;
        if bounded != matches!(invocation.request.io, ScopedIo::Bounded { .. }) {
            return Err(error(
                "Scoped program pipe mode differs from its accepted request",
            ));
        }
        let access = launcher
            .profile
            .project_access
            .as_ref()
            .ok_or_else(|| error("Scoped grant adapter is not configured"))?;
        let proxy = access
            .scoped_program
            .as_ref()
            .ok_or_else(|| error("Scoped direct-program adapter is not configured"))?;
        let _image = verify_executable(proxy).map_err(other)?;
        let base = launcher.profile.state_root.join("scoped-programs");
        fs::create_dir_all(&base)?;
        private_fs::restrict(&base)?;
        let path = base.join(invocation.invocation_sha256().to_string());
        // Existing attempts require explicit reconciliation; never blindly run
        // another process after an ambiguous launch or completed side effect.
        private_fs::create_directory(&path).map_err(|e|if e.kind()==io::ErrorKind::AlreadyExists{error("This exact scoped program already has retained execution evidence; reconcile it before continuing")}else{e})?;
        let root = Root::open(&path).map_err(other)?;
        let seed = LauncherSeed {
            profile: launcher.profile.clone(),
            authority: launcher.authority.clone(),
            service: launcher.service.clone(),
            evidence_root: launcher.evidence.root().to_path_buf(),
        };
        let container = invocation.container_id().replace('-', "");
        let job_name = format!("Local\\LocalAI.Project.{}", uuid::Uuid::now_v7().simple());
        put(
            &root,
            "intent.json",
            &json!({"version":1,"launcher":seed,"invocation":invocation,"job_name":job_name,"container_id":container}),
        )?;
        let preflight=super::preflight::retain(&root,&verified_preflight)?;
        let prepared = adapter(launcher, &root, "container_prepare", &container)?;
        let mut leases = Vec::new();
        let operation=(||->io::Result<(Child,WindowsJob,ScopedExecutionProof,Option<File>,Option<File>,Option<File>)>{
            let mut roots=Vec::new();
            let mut execution_aliases=Vec::new();
            for scope in &invocation.request.directories{roots.push((scope.root.clone(),match scope.access{crate::process::scoped_windows::ScopedDirectoryAccess::ReadOnly=>GrantRole::ReadOnly,crate::process::scoped_windows::ScopedDirectoryAccess::ReadWrite=>GrantRole::ReadWrite}));}
            for scope in &invocation.request.runtime_read_execute{if !roots.iter().any(|(root,_)|*root==scope.root){roots.push((scope.root.clone(),GrantRole::ReadExecute));}}
            for (index,(directory,role)) in roots.into_iter().enumerate(){
                let source=ScopedGrantSource{version:1,launcher:seed.clone(),invocation:invocation.clone(),directory,role,preflight:Some(preflight.clone())};
                let name=format!("grant-source-{index}.json");put(&root,&name,&source)?;
                let lease=ProjectAccessLease::acquire_scoped(&source,&root.path().join(&name),&job_name).map_err(other)?;
                // The held custodian proves alias and physical root identify
                // the same object. Realization never adds another grant.
                leases.push(lease);
                let execution=leases.last().expect("just retained lease").execution_directory().map_err(other)?;
                let physical=Root::open(&source.directory).map_err(other)?;
                let identity=physical.identity().map_err(other)?;
                let scratch=invocation.request.directories.iter().any(|scope|scope.root==source.directory&&scope.access==crate::process::scoped_windows::ScopedDirectoryAccess::ReadWrite&&matches!(scope.binding,crate::process::scoped_windows::ScopedDirectoryBinding::ChatScratch{..}));
                execution_aliases.push(json!({"physical_root":local_ai_host::shell_path(physical.path())?,"execution_root":execution,"identity":format!("{}:{}",identity.device,identity.inode),"scratch":scratch}));
            }
            let grant=retain(&launcher.evidence,&json!({"version":1,"invocation_sha256":invocation.invocation_sha256(),"container":prepared,"leases":leases.iter().map(|lease|lease.grant_receipt().map_err(other)).collect::<io::Result<Vec<_>>>()?}))?;
            let mut environment=std::collections::BTreeMap::<String,String>::new();
            let system=local_ai_host::windows_text::system_directory()?;
            let profile_root=prepared["profile_root"].as_str().ok_or_else(||error("Scoped container profile folder missing"))?;
            let windir=system.parent().ok_or_else(||error("Windows directory unavailable"))?;
            for (key,path) in [("SystemRoot",windir.to_path_buf()),("windir",windir.to_path_buf()),("COMSPEC",system.join("cmd.exe")),("USERPROFILE",PathBuf::from(profile_root)),("LOCALAPPDATA",PathBuf::from(profile_root)),("TEMP",PathBuf::from(profile_root).join("Temp")),("TMP",PathBuf::from(profile_root).join("Temp"))]{environment.insert(key.into(),path.to_string_lossy().into_owned());}
            environment.insert("PATH".into(),system.to_string_lossy().into_owned());
            environment.extend(invocation.request.environment.clone());
            let request=json!({"version":1,"program":invocation.request.program,"arguments":invocation.request.arguments,"environment":environment,"execution_aliases":execution_aliases,
                "working_directory":local_ai_host::shell_path(&invocation.request.working_directory)?,"container_id":container,"network":match invocation.request.network{ScopedNetwork::Offline=>"offline",ScopedNetwork::InternetClient=>"internet_client"},
                "timeout_ms":invocation.request.timeout_ms,"terminate_grace_ms":invocation.request.terminate_grace_ms,"invocation_sha256":invocation.invocation_sha256(),"scope_sha256":invocation.scope_sha256(),
                "ready_receipt_path":root.path().join("proxy-ready.json"),"exit_receipt_path":root.path().join("proxy-exit.json")});
            put(&root,"proxy-request.json",&request)?;let request_sha=Sha256Digest::hash(&serde_json::to_vec(&request)?);
            let mut command=Command::new(&proxy.path);command.arg("--request").arg(root.path().join("proxy-request.json")).arg("--sha256").arg(request_sha.to_string()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let (mut child,job)=WindowsJob::spawn_named(&mut command,&job_name)?;
            let proxy_birth=native::child_birth(&child)?;
            put(&root,"proxy-launch.json",&json!({"proxy":proxy,"pid":child.id(),"birth":proxy_birth,"request_sha256":request_sha,"job_name":job_name}))?;
            let begin=Instant::now();let ready=loop{if let Some(value)=get(&root,"proxy-ready.json")?{break value}if child.try_wait()?.is_some(){job.terminate(Duration::from_secs(5))?;return Err(error("Scoped program exited before its exact readiness receipt"))}if begin.elapsed()>Duration::from_secs(30){job.terminate(Duration::from_secs(5))?;let _=child.wait();return Err(error("Scoped program readiness was not confirmed; retained intent requires recovery"))}thread::sleep(Duration::from_millis(10));};
            if ready["version"]!=1 || ready["request_sha256"]!=json!(request_sha) || ready["invocation_sha256"]!=json!(invocation.invocation_sha256()) || ready["scope_sha256"]!=json!(invocation.scope_sha256()) || ready["container_id"]!=container || ready["proxy_pid"]!=child.id()
                || ready["program_path"]!=json!(invocation.request.program.path){job.terminate(Duration::from_secs(5))?;let _=child.wait();return Err(error("Scoped program startup identity did not match its pinned launch"))}
            let pid=ready["program_pid"].as_u64().and_then(|value|u32::try_from(value).ok()).ok_or_else(||error("Actual scoped program PID missing"))?;
            let birth=ready["program_birth"].as_u64().ok_or_else(||error("Actual scoped program birth missing"))?;
            let launch=retain(&launcher.evidence,&json!({"version":1,"proxy_pid":child.id(),"proxy_birth":proxy_birth,"proxy":proxy,"ready":ready,"request_sha256":request_sha}))?;
            let proof=ScopedExecutionProof{version:1,invocation_sha256:invocation.invocation_sha256(),scope_sha256:invocation.scope_sha256(),container_id:invocation.container_id().into(),program:invocation.request.program.clone(),process_id:pid,process_birth:birth,grant_receipt_sha256:grant,launch_receipt_sha256:launch};proof.verify_for(invocation)?;
            // Safe owned-handle conversion transfers each pipe exactly once.
            let stdin=child.stdin.take().map(|pipe|File::from(OwnedHandle::from(pipe)));
            // Transfer stdout without exposing or duplicating a raw handle.
            let stdout=child.stdout.take().map(|pipe|File::from(OwnedHandle::from(pipe)));
            // Transfer stderr without exposing or duplicating a raw handle.
            let stderr=child.stderr.take().map(|pipe|File::from(OwnedHandle::from(pipe)));
            Ok((child,job,proof,stdin,stdout,stderr))
        })();
        let (child, job, proof, stdin, stdout, stderr) = match operation {
            Ok(value) => value,
            Err(e) => {
                let mut failures = Vec::new();
                for lease in leases {
                    if let Err(e) = lease.finish() {
                        failures.push(e.to_string());
                    }
                }
                if failures.is_empty() {
                    let _ = adapter(launcher, &root, "container_release", &container);
                }
                put(
                    &root,
                    "launch-failed.json",
                    &json!({"error":e.to_string(),"cleanup_errors":failures}),
                )?;
                return Err(e);
            }
        };
        let mut result = Self {
            invocation: invocation.clone(),
            seed,
            evidence: launcher.evidence.clone(),
            root,
            child,
            job,
            leases,
            proof,
            start: Instant::now(),
            stdin,
            stdout,
            stderr,
            captures: None,
            cancelled: false,
            finished: false,
        };
        if let ScopedIo::Bounded {
            maximum_stdout_bytes,
            maximum_stderr_bytes,
            release_stdin,
            ..
        } = &invocation.request.io
        {
            let (out, ot) = capture(
                result
                    .stdout
                    .take()
                    .ok_or_else(|| error("Scoped stdout missing"))?,
                *maximum_stdout_bytes,
            );
            let (err, et) = capture(
                result
                    .stderr
                    .take()
                    .ok_or_else(|| error("Scoped stderr missing"))?,
                *maximum_stderr_bytes,
            );
            result.captures = Some((out, err, ot, et));
            if release_stdin.is_none() {
                result.stdin.take();
            }
        }
        Ok(result)
    }
    fn stop(&mut self) -> io::Result<()> {
        self.cancelled = true;
        self.stdin.take();
        self.job.terminate(Duration::from_millis(
            self.invocation.request.terminate_grace_ms,
        ))?;
        let _ = self.child.wait()?;
        Ok(())
    }
    fn ready(&mut self) -> io::Result<()> {
        let prefix = match &self.invocation.request.io {
            ScopedIo::Bounded {
                readiness_prefix: Some(prefix),
                ..
            } => prefix.clone(),
            _ => return Ok(()),
        };
        let started = Instant::now();
        loop {
            let captures = self
                .captures
                .as_ref()
                .ok_or_else(|| error("Scoped readiness requires bounded output"))?;
            let state = captures
                .0
                .lock()
                .map_err(|_| error("Scoped readiness capture failed"))?;
            if state.head.starts_with(&prefix) {
                return Ok(());
            }
            if state.head.len() >= prefix.len() {
                return Err(error(
                    "Scoped program did not emit its accepted readiness prefix",
                ));
            }
            drop(state);
            if self.child.try_wait()?.is_some() {
                return Err(error("Scoped program exited before protocol readiness"));
            }
            if started.elapsed() > Duration::from_secs(5) {
                return Err(error("Scoped program protocol readiness timed out"));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn send_release(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !matches!(&self.invocation.request.io,ScopedIo::Bounded{release_stdin:Some(expected),..} if expected==bytes)
        {
            return Err(error(
                "Scoped program release bytes differ from the accepted helper protocol",
            ));
        }
        self.ready()?;
        let mut input = self
            .stdin
            .take()
            .ok_or_else(|| error("Scoped program input was already released"))?;
        input.write_all(bytes)?;
        input.flush()?;
        Ok(())
    }
    fn complete(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> io::Result<ScopedBoundedReceipt> {
        let mut timed_out = false;
        let mut refresh = Instant::now();
        loop {
            if self.child.try_wait()?.is_some() {
                break;
            }
            if cancelled() {
                self.stop()?;
                break;
            }
            if self.invocation.request.timeout_ms > 0
                && self.start.elapsed() >= Duration::from_millis(self.invocation.request.timeout_ms)
            {
                timed_out = true;
                self.stop()?;
                break;
            }
            if refresh.elapsed() >= Duration::from_secs(5) {
                for lease in &mut self.leases {
                    lease.refresh().map_err(other)?;
                }
                refresh = Instant::now();
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.stdin.take();
        self.job.terminate(Duration::from_millis(
            self.invocation.request.terminate_grace_ms,
        ))?;
        let _ = self.child.wait()?;
        self.stdout.take();
        self.stderr.take();
        let (stdout, stderr) = if let Some((out, err, ot, et)) = self.captures.take() {
            ot.join()
                .map_err(|_| error("Scoped stdout reader panicked"))?;
            et.join()
                .map_err(|_| error("Scoped stderr reader panicked"))?;
            let stdout = out
                .lock()
                .map_err(|_| error("Scoped stdout capture failed"))?
                .receipt()?;
            let stderr = err
                .lock()
                .map_err(|_| error("Scoped stderr capture failed"))?
                .receipt()?;
            (stdout, stderr)
        } else {
            let empty = BoundedStreamReceipt {
                head: vec![],
                tail: vec![],
                total_bytes: 0,
                truncated: false,
            };
            (empty.clone(), empty)
        };
        let exit = get(&self.root, "proxy-exit.json")?;
        if let Some(exit) = &exit {
            let request = get(&self.root, "proxy-request.json")?
                .ok_or_else(|| error("Scoped proxy request is missing"))?;
            if exit["version"] != 1
                || exit["invocation_sha256"] != json!(self.invocation.invocation_sha256())
                || exit["scope_sha256"] != json!(self.invocation.scope_sha256())
                || exit["request_sha256"]
                    != json!(Sha256Digest::hash(&serde_json::to_vec(&request)?))
                || exit["program_pid"] != self.proof.process_id
                || exit["program_birth"] != self.proof.process_birth
            {
                return Err(error(
                    "Scoped program exit receipt does not match its actual launch",
                ));
            }
        }
        let exit_ok = exit.as_ref().is_some_and(|value| {
            value["cleanup_complete"] == true && value["active_processes"] == 0
        });
        let unexpected = !self.cancelled && !timed_out && !exit_ok;
        let mut failures = Vec::new();
        for lease in self.leases.drain(..) {
            if let Err(e) = lease.finish() {
                failures.push(e.to_string());
            }
        }
        let launcher = self.seed.open()?;
        if failures.is_empty() {
            if let Err(e) = adapter(
                &launcher,
                &self.root,
                "container_release",
                &self.invocation.container_id().replace('-', ""),
            ) {
                failures.push(e.to_string());
            }
        }
        let clean = failures.is_empty();
        let cleanup = json!({"version":1,"invocation_sha256":self.invocation.invocation_sha256(),"scope_sha256":self.invocation.scope_sha256(),"program_pid":self.proof.process_id,"program_birth":self.proof.process_birth,"exact_job_active_processes":self.job.active_processes()?,"grants_revoked":clean,"container_released":clean,"errors":failures,"proxy_exit":exit,"raw_pipes_owned_by_caller":matches!(self.invocation.request.io,ScopedIo::Stdio{..})});
        put(&self.root, "cleanup.json", &cleanup)?;
        let cleanup_sha = retain(&self.evidence, &cleanup)?;
        self.finished = clean;
        if !clean {
            return Err(error(
                "Scoped program exited but its exact cleanup remains unresolved; retained evidence was preserved",
            ));
        }
        if unexpected {
            return Err(error(
                "Scoped program proxy ended without a matching clean program-exit receipt; effects were not replayed",
            ));
        }
        let termination = if timed_out {
            BoundedCommandTermination::TimedOut
        } else if self.cancelled {
            BoundedCommandTermination::Cancelled
        } else {
            match exit
                .as_ref()
                .and_then(|value| value["termination"].as_str())
            {
                Some("timed_out") => BoundedCommandTermination::TimedOut,
                Some("cancelled") => BoundedCommandTermination::Cancelled,
                _ => BoundedCommandTermination::Completed,
            }
        };
        let code = exit
            .as_ref()
            .and_then(|value| value["exit_code"].as_i64())
            .and_then(|value| i32::try_from(value).ok());
        let process = BoundedCommandReceipt {
            process_id: self.proof.process_id,
            elapsed_ms: self
                .start
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            termination,
            exit_code: code,
            exit_signal: None,
            forced_kill: self.cancelled,
            process_group_kill_delivered: self.cancelled,
            process_group_kill_error: None,
            stdout,
            stderr,
        };
        let result = ScopedBoundedReceipt {
            process,
            scoped_execution: self.proof.clone(),
            cleanup_receipt_sha256: cleanup_sha,
        };
        result.verify_for(&self.invocation)?;
        put(&self.root, "result.json", &result)?;
        Ok(result)
    }
}
impl Drop for Program {
    fn drop(&mut self) {
        if !self.finished {
            let stopped = self.stop();
            self.stdin.take();
            self.stdout.take();
            self.stderr.take();
            let mut failures = Vec::new();
            if let Err(e) = &stopped {
                failures.push(e.to_string());
            }
            for lease in self.leases.drain(..) {
                if let Err(e) = lease.finish() {
                    failures.push(e.to_string());
                }
            }
            if failures.is_empty() {
                if let Ok(launcher) = self.seed.open() {
                    if let Err(e) = adapter(
                        &launcher,
                        &self.root,
                        "container_release",
                        &self.invocation.container_id().replace('-', ""),
                    ) {
                        failures.push(e.to_string());
                    }
                }
            }
            let _ = put(
                &self.root,
                "drop-cleanup.json",
                &json!({"invocation_sha256":self.invocation.invocation_sha256(),"exact_tree_stopped":stopped.is_ok(),"errors":failures}),
            );
        }
    }
}
impl ScopedBoundedProcess for Program {
    fn process_id(&self) -> u32 {
        self.proof.process_id
    }
    fn proof(&self) -> &ScopedExecutionProof {
        &self.proof
    }
    fn wait_for_readiness(&mut self) -> io::Result<()> {
        self.ready()
    }
    fn release(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send_release(bytes)
    }
    fn wait(
        mut self: Box<Self>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> io::Result<ScopedBoundedReceipt> {
        self.complete(cancelled)
    }
}
impl ScopedStdioProcess for Program {
    fn process_id(&self) -> u32 {
        self.proof.process_id
    }
    fn proof(&self) -> &ScopedExecutionProof {
        &self.proof
    }
    fn take_stdin(&mut self) -> io::Result<File> {
        self.stdin
            .take()
            .ok_or_else(|| error("Scoped program stdin was already taken"))
    }
    fn take_stdout(&mut self) -> io::Result<File> {
        self.stdout
            .take()
            .ok_or_else(|| error("Scoped program stdout was already taken"))
    }
    fn take_stderr(&mut self) -> io::Result<File> {
        self.stderr
            .take()
            .ok_or_else(|| error("Scoped program stderr was already taken"))
    }
    fn terminate(&mut self) -> io::Result<()> {
        self.stop()
    }
    fn wait(
        mut self: Box<Self>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> io::Result<ScopedBoundedReceipt> {
        self.complete(cancelled)
    }
}
