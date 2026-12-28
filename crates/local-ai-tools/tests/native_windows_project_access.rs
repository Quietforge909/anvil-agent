#![cfg(windows)]
//! Exact current-source native process/ACL/publication component checks; not a
//! substitute for full-platform model qualification.
use local_ai_core::{ActionAttemptId,ActionId,ConversationId,Sha256Digest};
use local_ai_tools::{NativeProjectFilesystem,FileWriteRequest,ProjectPath,process::{PinnedExecutable,WindowsAccessMode,WindowsProcessRequest,WindowsShell,
    native_windows::{WindowsProcessManager,WindowsProcessProfile,WindowsProjectAccessProfile,project_access::ProjectAccessPublication}}};
use serde_json::{json,Value};
use std::{fs,path::{Path,PathBuf},sync::Arc,thread,time::{Duration,Instant}};
const SUPERVISOR:&str=env!("CARGO_BIN_EXE_local-ai-process-supervisor");
fn supervisor()->PathBuf{std::env::var_os("LOCAL_AI_NATIVE_WINDOWS_SUPERVISOR").map(PathBuf::from).unwrap_or_else(||PathBuf::from(SUPERVISOR))}
fn pin(name:&str,path:&Path)->PinnedExecutable {PinnedExecutable{name:name.into(),path:path.to_owned(),sha256:Sha256Digest::hash(&fs::read(path).unwrap())}}
fn wait_path(path:&Path){let start=Instant::now();while !path.exists(){assert!(start.elapsed()<Duration::from_secs(20),"command did not create {path:?}");thread::sleep(Duration::from_millis(20));}}
fn finish(manager:&WindowsProcessManager,id:ActionAttemptId)->Value {let start=Instant::now();loop{if let Some(output)=manager.observe(id).unwrap().output{return output}assert!(start.elapsed()<Duration::from_secs(40));thread::sleep(Duration::from_millis(20));}}
fn request(command:String)->WindowsProcessRequest {WindowsProcessRequest{shell:WindowsShell::Powershell,command,working_directory:".".into(),timeout_ms:30_000}}
fn profile_for(fixture:&Path,project:&Path,chat:ConversationId)->WindowsProcessProfile {
    let adapter=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_PROJECT_ACCESS_ADAPTER").unwrap());
    let worker=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_WINDOWS_WORKER").unwrap());
    WindowsProcessProfile{version:1,chat_id:chat,mode:WindowsAccessMode::Limited,workspace_root:Some(project.canonicalize().unwrap()),state_root:fixture.join("processes"),evidence_root:fixture.join("evidence"),worker:pin("worker",&worker),supervisor:pin("supervisor",&supervisor()),shells:vec![],project_access:Some(WindowsProjectAccessProfile{adapter:pin("project-access",&adapter),scoped_program:None,state_root:fixture.join("grants")}),maximum_timeout_ms:60_000}
}
struct Cleanup {profile:WindowsProcessProfile,attempts:Vec<ActionAttemptId>,fixture:PathBuf}
struct OwnedSupervisor(std::process::Child);
impl std::ops::Deref for OwnedSupervisor {type Target=std::process::Child;fn deref(&self)->&Self::Target{&self.0}}
impl std::ops::DerefMut for OwnedSupervisor {fn deref_mut(&mut self)->&mut Self::Target{&mut self.0}}
impl Drop for OwnedSupervisor {fn drop(&mut self){if self.0.try_wait().ok().flatten().is_none(){let _=self.0.kill();let _=self.0.wait();}}}
impl Drop for Cleanup {fn drop(&mut self){
    let cleanup=||->Result<(),Box<dyn std::error::Error>>{
        let manager=WindowsProcessManager::new(self.profile.clone())?;
        for attempt in &self.attempts {let _=manager.cancel(*attempt);}
        let started=Instant::now();
        loop {
            match local_ai_tools::process::native_windows::project_access::reconcile_idle_project_access(&self.profile) {
                Ok(true)=>return Ok(()),Ok(false) if started.elapsed()<Duration::from_secs(10)=>thread::sleep(Duration::from_millis(30)),Ok(false)=>return Err("owned fixture process cleanup not settled".into()),Err(error)=>return Err(error.into()),
            }
        }
    };
    if let Err(error)=cleanup(){let _=fs::write(self.fixture.join("cleanup-needs-attention.txt"),error.to_string());eprintln!("Exact fixture cleanup retained for attention: {error}");}
}}
#[test]
#[ignore="Explicit pinned CPU Windows adapter and ACL operations on self-owned temporary fixtures"]
fn limited_shared_leases_native_file_publication_and_cleanup_use_actual_token(){
    let root=tempfile::tempdir().unwrap();
    if let Some(evidence)=std::env::var_os("LOCAL_AI_NATIVE_PROJECT_GRANT_EVIDENCE_ROOT") {
        // Keep the exact temporary fixture on both success and panic.
        fs::write(PathBuf::from(evidence).join("last-fixture-root.txt"),root.path().to_string_lossy().as_bytes()).unwrap();
    }
    let fixture=root.keep();
    local_ai_host::private_fs::restrict(&fixture).unwrap();
    let project=fixture.join("project café");fs::create_dir(&project).unwrap();local_ai_host::private_fs::restrict(&project).unwrap();
    let outside=fixture.join("outside.txt");fs::write(&outside,b"synthetic outside").unwrap();
    fs::write(project.join("old.txt"),b"old").unwrap();
    fs::write(project.join("deleted.txt"),b"delete fixture").unwrap();
    let adapter=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_PROJECT_ACCESS_ADAPTER").expect("Explicit pinned grant adapter"));
    let worker=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_WINDOWS_WORKER").expect("Explicit current worker"));
    let access=WindowsProjectAccessProfile{adapter:pin("project-access",&adapter),scoped_program:None,state_root:fixture.join("grants")};
    let profile=WindowsProcessProfile{version:1,chat_id:ConversationId::new(),mode:WindowsAccessMode::Limited,workspace_root:Some(project.canonicalize().unwrap()),
        state_root:fixture.join("processes"),evidence_root:fixture.join("evidence"),worker:pin("worker",&worker),supervisor:pin("supervisor",&supervisor()),
        shells:vec![],project_access:Some(access.clone()),maximum_timeout_ms:60_000};
    let manager=WindowsProcessManager::new(profile).unwrap();
    fs::write(fixture.join("profile.json"),serde_json::to_vec_pretty(manager.profile()).unwrap()).unwrap();
    let first=ActionAttemptId::new();let second=ActionAttemptId::new();
    let _cleanup=Cleanup{profile:manager.profile().clone(),attempts:vec![first,second],fixture:fixture.clone()};
    manager.start(first,1,request("[IO.File]::WriteAllText('ready1','ready'); while(-not [IO.File]::Exists('finish1')){Start-Sleep -Milliseconds 25}; 'first done'".into())).unwrap();
    wait_path(&project.join("ready1"));
    manager.start(second,2,request(format!("[IO.File]::WriteAllText('ready2','ready'); while(-not [IO.File]::Exists('published.txt')){{Start-Sleep -Milliseconds 25}}; [IO.File]::ReadAllText('published.txt'); [IO.File]::Delete('deleted.txt'); Move-Item -LiteralPath old.txt -Destination renamed.txt -ErrorAction Stop; try {{[IO.File]::WriteAllText('{}','forbidden');throw 'OUTSIDE_WRITE_SUCCEEDED'}} catch [UnauthorizedAccessException] {{'outside-denied'}}; [IO.File]::WriteAllText('done2','done')",fixture.join("must-not-write.txt").to_string_lossy().replace('\'',"''")))).unwrap();
    wait_path(&project.join("ready2"));
    fs::write(project.join("finish1"),b"finish").unwrap();
    let one=finish(&manager,first);assert_eq!(one["exit_code"],0,"{one}");
    // First release must retain second live lease, including access for a new
    // protected native publication, before its atomic rename becomes visible.
    let files=NativeProjectFilesystem::open(&project,1024*1024,128).unwrap().with_publication_access(Arc::new(ProjectAccessPublication::new(access.clone(),&project).unwrap()));
    files.replace_text(&FileWriteRequest{operation_id:ActionId::new(),path:ProjectPath::parse("published.txt").unwrap(),expected_sha256:None,text:"native staged publication".into()}).unwrap();
    let two=finish(&manager,second);assert_eq!(two["exit_code"],0,"{two}");
    assert!(project.join("done2").exists());assert!(!fixture.join("must-not-write.txt").exists());assert!(project.join("renamed.txt").exists());
    for entry in fs::read_dir(&access.state_root).unwrap(){let path=entry.unwrap().path().join("grant.json");if path.is_file(){let state:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();assert_eq!(state["dirty"],false,"{state}");assert_eq!(state["leases"],json!({}));}}
    fs::write(fixture.join("test-result.json"),serde_json::to_vec_pretty(&json!({"first":one,"second":two,"scope":"actual CPU AppContainer + native Rust publication and lease authority","passed":true})).unwrap()).unwrap();
}
#[test]
#[ignore="Actual owned Windows supervisor interruption and handle-custody recovery on CPU fixtures"]
fn custodian_survives_exact_supervisor_interruption_and_retires_deleted_handles(){
    use std::io::Write;
    let temp=tempfile::tempdir().unwrap();let fixture=temp.keep();local_ai_host::private_fs::restrict(&fixture).unwrap();
    let project=fixture.join("shared project");fs::create_dir(&project).unwrap();local_ai_host::private_fs::restrict(&project).unwrap();
    fs::write(project.join("large.bin"),vec![7u8;8*1024*1024]).unwrap();
    let adapter=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_PROJECT_ACCESS_ADAPTER").unwrap());
    let worker=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_WINDOWS_WORKER").unwrap());
    let access=WindowsProjectAccessProfile{adapter:pin("project-access",&adapter),scoped_program:None,state_root:fixture.join("grants")};
    let profile=WindowsProcessProfile{version:1,chat_id:ConversationId::new(),mode:WindowsAccessMode::Limited,workspace_root:Some(project.canonicalize().unwrap()),state_root:fixture.join("processes"),evidence_root:fixture.join("evidence"),worker:pin("worker",&worker),supervisor:pin("supervisor",&supervisor()),shells:vec![],project_access:Some(access.clone()),maximum_timeout_ms:60_000};
    let manager=WindowsProcessManager::new(profile).unwrap();
    let first=ActionAttemptId::new();let second=ActionAttemptId::new();
    let _cleanup=Cleanup{profile:manager.profile().clone(),attempts:vec![first,second],fixture:fixture.clone()};
    let folder=manager.profile().state_root.join(manager.profile().chat_id.to_string()).join(first.to_string());
    local_ai_host::private_fs::create_directory(&folder).unwrap();
    let record=json!({"version":1,"attempt":first,"prepared_at_ms":1,"profile":manager.profile(),"process":request("[IO.File]::AppendAllText('once.txt','once'); [IO.File]::WriteAllText('ready1','ready'); Start-Sleep -Seconds 25".into())});
    let bytes=serde_json::to_vec(&record).unwrap();let mut file=local_ai_host::private_fs::create_file(&folder.join("request.json"),false).unwrap();file.write_all(&bytes).unwrap();file.sync_all().unwrap();drop(file);
    drop(local_ai_host::private_fs::create_file(&folder.join("supervisor.lock"),false).unwrap());
    let mut command=std::process::Command::new(supervisor());command.arg("--request").arg(folder.join("request.json")).arg("--sha256").arg(Sha256Digest::hash(&bytes).to_string()).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    let mut owned=OwnedSupervisor(local_ai_host::windows_job::spawn_hidden(&mut command).unwrap());
    wait_path(&project.join("ready1"));
    manager.start(second,2,request("[IO.File]::WriteAllText('ready2','ready'); while(-not [IO.File]::Exists('published.txt')){Start-Sleep -Milliseconds 25}; [IO.File]::ReadAllText('published.txt'); [IO.File]::Delete('large.bin'); [IO.File]::WriteAllText('deleted','deleted'); while(-not [IO.File]::Exists('finish2')){Start-Sleep -Milliseconds 25}; 'second done'".into())).unwrap();
    wait_path(&project.join("ready2"));
    let scope=fs::read_dir(&access.state_root).unwrap().map(|entry|entry.unwrap().path()).find(|path|path.join("grant.json").exists()).unwrap();
    let before:Value=serde_json::from_slice(&fs::read(scope.join("custodian-ready.json")).unwrap()).unwrap();
    // Kill ONLY the exact child handle this fixture created, not a PID lookup.
    owned.kill().unwrap();owned.wait().unwrap();
    let start=Instant::now();while manager.observe(first).unwrap().state!="interrupted"{assert!(start.elapsed()<Duration::from_secs(10));thread::sleep(Duration::from_millis(20));}
    let files=NativeProjectFilesystem::open(&project,1024*1024,128).unwrap().with_publication_access(Arc::new(ProjectAccessPublication::new(access.clone(),&project).unwrap()));
    files.replace_text(&FileWriteRequest{operation_id:ActionId::new(),path:ProjectPath::parse("published.txt").unwrap(),expected_sha256:None,text:"after supervisor interruption".into()}).unwrap();
    wait_path(&project.join("deleted"));
    let begin=Instant::now();let mut reconciled=false;
    while !reconciled {
        for path in fs::read_dir(&scope).unwrap().map(|entry|entry.unwrap().path()).filter(|path|path.file_name().unwrap().to_string_lossy().starts_with("retired-")) {
            let row:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();if row["phase"]=="reconciled" && row["delete_pending"]==true {reconciled=true;}
        }
        assert!(begin.elapsed()<Duration::from_secs(20),"Exact deleted handle was retained for the entire long job");thread::sleep(Duration::from_millis(50));
    }
    assert!(manager.observe(second).unwrap().output.is_none());
    let after:Value=serde_json::from_slice(&fs::read(scope.join("custodian-ready.json")).unwrap()).unwrap();
    assert_eq!(before,after,"custodian was replaced rather than recovered");
    fs::write(project.join("finish2"),b"finish").unwrap();let output=finish(&manager,second);assert_eq!(output["exit_code"],0,"{output}");
    assert_eq!(fs::read_to_string(project.join("once.txt")).unwrap(),"once");
    let journal:Value=serde_json::from_slice(&fs::read(scope.join("grant.json")).unwrap()).unwrap();assert_eq!(journal["dirty"],false);assert_eq!(journal["leases"],json!({}));
    fs::write(fixture.join("interruption-result.json"),serde_json::to_vec_pretty(&json!({"passed":true,"custodian_before":before,"custodian_after":after,"output":output,"large_file_bytes":8*1024*1024,"physical_disk_reclamation":"not asserted; unrelated volume activity not controlled","first_effect_count":1})).unwrap()).unwrap();
    eprintln!("Retained interruption fixture: {}",fixture.display());
}
#[test]
#[ignore="Actual CPU AppContainer isolation between two project scopes in the same conversation"]
fn two_projects_same_conversation_have_distinct_grants_and_parent_metadata_cannot_list(){
    let root=tempfile::tempdir().unwrap().keep();local_ai_host::private_fs::restrict(&root).unwrap();
    let a=root.join("projectA");let b=root.join("projectB");
    for project in [&a,&b]{fs::create_dir(project).unwrap();local_ai_host::private_fs::restrict(project).unwrap();fs::write(project.join("secret.txt"),b"synthetic scoped secret").unwrap();}
    let chat=ConversationId::new();let first=ActionAttemptId::new();let second=ActionAttemptId::new();
    let ma=WindowsProcessManager::new(profile_for(&root,&a,chat)).unwrap();let mb=WindowsProcessManager::new(profile_for(&root,&b,chat)).unwrap();
    let _ca=Cleanup{profile:ma.profile().clone(),attempts:vec![first],fixture:root.clone()};let _cb=Cleanup{profile:mb.profile().clone(),attempts:vec![second],fixture:root.clone()};
    let sibling=b.join("secret.txt").to_string_lossy().replace('\'',"''");
    ma.start(first,1,request(format!("[IO.File]::WriteAllText('readyA','ready');while(-not [IO.File]::Exists('goA')){{Start-Sleep -Milliseconds 25}};try{{[IO.File]::ReadAllText('{sibling}');throw 'CROSS_PROJECT_READ_SUCCEEDED'}}catch [UnauthorizedAccessException]{{'cross-project-denied'}};try{{[IO.Directory]::GetFiles([IO.Directory]::GetParent([Environment]::CurrentDirectory).FullName);throw 'PARENT_LIST_SUCCEEDED'}}catch [UnauthorizedAccessException]{{'parent-list-denied'}};[IO.File]::WriteAllText('doneA','done')"))).unwrap();wait_path(&a.join("readyA"));
    mb.start(second,2,request("[IO.File]::WriteAllText('readyB','ready');while(-not [IO.File]::Exists('goB')){Start-Sleep -Milliseconds 25};Move-Item -LiteralPath secret.txt -Destination renamed.txt -ErrorAction Stop;[IO.File]::WriteAllText('doneB','done')".into())).unwrap();wait_path(&b.join("readyB"));
    let mut containers=std::collections::BTreeSet::new();
    for entry in fs::read_dir(root.join("grants")).unwrap(){let path=entry.unwrap().path().join("grant.json");if path.is_file(){let row:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();assert_eq!(row["chat"],chat.to_string().replace('-',""));containers.insert(row["container_id"].as_str().unwrap().to_owned());}}
    assert_eq!(containers.len(),2);fs::write(a.join("goA"),b"go").unwrap();let oa=finish(&ma,first);assert_eq!(oa["exit_code"],0,"{oa}");
    let text=oa["stdout"]["head_text"].as_str().unwrap();assert!(text.contains("cross-project-denied") && text.contains("parent-list-denied"),"{oa}");
    fs::write(b.join("goB"),b"go").unwrap();let ob=finish(&mb,second);assert_eq!(ob["exit_code"],0,"{ob}");assert!(b.join("renamed.txt").exists());
    fs::write(root.join("isolation-result.json"),serde_json::to_vec_pretty(&json!({"first":oa,"second":ob,"containers":containers,"passed":true})).unwrap()).unwrap();eprintln!("Retained isolation fixture: {}",root.display());
}
#[test]
#[ignore="Actual Windows command and long Unicode cwd probe on owned directories"]
fn windows_shells_probe_long_unicode_selected_project(){
    let root=tempfile::tempdir().unwrap().keep();local_ai_host::private_fs::restrict(&root).unwrap();
    let short=root.join("short café");fs::create_dir(&short).unwrap();
    let mut long=root.clone();for _ in 0..8{long=long.join("unicode-project-项目-café-segment");}fs::create_dir_all(&long).unwrap();
    let mut results=Vec::new();
    for (label,project,shell) in [("short_cmd",&short,WindowsShell::Cmd),("long_powershell",&long,WindowsShell::Powershell),("long_cmd",&long,WindowsShell::Cmd)] {
        let manager=WindowsProcessManager::new(profile_for(&root,project,ConversationId::new())).unwrap();let id=ActionAttemptId::new();
        let _cleanup=Cleanup{profile:manager.profile().clone(),attempts:vec![id],fixture:root.clone()};
        let text=if shell==WindowsShell::Cmd{"echo actual-cmd>shell.txt"}else{"Set-Content -LiteralPath shell.txt -Value actual-powershell -ErrorAction Stop"};
        manager.start(id,1,WindowsProcessRequest{shell,command:text.into(),working_directory:".".into(),timeout_ms:30_000}).unwrap();let result=finish(&manager,id);
        results.push(json!({"label":label,"project":project,"project_utf16_units":project.to_string_lossy().encode_utf16().count(),"output":result}));
    }
    fs::write(root.join("shell-probe-result.json"),serde_json::to_vec_pretty(&results).unwrap()).unwrap();eprintln!("Retained shell/cwd fixture: {}",root.display());
    for result in &results {assert_eq!(result["output"]["exit_code"],0,"{result}");}
}

#[test]
#[ignore="Actual CPU native project custody clean-generation recovery"]
fn sequential_project_jobs_archive_prior_custodian_generation_without_replaying(){
    let root=tempfile::tempdir().unwrap().keep();local_ai_host::private_fs::restrict(&root).unwrap();
    let project=root.join("sequential project");fs::create_dir(&project).unwrap();
    let manager=WindowsProcessManager::new(profile_for(&root,&project,ConversationId::new())).unwrap();
    let first=ActionAttemptId::new();let second=ActionAttemptId::new();
    let _cleanup=Cleanup{profile:manager.profile().clone(),attempts:vec![first,second],fixture:root.clone()};
    manager.start(first,1,request("[IO.File]::AppendAllText('effects.txt','first;'); 'first'".into())).unwrap();
    let one=finish(&manager,first);assert_eq!(one["exit_code"],0,"{one}");
    manager.start(second,2,request("[IO.File]::AppendAllText('effects.txt','second;'); Get-Content -LiteralPath effects.txt -ErrorAction Stop".into())).unwrap();
    let two=finish(&manager,second);assert_eq!(two["exit_code"],0,"{two}");
    assert_eq!(fs::read_to_string(project.join("effects.txt")).unwrap(),"first;second;");
    let scope=fs::read_dir(root.join("grants")).unwrap().map(|entry|entry.unwrap().path()).find(|path|path.join("grant.json").exists()).unwrap();
    assert!(fs::read_dir(&scope).unwrap().any(|entry|entry.unwrap().file_name().to_string_lossy().starts_with("custodian-history-")));
    let journal:Value=serde_json::from_slice(&fs::read(scope.join("grant.json")).unwrap()).unwrap();assert_eq!(journal["dirty"],false);assert_eq!(journal["leases"],json!({}));
    fs::write(root.join("sequential-result.json"),serde_json::to_vec_pretty(&json!({"first":one,"second":two,"effects":"first;second;","passed":true})).unwrap()).unwrap();
    eprintln!("Retained sequential fixture: {}",root.display());
}
