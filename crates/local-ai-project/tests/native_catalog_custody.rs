#![cfg(windows)]
//! Actual Windows SQLite lifecycle under an owner-selected private state root.
use local_ai_core::ProjectId;
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_project::{ProjectCatalog, ProjectIndexLimits};
use serde_json::json;
use std::{fs, path::Path};
const TIME: &str = "2026-12-02T08:00:00Z";
fn custody(directory: &Path) -> Vec<serde_json::Value> {
    let root = Root::open(directory).unwrap();
    assert!(directory.join("catalog.sqlite3-wal").is_file());
    assert!(directory.join("catalog.sqlite3-shm").is_file());
    fs::read_dir(directory).unwrap().map(|entry| {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let (_file,state) = root.open_read(name).unwrap();
        assert_eq!(state.links,1,"{}",path.display());
        assert!(private_fs::is_owner_private(&path).unwrap(),"{}",path.display());
        json!({"path":path,"links":state.links,"device":state.device,"inode":state.inode,"owner_private":true})
    }).collect()
}
#[test]
fn private_catalog_sidecars_keep_custody_across_two_connections_refresh_reconcile_and_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private-state");
    private_fs::create_directory(&state).unwrap();
    let project = temp.path().join("source");
    fs::create_dir(&project).unwrap();
    fs::write(project.join("owner.txt"),b"original owner data\n").unwrap();
    let state = state.canonicalize().unwrap();
    let project = project.canonicalize().unwrap();
    let db = state.join("catalog.sqlite3");
    let id = ProjectId::new();
    let mut first = ProjectCatalog::open(&db,id,&project,ProjectIndexLimits::default(),TIME).unwrap();
    first.refresh(TIME).unwrap();
    let mut observations=vec![json!({"phase":"first_open","files":custody(&state)})];
    let mut second = ProjectCatalog::open(&db,id,&project,ProjectIndexLimits::default(),TIME).unwrap();
    observations.push(json!({"phase":"second_connection","files":custody(&state)}));
    fs::write(project.join("new.txt"),b"new indexed file\n").unwrap();
    second.refresh(TIME).unwrap();
    assert!(first.current_snapshot().unwrap().unwrap().files.iter().any(|file|file.path=="new.txt"));
    assert!(second.reconcile_pending_mutations(TIME).unwrap().is_empty());
    first.integrity_check().unwrap();
    second.integrity_check().unwrap();
    observations.push(json!({"phase":"refresh_reconcile","files":custody(&state)}));
    drop(first);
    observations.push(json!({"phase":"one_connection_closed","files":custody(&state)}));
    drop(second);
    let mut reopened = ProjectCatalog::open(&db,id,&project,ProjectIndexLimits::default(),TIME).unwrap();
    reopened.refresh(TIME).unwrap();
    reopened.integrity_check().unwrap();
    observations.push(json!({"phase":"reopen","files":custody(&state)}));
    assert_eq!(fs::read(project.join("owner.txt")).unwrap(),b"original owner data\n");
    if let Some(root)=std::env::var_os("LOCAL_AI_NATIVE_CATALOG_EVIDENCE") {
        let root=std::path::PathBuf::from(root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("native-catalog-two-connection-readback.json"),serde_json::to_vec_pretty(&observations).unwrap()).unwrap();
    }
}
#[test]
fn ordinary_catalog_does_not_restrict_source_or_state_permissions() {
    let temp=tempfile::tempdir().unwrap();
    let source=temp.path().join("ordinary-source");
    let state=temp.path().join("ordinary-state");
    fs::create_dir(&source).unwrap();fs::create_dir(&state).unwrap();
    fs::write(source.join("owner.txt"),b"unaltered\n").unwrap();
    assert!(!private_fs::is_owner_private(&state).unwrap());
    let mut catalog=ProjectCatalog::open(state.join("catalog.sqlite3"),ProjectId::new(),&source,ProjectIndexLimits::default(),TIME).unwrap();
    catalog.refresh(TIME).unwrap();
    assert!(!private_fs::is_owner_private(&state).unwrap());
    assert!(!private_fs::is_owner_private(&state.join("catalog.sqlite3")).unwrap());
    assert_eq!(fs::read(source.join("owner.txt")).unwrap(),b"unaltered\n");
}
