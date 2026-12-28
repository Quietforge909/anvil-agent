use super::*;

#[test]
fn accepted_runtime_count_is_bounded_separately_from_project_mutation() {
    assert_eq!(grant_object_limit(None),16_384);
    assert_eq!(grant_object_limit(Some(GrantRole::ReadWrite)),16_384);
    assert_eq!(grant_object_limit(Some(GrantRole::ReadOnly)),16_384);
    assert_eq!(grant_object_limit(Some(GrantRole::ReadExecute)),65_536);
    let mut tree=crate::process::PinnedRuntimeTree{root:PathBuf::from("C:\\synthetic-bound-only"),sha256:Sha256Digest::hash(b"count validation only"),file_count:18_686,directory_count:1_497,symlink_count:0,total_file_bytes:1_433_874_299};
    validate_runtime_grant_bound(&tree).unwrap();
    tree.file_count=65_535;tree.directory_count=0;
    assert!(validate_runtime_grant_bound(&tree).is_err());
    tree.file_count=u64::MAX;tree.directory_count=1;
    assert!(validate_runtime_grant_bound(&tree).is_err());
}

#[test]
fn grant_private_control_accepts_required_large_plan_without_widening_process_records() {
    let temporary=tempfile::tempdir().unwrap();
    private_fs::restrict(temporary.path()).unwrap();
    let root=Root::open(temporary.path()).unwrap();
    let path=root.path().join("large-plan.json");
    let mut file=private_fs::create_file(&path,false).unwrap();
    let payload=serde_json::to_vec(&"x".repeat(8*1024*1024+1)).unwrap();
    file.write_all(&payload).unwrap();file.sync_all().unwrap();drop(file);
    let (value,sha)=read_grant::<Value>(&root,"large-plan.json").unwrap();
    assert_eq!(value.as_str().unwrap().len(),8*1024*1024+1);
    assert_eq!(sha,Sha256Digest::hash(&payload));
    assert!(super::super::read::<Value>(&root,"large-plan.json").is_err());
    let oversize=root.path().join("oversize-plan.json");
    let file=private_fs::create_file(&oversize,false).unwrap();
    file.set_len(MAX_GRANT_CONTROL_BYTES as u64+1).unwrap();drop(file);
    assert!(read_grant::<Value>(&root,"oversize-plan.json").is_err());
}
