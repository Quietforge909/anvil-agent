use super::*;

#[test]
fn only_exact_core_device_vault_files_are_nonportable() {
    let name=format!("device-credentials-{}.sqlite3","a".repeat(64));
    for base in ["credentials.sqlite3",name.as_str()] {
        for suffix in ["","-wal","-shm","-journal"] {
            assert!(device_runtime_vault_file(&format!("core/tool-runtime/{base}{suffix}")));
            assert!(!device_runtime_vault_file(&format!("other/core/tool-runtime/{base}{suffix}")));
            assert!(!device_runtime_vault_file(&format!("core/tool-runtime/sub/{base}{suffix}")));
        }
    }
    for path in ["credentials.sqlite3","core/credentials.sqlite3","core/tool-runtime/device-credentials-owner.sqlite3",
        "core/tool-runtime/credentials.sqlite3.backup","core/tool-runtime/device-credentials-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.sqlite3"] {
        assert!(!device_runtime_vault_file(path));
    }
}

#[test]
fn chat_export_omits_runtime_keys_but_preserves_source_and_project_files() {
    let temp=tempfile::tempdir().unwrap();let root=temp.path().join("source");private_fs::create_directory(&root).unwrap();
    private_fs::create_directory(&root.join("core")).unwrap();
    let runtime=root.join("core/tool-runtime");private_fs::create_directory(&runtime).unwrap();
    let namespace=format!("device-credentials-{}.sqlite3","b".repeat(64));
    for name in ["credentials.sqlite3","credentials.sqlite3-wal",namespace.as_str()] {
        fs::write(runtime.join(name),b"device-only vault fixture").unwrap();
    }
    fs::write(runtime.join("keep.txt"),b"retained evidence").unwrap();
    let staging=temp.path().join("stage");private_fs::create_directory(&staging).unwrap();private_fs::create_directory(&staging.join("payload")).unwrap();
    let mut files=vec![];let mut excluded=vec![];
    snapshot_tree(&root,&root,"chats/selected",&staging,&mut files,&mut excluded,false,true,&[]).unwrap();
    assert_eq!(files.len(),1);assert!(files[0].path.ends_with("keep.txt"));assert_eq!(excluded.len(),3);
    assert_eq!(fs::read(runtime.join("credentials.sqlite3")).unwrap(),b"device-only vault fixture");
    let mut project=vec![];
    snapshot_tree(&root,&root,"project",&staging,&mut project,&mut vec![],true,true,&[]).unwrap();
    assert_eq!(project.len(),4,"project filenames are not a device-vault exclusion");
}
