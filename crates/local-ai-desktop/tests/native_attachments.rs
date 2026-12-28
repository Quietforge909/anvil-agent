//! Real per-chat SQLite/filesystem publication; no model or UI qualification.
use local_ai_desktop::{native_attachments::*, owner_ui_registry::*};
use local_ai_host::private_fs;
use std::{io::Cursor, path::PathBuf};

struct Fixture { _temp: tempfile::TempDir, app:PathBuf, chat:ChatRecord, root:PathBuf }
impl Fixture {
    fn new() -> Self {
        let temp=tempfile::tempdir().unwrap();
        let app=temp.path().join("app");let ui=temp.path().join("ui");let project=temp.path().join("owner-project");
        for path in [&app,&ui,&project] {private_fs::create_directory(path).unwrap();}
        let app=app.canonicalize().unwrap();
        let mut registry=OwnerUiRegistry::open(&ui,&app,"H1").unwrap();
        let chat=registry.create_chat(NewChat{id:"attachment-chat".into(),name:"Attachment test".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(project),conversation_id:None,model:None,created_ms:1}).unwrap();
        let root=registry.chat_resource_root(&chat.id).unwrap();
        for path in [app.join("tool-runtime"),app.join("tool-runtime/chats"),root.clone()] {private_fs::create_directory(&path).unwrap();}
        Self{_temp:temp,app,chat,root}
    }
    fn store(&self)->AttachmentStore {AttachmentStore::open(&self.root,&self.chat).unwrap()}
}
fn id()->String {uuid::Uuid::new_v4().to_string()}

#[test]
fn upload_retry_publication_and_restart_keep_exact_bytes_and_receipts() {
    let f=Fixture::new();let upload=id();let request=id();let bytes=b"owner file\nsecond line\n";
    let mut store=f.store();let receipt=store.save(&upload,"notes.txt",bytes.len() as u64,&mut Cursor::new(bytes)).unwrap();
    assert_eq!(store.save(&upload,"notes.txt",bytes.len() as u64,&mut Cursor::new(bytes)).unwrap(),receipt);
    assert!(store.save(&upload,"other.txt",bytes.len() as u64,&mut Cursor::new(bytes)).is_err());
    assert!(!f.root.join("owner-inputs").exists(),"Uploading alone must not expose an unsent file to tools");
    assert_eq!(AttachmentStore::pending_for(&f.root,&f.chat).unwrap(),vec![receipt.clone()]);
    let mut foreign=f.chat.clone();foreign.id=id();
    assert!(AttachmentStore::pending_for(&f.root,&foreign).is_err());
    assert_eq!(store.publish(&request,&upload).unwrap(),receipt);
    assert_eq!(store.published_for(&request,&[upload.clone()]).unwrap(),vec![receipt.clone()]);
    assert!(AttachmentStore::pending_for(&f.root,&f.chat).unwrap().is_empty());
    assert!(store.published_for(&id(),&[upload.clone()]).is_err(),"A different request cannot claim another prompt's attachment delivery");
    let path=f.root.join("owner-inputs").join(&receipt.path);
    assert_eq!(std::fs::read(&path).unwrap(),bytes);
    assert_eq!(store.publish(&request,&upload).unwrap(),receipt);
    assert!(store.discard(&upload).is_err(),"Sent files remain bound to their chat");
    drop(store);let store=f.store();assert_eq!(store.get(&upload).unwrap(),receipt);
    assert_eq!(std::fs::read(path).unwrap(),bytes);
    assert!(!f.app.join("goals").exists());assert!(!f.root.join("core").exists());
}

#[test]
fn failed_publication_retains_its_intent_and_recovers_only_the_same_content() {
    let f=Fixture::new();let upload=id();let request=id();let mut store=f.store();
    let receipt=store.save(&upload,"input.txt",4,&mut Cursor::new(b"safe")).unwrap();
    let inputs=f.root.join("owner-inputs");let attachments=inputs.join("attachments");let destination=attachments.join(&upload);
    for path in [&inputs,&attachments,&destination] {private_fs::create_directory(path).unwrap();}
    let file=destination.join("input.txt");std::fs::write(&file,b"other content").unwrap();
    assert!(store.publish(&request,&upload).is_err());
    assert!(store.published_for(&request,&[upload.clone()]).is_err());
    assert!(store.discard(&upload).is_err(),"An ambiguous publication cannot become an unused upload");
    assert_eq!(std::fs::read(&file).unwrap(),b"other content","Never overwrite a conflicting destination");
    drop(store);std::fs::remove_file(&file).unwrap();let mut store=f.store();
    assert_eq!(store.publish(&request,&upload).unwrap(),receipt);
    assert_eq!(store.published_for(&request,&[upload]).unwrap(),vec![receipt]);
    assert_eq!(std::fs::read(&file).unwrap(),b"safe");
}

#[test]
fn cancelled_or_partial_upload_cannot_return_or_publish_after_retry() {
    let f=Fixture::new();let mut store=f.store();let partial=id();
    assert!(store.save(&partial,"short.txt",10,&mut Cursor::new(b"short")).is_err());
    assert!(store.get(&partial).is_err());
    let cancelled=id();store.discard(&cancelled).unwrap();
    assert!(store.save(&cancelled,"cancelled.txt",1,&mut Cursor::new(b"x")).is_err());
    assert!(store.publish(&id(),&cancelled).is_err());
    assert!(store.get(&cancelled).is_err());
    assert!(!f.root.join("owner-inputs").exists());
    assert!(std::fs::read_dir(f.root.join("attachment-uploads/blobs")).unwrap().all(|entry|!entry.unwrap().file_name().to_string_lossy().ends_with(".pending")));
}

#[test]
fn upload_bounds_portable_names_and_foreign_chat_custody_are_enforced() {
    let f=Fixture::new();let mut store=f.store();
    for name in ["../file","a/b","a\\b","C:foo","CON.txt","nul","LPT9.log","trail.","trail ",".","","a\nfile"] {
        assert!(store.save(&id(),name,0,&mut Cursor::new(b"")).is_err(),"{name}");
    }
    assert!(store.save("not-a-uuid","safe.txt",0,&mut Cursor::new(b"")).is_err());
    assert!(store.save(&id(),"large.bin",MAX_FILE_BYTES+1,&mut Cursor::new(b"")).is_err());
    let mut foreign=f.chat.clone();foreign.host_id="H2".into();
    assert!(AttachmentStore::open(&f.root,&foreign).is_err());
    foreign=f.chat.clone();foreign.conversation_id=local_ai_core::ConversationId::new();
    assert!(AttachmentStore::open(&f.root,&foreign).is_err());
}

#[test]
fn checksum_checks_reject_changed_payload_without_republishing_it() {
    let f=Fixture::new();let upload=id();let mut store=f.store();
    let receipt=store.save(&upload,"safe.txt",4,&mut Cursor::new(b"safe")).unwrap();
    let path=f.root.join("attachment-uploads/blobs").join(receipt.sha256.to_string());
    std::fs::write(path,b"evil").unwrap();
    assert!(store.get(&upload).is_err());assert!(store.publish(&id(),&upload).is_err());
    assert!(!f.root.join("owner-inputs").exists());
}

#[test]
fn capacity_is_per_chat_and_removed_ids_stay_tombstoned() {
    let f=Fixture::new();let mut store=f.store();let mut ids=vec![];
    for _ in 0..MAX_CHAT_FILES {let upload=id();store.save(&upload,"empty.txt",0,&mut Cursor::new(b"")).unwrap();ids.push(upload);}
    assert!(store.save(&id(),"extra.txt",0,&mut Cursor::new(b"")).is_err());
    store.discard(&ids[0]).unwrap();store.save(&id(),"replacement.txt",0,&mut Cursor::new(b"")).unwrap();
    assert!(store.save(&ids[0],"empty.txt",0,&mut Cursor::new(b"")).is_err());
}

#[test]
fn full_retained_file_limit_is_streamed_without_a_body_sized_buffer() {
    use std::io::{Read, Seek};
    let f=Fixture::new();let mut store=f.store();let upload=id();
    let receipt=store.save(&upload,"large.bin",MAX_FILE_BYTES,&mut std::io::repeat(0x5a).take(MAX_FILE_BYTES)).unwrap();
    assert_eq!(receipt.size,64*1024*1024);
    let (_,mut file)=store.open_payload(&upload).unwrap();
    let mut byte=[0];file.read_exact(&mut byte).unwrap();assert_eq!(byte,[0x5a]);
    file.seek(std::io::SeekFrom::End(-1)).unwrap();file.read_exact(&mut byte).unwrap();assert_eq!(byte,[0x5a]);
}

#[test]
fn cancellation_wins_while_an_upload_body_is_still_arriving() {
    struct Body { entered:Option<std::sync::mpsc::Sender<()>>, release:std::sync::mpsc::Receiver<()>, sent:bool }
    impl std::io::Read for Body {fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{if self.sent{return Ok(0)};self.entered.take().unwrap().send(()).unwrap();self.release.recv().unwrap();out[0]=b'x';self.sent=true;Ok(1)}}
    let f=Fixture::new();let upload=id();let root=f.root.clone();let chat=f.chat.clone();let other_id=upload.clone();
    let (entered_tx,entered_rx)=std::sync::mpsc::channel();let(release_tx,release_rx)=std::sync::mpsc::channel();
    let worker=std::thread::spawn(move||{let mut store=AttachmentStore::open(&root,&chat).unwrap();store.save(&other_id,"racing.txt",1,&mut Body{entered:Some(entered_tx),release:release_rx,sent:false}).is_err()});
    entered_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let mut store=f.store();store.discard(&upload).unwrap();release_tx.send(()).unwrap();assert!(worker.join().unwrap());
    assert!(store.get(&upload).is_err());
}
