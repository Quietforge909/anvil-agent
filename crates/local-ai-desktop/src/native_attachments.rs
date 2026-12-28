//! Desktop-owned uploads and publication into the existing chat input root.
//! Receipt identity is independent of the inference model or connector.
use crate::owner_ui_registry::ChatRecord;
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::{Root, file_state}, private_fs};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::File, io::{self, Read, Seek, Write}, path::Path, time::Duration};

pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CHAT_FILES: usize = 32;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn invalid(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, message) }

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadReceipt {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub sha256: Sha256Digest,
    pub path: String,
}

fn imported_binding_matches(chat_root:&Path,current:&str,old:&str)->Result<bool>{
    let state=chat_root.ancestors().nth(3).ok_or_else(||invalid("Invalid imported attachment custody"))?;
    let Some(relocation)=crate::service::read_device_relocation(chat_root,state)?else{return Ok(false)};
    let destination=&relocation.destination_chat;let source=&relocation.source_chat;
    Ok(serde_json::to_string(&(&destination.host_id,&destination.id,destination.conversation_id,&destination.target))?==current
        &&serde_json::to_string(&(&source.host_id,&source.id,source.conversation_id,&source.target))?==old)
}
pub struct AttachmentStore { chat: Root, blobs: Root, db: Connection }
impl AttachmentStore {
    /// Recover unsent composer receipts without changing upload state or
    /// reading all payload bytes. Download/admission still verify the payload.
    pub fn pending_for(chat_root:&Path,chat:&ChatRecord)->Result<Vec<UploadReceipt>> {
        let path=chat_root.join("attachment-uploads/uploads.sqlite");
        if !path.try_exists()? {return Ok(Vec::new());}
        let root=Root::open(chat_root)?;
        if root.path().file_name().and_then(|n|n.to_str())!=Some(chat.conversation_id.to_string().as_str())
            || !private_fs::is_owner_private(root.path())? {return Err(invalid("Attachment chat custody mismatch").into());}
        let (_,state)=root.open_read("attachment-uploads/uploads.sqlite")?;
        if state.links!=1 || !private_fs::is_owner_private(&path)? {return Err(invalid("Attachment database custody mismatch").into());}
        let db=Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let binding:String=db.query_row("SELECT body FROM binding WHERE id=1",[],|r|r.get(0))?;
        let current=serde_json::to_string(&(&chat.host_id,&chat.id,chat.conversation_id,&chat.target))?;
        if binding!=current && !imported_binding_matches(chat_root,&current,&binding)? {
            return Err(invalid("Attachments belong to another saved chat or project").into());
        }
        let mut statement=db.prepare("SELECT a.id,a.receipt,a.sha FROM uploads a WHERE a.state='staged' AND NOT EXISTS(SELECT 1 FROM uses u WHERE u.id=a.id) ORDER BY a.rowid LIMIT 33")?;
        let mut receipts=Vec::new();
        for row in statement.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))? {
            let (id,raw,sha)=row?;
            if Sha256Digest::hash(raw.as_bytes()).to_string()!=sha {return Err(invalid("Attachment receipt changed").into());}
            let receipt:UploadReceipt=serde_json::from_str(&raw)?;
            canonical_id(&id)?;file_name(&receipt.name)?;
            if receipt.id!=id || receipt.size>MAX_FILE_BYTES || receipt.path!=format!("attachments/{id}/{}",receipt.name) {return Err(invalid("Attachment receipt binding mismatch").into());}
            receipts.push(receipt);
        }
        if receipts.len()>MAX_CHAT_FILES{return Err(invalid("Too many chat attachments").into());}
        Ok(receipts)
    }
    /// A selected owner chat is required; a model/browser cannot provide a root.
    pub fn open(chat_root: &Path, chat: &ChatRecord) -> Result<Self> {
        Self::open_bound(chat_root, &chat.host_id, &chat.id, chat.conversation_id, &chat.target)
    }
    pub(crate) fn open_bound(chat_root: &Path, host_id: &str, chat_id: &str,
        conversation_id: local_ai_core::ConversationId, target: &crate::owner_ui_registry::ChatTarget) -> Result<Self> {
        let root = Root::open(chat_root)?;
        if root.path().file_name().and_then(|n| n.to_str()) != Some(conversation_id.to_string().as_str())
            || !private_fs::is_owner_private(root.path())? { return Err(invalid("Attachment chat custody mismatch").into()); }
        let uploads = directory(&root, "attachment-uploads")?;
        let blobs = directory(&uploads, "blobs")?;
        let path = uploads.path().join("uploads.sqlite");
        if !path.try_exists()? {
            match uploads.create_private_child("uploads.sqlite", false) {
                Ok(file) => file.sync_all()?,
                Err(_) if path.try_exists()? => (),
                Err(error) => return Err(error.into()),
            }
        }
        let (_, state) = uploads.open_read("uploads.sqlite")?;
        if state.links != 1 || !private_fs::is_owner_private(&path)? { return Err(invalid("Attachment database custody mismatch").into()); }
        let mut db = Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS binding(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY,receipt TEXT,sha TEXT,state TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS uses(request TEXT NOT NULL,id TEXT NOT NULL,receipt_sha TEXT NOT NULL,PRIMARY KEY(request,id));")?;
        let binding = serde_json::to_string(&(host_id, chat_id, conversation_id, target))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx.query_row("SELECT body FROM binding WHERE id=1", [], |row| row.get(0)).optional()?;
        if let Some(old)=&old {if old!=&binding {
            if !imported_binding_matches(chat_root,&binding,old)? {return Err(invalid("Attachments belong to another saved chat or project").into())}
            tx.execute_batch("CREATE TABLE IF NOT EXISTS device_binding_history(body TEXT PRIMARY KEY)")?;
            tx.execute("INSERT OR IGNORE INTO device_binding_history VALUES(?)",[old])?;
            tx.execute("UPDATE binding SET body=? WHERE id=1",[&binding])?;
        }}
        tx.execute("INSERT OR IGNORE INTO binding VALUES(1,?)", [&binding])?;
        tx.commit()?;
        Ok(Self { chat:root, blobs, db })
    }

    /// Stream exact declared bytes to a private staging file. Publication and
    /// cancellation contend on the same SQLite transaction, including retries.
    pub fn save(&mut self, id: &str, name: &str, size: u64, reader: &mut dyn Read) -> Result<UploadReceipt> {
        canonical_id(id)?; file_name(name)?;
        if size > MAX_FILE_BYTES { return Err(invalid("Attachments can be up to 64 MiB each").into()); }
        let temporary = format!("upload-{}.pending", uuid::Uuid::new_v4());
        let result = (|| -> Result<UploadReceipt> {
            let mut file = self.blobs.create_private_child(&temporary, false)?;
            let mut remaining = size; let mut digest = Sha256::new(); let mut buffer = [0_u8; 65536];
            while remaining > 0 {
                let maximum = remaining.min(buffer.len() as u64) as usize;
                let n = reader.read(&mut buffer[..maximum])?;
                if n == 0 { return Err(invalid("Attachment upload ended early").into()); }
                file.write_all(&buffer[..n])?; digest.update(&buffer[..n]); remaining -= n as u64;
            }
            file.sync_all()?; drop(file);
            let sha = Sha256Digest::from_bytes(digest.finalize().into());
            let sha_text = sha.to_string();
            let receipt = UploadReceipt { id:id.into(), name:name.into(), size, sha256:sha, path:format!("attachments/{id}/{name}") };
            let raw = serde_json::to_string(&receipt)?; let receipt_sha = Sha256Digest::hash(raw.as_bytes()).to_string();
            let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let old: Option<(Option<String>,String)> = tx.query_row("SELECT receipt,state FROM uploads WHERE id=?", [id], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
            if let Some((old, state)) = old {
                if state == "retired" || old.as_deref() != Some(&raw) { return Err(invalid("That attachment ID was removed or belongs to a different upload").into()); }
            } else {
                let count: i64 = tx.query_row("SELECT COUNT(*) FROM uploads WHERE state!='retired'", [], |row| row.get(0))?;
                if count >= MAX_CHAT_FILES as i64 { return Err(invalid("This chat has reached its 32-file attachment limit").into()); }
            }
            if let Err(error) = self.blobs.rename_child_no_replace(&temporary, &sha_text) {
                if self.blobs.open_read(&sha_text).is_err() { return Err(error.into()); }
            }
            verify_file(&self.blobs, &sha_text, &receipt)?;
            tx.execute("INSERT OR IGNORE INTO uploads VALUES(?,?,?,'staged')", rusqlite::params![id,raw,receipt_sha])?;
            tx.commit()?; self.blobs.sync()?;
            Ok(receipt)
        })();
        // Only this operation's random staging child may be removed here.
        if self.blobs.open_read(&temporary).is_ok() { let _ = self.blobs.remove_child(&temporary); }
        result
    }

    pub fn get(&self, id: &str) -> Result<UploadReceipt> {
        let receipt = self.receipt(id)?;
        verify_file(&self.blobs, &receipt.sha256.to_string(), &receipt)?;
        Ok(receipt)
    }
    fn receipt(&self, id: &str) -> Result<UploadReceipt> {
        canonical_id(id)?;
        let row: Option<(Option<String>,Option<String>,String)> = self.db.query_row("SELECT receipt,sha,state FROM uploads WHERE id=?", [id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
        let Some((Some(raw),Some(sha),state)) = row else { return Err(io::Error::from(io::ErrorKind::NotFound).into()); };
        if state == "retired" { return Err(io::Error::from(io::ErrorKind::NotFound).into()); }
        if !matches!(state.as_str(), "staged" | "publishing" | "published") { return Err(invalid("Unknown attachment receipt state").into()); }
        if Sha256Digest::hash(raw.as_bytes()).to_string() != sha { return Err(invalid("Attachment receipt integrity mismatch").into()); }
        let receipt: UploadReceipt = serde_json::from_str(&raw)?;
        if receipt.id != id || receipt.path != format!("attachments/{id}/{}", receipt.name) || receipt.size > MAX_FILE_BYTES { return Err(invalid("Attachment receipt binding mismatch").into()); }
        file_name(&receipt.name)?;
        Ok(receipt)
    }

    pub fn open_payload(&self, id: &str) -> Result<(UploadReceipt, File)> {
        let receipt = self.receipt(id)?;
        let file = open_verified_file(&self.blobs, &receipt.sha256.to_string(), &receipt)?;
        Ok((receipt, file))
    }

    /// Bind a sent upload to a request before any removal can succeed. Copies
    /// into the file tools' existing read-only input root, never the project.
    pub fn publish(&mut self, request_id: &str, id: &str) -> Result<UploadReceipt> {
        canonical_id(request_id)?;
        let receipt = self.get(id)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state: String = tx.query_row("SELECT state FROM uploads WHERE id=?", [id], |row| row.get(0))?;
        if state == "retired" { return Err(invalid("Attachment was removed before publication").into()); }
        let receipt_sha: String = tx.query_row("SELECT sha FROM uploads WHERE id=?", [id], |row| row.get(0))?;
        tx.execute("INSERT OR IGNORE INTO uses VALUES(?,?,?)", rusqlite::params![request_id,id,receipt_sha])?;
        tx.execute("UPDATE uploads SET state='publishing' WHERE id=? AND state='staged'", [id])?;
        // Durable publication intent/pin precedes the filesystem side effect.
        // A partial copy or process loss can only retry this same receipt, and
        // cannot be mistaken for a removable, never-sent upload.
        tx.commit()?;
        let inputs = directory(&self.chat, "owner-inputs")?;
        let attachments = directory(&inputs, "attachments")?;
        let destination = directory(&attachments, id)?;
        match destination.open_read(&receipt.name) {
            Ok(_) => verify_file(&destination, &receipt.name, &receipt)?,
            Err(error) => {
                if destination.path().join(&receipt.name).try_exists()? { return Err(error.into()); }
                let temporary = format!("publish-{}.pending", uuid::Uuid::new_v4());
                let result = (|| -> Result<()> {
                    let (mut source, _) = self.blobs.open_read(&receipt.sha256.to_string())?;
                    let mut output = destination.create_private_child(&temporary, false)?;
                    io::copy(&mut source, &mut output)?; output.sync_all()?; drop(output);
                    verify_file(&destination, &temporary, &receipt)?;
                    if let Err(error) = destination.rename_child_no_replace(&temporary, &receipt.name) {
                        if destination.open_read(&receipt.name).is_err() { return Err(error.into()); }
                        verify_file(&destination, &receipt.name, &receipt)?;
                    }
                    destination.sync()?; Ok(())
                })();
                if destination.open_read(&temporary).is_ok() { let _ = destination.remove_child(&temporary); }
                result?;
            }
        }
        self.db.execute("UPDATE uploads SET state='published' WHERE id=? AND state='publishing'", [id])?;
        Ok(receipt)
    }

    /// A queue claim may use only complete, exact publication for that request.
    /// This is a read/verification, never an implicit repair or new publication.
    pub fn published_for(&self, request_id: &str, ids: &[String]) -> Result<Vec<UploadReceipt>> {
        canonical_id(request_id)?;
        if ids.len()>MAX_CHAT_FILES { return Err(invalid("Too many chat attachments").into()); }
        let mut receipts = Vec::with_capacity(ids.len());
        for id in ids {
            let receipt = self.receipt(id)?;
            let bound: bool = self.db.query_row("SELECT EXISTS(SELECT 1 FROM uses u JOIN uploads a ON a.id=u.id WHERE u.request=? AND u.id=? AND u.receipt_sha=a.sha AND a.state='published')", rusqlite::params![request_id,id], |row| row.get(0))?;
            if !bound { return Err(invalid("Attachment publication is not ready for this request").into()); }
            let destination = self.chat.open_directory(&format!("owner-inputs/attachments/{id}"))?;
            verify_file(&destination, &receipt.name, &receipt)?;
            receipts.push(receipt);
        }
        Ok(receipts)
    }

    pub fn discard(&mut self, id: &str) -> Result<()> {
        canonical_id(id)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let used: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM uses WHERE id=?)", [id], |row| row.get(0))?;
        if used { return Err(invalid("Sent attachments stay with their chat").into()); }
        // Retain a tombstone even if cancellation wins before upload commit.
        // Payload collection is separate; no shared or published blob is deleted.
        tx.execute("INSERT INTO uploads VALUES(?,NULL,NULL,'retired') ON CONFLICT(id) DO UPDATE SET state='retired'", [id])?;
        tx.commit()?; Ok(())
    }
}

fn directory(parent: &Root, name: &str) -> Result<Root> {
    let path = parent.path().join(name);
    match private_fs::create_directory(&path) { Ok(()) => (), Err(error) if error.kind()==io::ErrorKind::AlreadyExists => (), Err(error) => return Err(error.into()) }
    let directory = parent.open_directory(name)?;
    if !private_fs::is_owner_private(directory.path())? { return Err(invalid("Attachment directory is not owner-private").into()); }
    Ok(directory)
}
fn canonical_id(id: &str) -> Result<()> {
    if !uuid::Uuid::parse_str(id).is_ok_and(|value| value.to_string()==id) { return Err(invalid("Use the original canonical attachment/request ID").into()); }
    Ok(())
}
fn file_name(name: &str) -> Result<()> {
    let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len()==4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    if name.is_empty() || name.len()>240 || name=="." || name==".." || name.ends_with(['.', ' '])
        || name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')) || reserved {
        return Err(invalid("Choose a valid portable attachment file name").into());
    }
    Ok(())
}
fn verify_file(root: &Root, name: &str, receipt: &UploadReceipt) -> Result<()> {
    open_verified_file(root, name, receipt).map(|_| ())
}
fn open_verified_file(root: &Root, name: &str, receipt: &UploadReceipt) -> Result<File> {
    let (mut file, before) = root.open_read(name)?;
    if before.links!=1 || before.size<0 || before.size as u64!=receipt.size { return Err(invalid("Attachment payload identity mismatch").into()); }
    let mut digest = Sha256::new(); let mut buffer = [0_u8; 65536];
    loop { let n=file.read(&mut buffer)?; if n==0 { break; } digest.update(&buffer[..n]); }
    if Sha256Digest::from_bytes(digest.finalize().into())!=receipt.sha256 || file_state(&file)?!=before { return Err(invalid("Attachment payload changed").into()); }
    file.rewind()?;
    Ok(file)
}
