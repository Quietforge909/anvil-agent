//! Dormant source metadata only. These files never register a destination model.
use super::*;
use crate::native_chat_startup::{NativeChatModelSelection, NativeModelTakeoverPhase, NativeModelTakeoverReceipt};
use local_ai_host::filesystem::{Root, OpenError, file_state};

fn read(directory: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(directory) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    let root = Root::open(directory)?;
    if !private_fs::is_owner_private(root.path())? { return Err("Model provenance lost private custody".into()); }
    let (mut file, before) = match root.open_read(name) {
        Ok(value) => value,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if before.links != 1 || before.size < 0 || before.size > MAX_MANIFEST as i64
        || !private_fs::is_owner_private(&directory.join(name))? {
        return Err("Unsafe source model provenance".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST || file_state(&file)? != before {
        return Err("Source model provenance changed during snapshot".into());
    }
    Ok(Some(bytes))
}

fn append(staging: &Path, files: &mut Vec<PortableFile>, chat: &str, name: &str, bytes: &[u8]) -> Result<()> {
    if files.len() >= MAX_FILES { return Err("Selected bundle exceeds the file bound".into()); }
    let blob_id = uuid::Uuid::now_v7().to_string();
    let mut output = private_fs::create_file(&staging.join("payload").join(&blob_id), false)?;
    output.write_all(bytes)?;
    output.sync_all()?;
    files.push(PortableFile { blob_id, path: format!("chats/{chat}/device-selection-provenance/{name}"),
        bytes: bytes.len() as u64, sha256: Sha256Digest::hash(bytes) });
    Ok(())
}

pub(super) fn snapshot(platform: &Path, chat: &ChatRecord, staging: &Path, files: &mut Vec<PortableFile>) -> Result<()> {
    let id = uuid::Uuid::parse_str(&chat.id)?;
    if id.to_string() != chat.id { return Err("Invalid source chat identity".into()); }
    let Some(bytes) = read(&platform.join("native-model-selections"), &format!("chat-{}.json", chat.id))? else { return Ok(()); };
    let selection: NativeChatModelSelection = serde_json::from_slice(&bytes)?;
    selection.check(chat)?;
    let takeover = if let Some(request) = &selection.owner_request_id {
        let parsed = uuid::Uuid::parse_str(request)?;
        if parsed.to_string() != *request { return Err("Invalid source takeover identity".into()); }
        let raw = read(&platform.join("native-model-takeovers"), &format!("takeover-{request}.json"))?
            .ok_or("Current source selection has no committed takeover evidence")?;
        let receipt: NativeModelTakeoverReceipt = serde_json::from_slice(&raw)?;
        receipt.validate()?;
        if receipt.phase != NativeModelTakeoverPhase::Committed || receipt.request_id != *request
            || receipt.execution_host_id != chat.host_id || receipt.chat_id != chat.id
            || receipt.conversation_id != chat.conversation_id || receipt.after.identity()? != selection.identity()? {
            return Err("Source selection differs from its committed takeover evidence".into());
        }
        Some(raw)
    } else { None };
    append(staging, files, &chat.id, "selection.json", &bytes)?;
    if let Some(raw) = takeover { append(staging, files, &chat.id, "takeover.json", &raw)?; }
    Ok(())
}

#[cfg(test)]
#[path = "provenance/tests.rs"]
mod tests;
