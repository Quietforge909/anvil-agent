//! Authenticated, read-only export through the existing desktop Files URL.
use super::{GeneratedFileDownload, OwnerApi};
use crate::native_chat_history::{NativeChatHistory, NativeChatHistoryError};
use local_ai_core::Sha256Digest;
use serde_json::{Value, json};

pub(in crate::service) fn transcript_address(route: &str) -> Option<&str> {
    let id = route
        .strip_prefix("/api/chat/")?
        .strip_suffix("/files/transcript")?;
    // Match registry identity syntax; the value selects metadata, never a path.
    (!id.is_empty()
        && id.len() <= 192
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)))
    .then_some(id)
}

impl OwnerApi {
    pub(in crate::service) fn transcript_download(
        &self,
        route: &str,
    ) -> Result<GeneratedFileDownload, (u16, Value)> {
        let id = transcript_address(route).ok_or((404, json!({"error":"Unknown transcript"})))?;
        // Listing removal is not data deletion. This owner-only export may read
        // a tombstoned chat before explicit permanent cleanup; it cannot resume it.
        let (chat, core) = {
            let registry=self.registry.lock().map_err(|_|(503,json!({"error":"Owner registry unavailable"})))?;
            let chat=registry.chat(id).map_err(|_|(404,json!({"error":"Chat unavailable"})))?;
            if chat.host_id!=self.host_id {return Err((404,json!({"error":"Chat unavailable on this desktop"})));}
            let core=registry.chat_core_root(id).map_err(|_|(409,json!({"error":"Saved chat custody is unavailable"})))?;
            (chat,core)
        };
        let binding = chat.core_binding.as_ref().ok_or((
            409,
            json!({"error":"This chat has no verified retained transcript yet"}),
        ))?;
        let evidence =
            local_ai_store::EvidenceStore::open_existing(core.join("evidence"), 64 * 1024 * 1024)
                .map_err(|_| {
                (
                    409,
                    json!({"error":"Retained transcript evidence could not be verified"}),
                )
            })?;
        let history = NativeChatHistory::open(&core, binding, &evidence).map_err(|_| {
            (
                409,
                json!({"error":"Retained transcript binding could not be verified"}),
            )
        })?;
        let bytes = history.transcript_markdown(&chat.name,64*1024*1024).map_err(|error| {
            if matches!(error,NativeChatHistoryError::TooLarge) {
                (413,json!({"error":"Transcript exceeds the bounded desktop export size; no partial transcript was returned"}))
            } else {
                (409,json!({"error":"Retained transcript could not be verified; its history was preserved"}))
            }
        })?;
        Ok(GeneratedFileDownload {
            sha256: Sha256Digest::hash(&bytes),
            bytes,
            name: "Chat.md".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transcript_route_accepts_only_exact_registry_identity() {
        let id = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            transcript_address(&format!("/api/chat/{id}/files/transcript")),
            Some(id.as_str())
        );
        assert_eq!(
            transcript_address("/api/chat/history-chat/files/transcript"),
            Some("history-chat")
        );
        for route in [
            format!("/api/chat/{id}/files/transcript?path=outside"),
            format!("/api/chat/../{id}/files/transcript"),
            "/api/chat//files/transcript".into(),
            "/api/chat/%2e%2e/files/transcript".into(),
        ] {
            assert!(transcript_address(&route).is_none());
        }
    }
}
