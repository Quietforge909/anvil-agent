//! Owner prompt FIFO. Dispatch uses the normal chat's idempotent message ID.
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Prompt {
    text: String,
    #[serde(default)]
    thinking_effort: Option<String>,
    #[serde(default)]
    attachments: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Item {
    id: String,
    chat_id: String,
    revision: i64,
    state: String,
    prompt: Prompt,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    List {
        chat_id: String,
    },
    Add {
        chat_id: String,
        id: String,
        prompt: Prompt,
    },
    Edit {
        chat_id: String,
        id: String,
        revision: i64,
        text: String,
    },
    Remove {
        chat_id: String,
        id: String,
        revision: i64,
    },
    Claim {
        chat_id: String,
    },
    Submitted {
        chat_id: String,
        id: String,
        revision: i64,
    },
    Clear {
        chat_id: String,
    },
    Forget {
        chat_id: String,
    },
}

fn identity(value: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(value)?;
    if parsed.to_string() != value {
        return Err("Use a canonical chat/message UUID".into());
    }
    Ok(())
}
fn validate(prompt: &Prompt) -> Result<()> {
    if prompt.text.trim().is_empty() || prompt.text.len() > 32000 {
        return Err("Enter a prompt up to 32,000 UTF-8 bytes".into());
    }
    if prompt
        .thinking_effort
        .as_deref()
        .is_some_and(|s| !matches!(s, "medium" | "high" | "xhigh" | "max"))
    {
        return Err("Invalid thinking effort".into());
    }
    if prompt.attachments.len() > 32 {
        return Err("Too many attachments".into());
    }
    let mut ids = std::collections::HashSet::new();
    for id in &prompt.attachments {
        identity(id)?;
        if !ids.insert(id) {
            return Err("Duplicate attachment".into());
        }
    }
    Ok(())
}
fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    local_ai_host::private_fs::restrict(path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS prompts(seq INTEGER PRIMARY KEY AUTOINCREMENT,
          id TEXT UNIQUE NOT NULL,chat_id TEXT NOT NULL,revision INTEGER NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('queued','dispatching','submitted','cancelled')),
          payload TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS prompt_order ON prompts(chat_id,state,seq);",
    )?;
    Ok(db)
}
fn item(db: &Connection, chat: &str, id: &str) -> Result<Option<Item>> {
    let row = db
        .query_row(
            "SELECT revision,state,payload FROM prompts WHERE chat_id=? AND id=?",
            params![chat, id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(revision, state, payload)| {
        Ok(Item {
            id: id.into(),
            chat_id: chat.into(),
            revision,
            state,
            prompt: serde_json::from_str(&payload)?,
        })
    })
    .transpose()
}
fn list(db: &Connection, chat: &str) -> Result<Vec<Item>> {
    let mut query = db.prepare(
        "SELECT id FROM prompts WHERE chat_id=? AND state IN ('queued','dispatching') ORDER BY seq",
    )?;
    let ids = query
        .query_map([chat], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ids.iter()
        .map(|id| item(db, chat, id)?.ok_or_else(|| "Queue entry vanished".into()))
        .collect()
}
fn operate(db: &mut Connection, request: Request) -> Result<Value> {
    let chat = match &request {
        Request::List { chat_id }
        | Request::Add { chat_id, .. }
        | Request::Edit { chat_id, .. }
        | Request::Remove { chat_id, .. }
        | Request::Claim { chat_id }
        | Request::Submitted { chat_id, .. }
        | Request::Clear { chat_id }
        | Request::Forget { chat_id } => chat_id.clone(),
    };
    identity(&chat)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut claimed = None;
    match request {
        Request::List { .. } => {}
        Request::Add { id, prompt, .. } => {
            identity(&id)?;
            validate(&prompt)?;
            if let Some(old) = item(&tx, &chat, &id)? {
                if old.prompt != prompt {
                    return Err("Request ID already belongs to a different queued prompt".into());
                }
            } else {
                let count:i64=tx.query_row("SELECT COUNT(*) FROM prompts WHERE chat_id=? AND state IN ('queued','dispatching')",[&chat],|r|r.get(0))?;
                if count >= 64 {
                    return Err("This chat already has 64 queued prompts".into());
                }
                tx.execute("INSERT INTO prompts(id,chat_id,revision,state,payload) VALUES(?,?,1,'queued',?)",params![id,chat,serde_json::to_string(&prompt)?])?;
            }
        }
        Request::Edit {
            id, revision, text, ..
        } => {
            identity(&id)?;
            let mut old = item(&tx, &chat, &id)?.ok_or("Queue entry not found")?;
            if old.state != "queued" || old.revision != revision {
                return Err("Prompt already started or changed. Refresh the queue.".into());
            }
            old.prompt.text = text;
            validate(&old.prompt)?;
            tx.execute(
                "UPDATE prompts SET payload=?,revision=revision+1 WHERE chat_id=? AND id=?",
                params![serde_json::to_string(&old.prompt)?, chat, id],
            )?;
        }
        Request::Remove { id, revision, .. } => {
            identity(&id)?;
            if tx.execute("UPDATE prompts SET state='cancelled',revision=revision+1 WHERE chat_id=? AND id=? AND revision=? AND state='queued'",params![chat,id,revision])?!=1 {
                return Err("Prompt already started or changed. Refresh the queue.".into());
            }
        }
        Request::Claim { .. } => {
            if let Some(head) = list(&tx, &chat)?.first() {
                if head.state == "queued" {
                    tx.execute(
                        "UPDATE prompts SET state='dispatching' WHERE id=? AND state='queued'",
                        [&head.id],
                    )?;
                }
                claimed = item(&tx, &chat, &head.id)?;
            }
        }
        Request::Submitted { id, revision, .. } => {
            identity(&id)?;
            if tx.execute("UPDATE prompts SET state='submitted' WHERE chat_id=? AND id=? AND revision=? AND state='dispatching'",params![chat,id,revision])?!=1 {
                let old=item(&tx,&chat,&id)?.ok_or("Queue entry not found")?;
                if old.state!="submitted" || old.revision!=revision {return Err("Queue dispatch identity changed".into());}
            }
        }
        Request::Clear { .. } => {
            tx.execute("UPDATE prompts SET state='cancelled',revision=revision+1 WHERE chat_id=? AND state='queued'",[&chat])?;
        }
        Request::Forget { .. } => {
            tx.execute("DELETE FROM prompts WHERE chat_id=?", [&chat])?;
        }
    }
    let pending = list(&tx, &chat)?;
    tx.commit()?;
    Ok(json!({"items":pending,"claimed":claimed}))
}
/// Apply one bounded owner-queue request in process. Desktop IPC authenticates
/// the owner before this boundary; queued items retain their original IDs.
pub fn execute(path: &Path, input: &[u8]) -> Result<Value> {
    if input.len() > 65_536 {
        return Err("Queue request too large".into());
    }
    let request: Request = serde_json::from_slice(input)?;
    operate(&mut open(path)?, request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_request_boundary_preserves_fifo_and_rejects_before_creating_state() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("queue.db");
        for bad in [b"{\"action\":\"unknown\"}".to_vec(), vec![b' '; 65_537]] {
            assert!(execute(&path, &bad).is_err());
            assert!(!path.exists());
        }
        let chat = id();
        let entry = id();
        let saved = json!({"action":"add","chat_id":chat,"id":entry,"prompt":{
            "text":"Native queued prompt", "thinking_effort":"high", "attachments":[]}});
        execute(&path, &serde_json::to_vec(&saved).unwrap()).unwrap();
        let listed = execute(&path, &serde_json::to_vec(&json!({"action":"list","chat_id":chat})).unwrap()).unwrap();
        assert!(listed.to_string().contains("Native queued prompt"));
        assert!(local_ai_host::private_fs::is_private(&path).unwrap());
        execute(&path, &serde_json::to_vec(&saved).unwrap()).unwrap();
        let db = open(&path).unwrap();
        assert_eq!(list(&db, &chat).unwrap().len(), 1);
    }
    fn id() -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        uuid::Uuid::from_u128(u128::from(
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ))
        .to_string()
    }
    fn prompt(text: &str) -> Prompt {
        Prompt {
            text: text.into(),
            thinking_effort: Some("high".into()),
            attachments: vec![],
        }
    }
    #[test]
    #[allow(clippy::too_many_lines)] // One retained FIFO/edit/restart sequence.
    fn fifo_edit_remove_claim_and_restart_preserve_exact_dispatch() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("queue.db");
        let mut db = open(&path).unwrap();
        let chat = id();
        let a = id();
        let b = id();
        let c = id();
        for (id, text) in [(&a, "one"), (&b, "two"), (&c, "three")] {
            operate(
                &mut db,
                Request::Add {
                    chat_id: chat.clone(),
                    id: id.clone(),
                    prompt: prompt(text),
                },
            )
            .unwrap();
        }
        operate(
            &mut db,
            Request::Edit {
                chat_id: chat.clone(),
                id: b.clone(),
                revision: 1,
                text: "edited".into(),
            },
        )
        .unwrap();
        assert!(operate(
            &mut db,
            Request::Edit {
                chat_id: chat.clone(),
                id: b.clone(),
                revision: 1,
                text: "stale".into()
            }
        )
        .is_err());
        operate(
            &mut db,
            Request::Remove {
                chat_id: chat.clone(),
                id: c.clone(),
                revision: 1,
            },
        )
        .unwrap();
        let first = operate(
            &mut db,
            Request::Claim {
                chat_id: chat.clone(),
            },
        )
        .unwrap();
        assert_eq!(first["claimed"]["id"], a);
        assert!(operate(
            &mut db,
            Request::Remove {
                chat_id: chat.clone(),
                id: a.clone(),
                revision: 1
            }
        )
        .is_err());
        drop(db);
        let mut db = open(&path).unwrap();
        assert_eq!(
            operate(
                &mut db,
                Request::Claim {
                    chat_id: chat.clone()
                }
            )
            .unwrap()["claimed"],
            first["claimed"]
        );
        for _ in 0..2 {
            operate(
                &mut db,
                Request::Submitted {
                    chat_id: chat.clone(),
                    id: a.clone(),
                    revision: 1,
                },
            )
            .unwrap();
        }
        let next = operate(
            &mut db,
            Request::Claim {
                chat_id: chat.clone(),
            },
        )
        .unwrap();
        assert_eq!(next["claimed"]["id"], b);
        assert_eq!(next["claimed"]["prompt"]["text"], "edited");
        let other = id();
        assert_eq!(
            operate(&mut db, Request::List { chat_id: other }).unwrap()["items"],
            json!([])
        );
    }
    #[test]
    fn duplicate_requests_do_not_requeue_and_claimed_entries_survive_clear() {
        let temp = tempfile::tempdir().unwrap();
        let mut db = open(&temp.path().join("q.db")).unwrap();
        let chat = id();
        let entry = id();
        for _ in 0..2 {
            operate(
                &mut db,
                Request::Add {
                    chat_id: chat.clone(),
                    id: entry.clone(),
                    prompt: prompt("same"),
                },
            )
            .unwrap();
        }
        assert_eq!(list(&db, &chat).unwrap().len(), 1);
        assert!(operate(
            &mut db,
            Request::Add {
                chat_id: chat.clone(),
                id: entry.clone(),
                prompt: prompt("different")
            }
        )
        .is_err());
        operate(
            &mut db,
            Request::Claim {
                chat_id: chat.clone(),
            },
        )
        .unwrap();
        operate(
            &mut db,
            Request::Clear {
                chat_id: chat.clone(),
            },
        )
        .unwrap();
        assert_eq!(list(&db, &chat).unwrap().len(), 1);
        operate(
            &mut db,
            Request::Submitted {
                chat_id: chat.clone(),
                id: entry.clone(),
                revision: 1,
            },
        )
        .unwrap();
        operate(
            &mut db,
            Request::Add {
                chat_id: chat.clone(),
                id: entry.clone(),
                prompt: prompt("same"),
            },
        )
        .unwrap();
        assert!(list(&db, &chat).unwrap().is_empty());
    }
}
