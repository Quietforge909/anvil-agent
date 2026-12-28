//! Native execution reservations. Model residency and mailbox ownership are
//! separate; only the coordinator may authorize settled reassignment.
use super::*;
use rusqlite::OptionalExtension;

pub(crate) fn native_lease_epoch(db: &Connection, id: &str) -> Result<u64, String> {
    let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='lease_epochs')",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if !exists {return Ok(0);}
    let value:Option<i64>=db.query_row("SELECT epoch FROM lease_epochs WHERE agent_id=?",[id],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
    u64::try_from(value.unwrap_or(0)).map_err(|_|"Invalid native lease epoch".into())
}
fn held(db:&Connection,id:&str)->Result<Option<String>,String>{
    db.query_row("SELECT chat_id FROM leases WHERE agent_id=?",[id],|r|r.get(0)).optional().map_err(|e|e.to_string())
}
fn checked_slot(db:&Connection,id:&str,config:&str)->Result<(),String>{
    qualification::reject_owner_edit(db,id)?;
    let row=agents(db)?.into_iter().find(|a|a.id==id).ok_or("Agent is absent")?;
    if row.hash()!=config{return Err("Native lease configuration changed".into());}
    if !enabled(db,id){return Err("Agent is off".into());}
    Ok(())
}
fn valid_chat(chat:&str)->Result<(),String>{
    if !uuid::Uuid::parse_str(chat).is_ok_and(|v|v.get_version_num()==4&&v.to_string()==chat){return Err("Invalid native lease chat".into());}Ok(())
}
fn store_epoch(db:&Connection,id:&str,epoch:u64)->Result<(),String>{
    let epoch=i64::try_from(epoch).map_err(|_|"Native lease epoch exhausted")?;
    db.execute("INSERT INTO lease_epochs(agent_id,epoch) VALUES(?,?) ON CONFLICT(agent_id) DO UPDATE SET epoch=excluded.epoch",params![id,epoch]).map_err(|e|e.to_string())?;Ok(())
}
pub(crate) fn next_legacy_lease_epoch(db:&Connection,id:&str,chat:&str)->Result<u64,String>{
    let epoch=native_lease_epoch(db,id)?;
    let next=if held(db,id)?.as_deref()==Some(chat){epoch}else{epoch.checked_add(1).ok_or("Native lease epoch exhausted")?};
    store_epoch(db,id,next)?;Ok(next)
}

/// Exact compare-and-swap admission, with the receipt allocated before commit.
pub(crate) fn acquire_native_lease(root:&Path,id:&str,chat:&str,config:&str,expected:u64,next:u64)->Result<(),String>{
    valid_chat(chat)?;let mut db=open(&root.to_path_buf())?;
    let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    checked_slot(&tx,id,config)?;
    if native_lease_epoch(&tx,id)?!=expected{return Err("Native lease epoch changed".into());}
    let prior=held(&tx,id)?;
    if prior.as_deref().is_some_and(|old|old!=chat){return Err("Native lease belongs to another chat".into());}
    let required=if prior.is_some(){expected}else{expected.checked_add(1).ok_or("Native lease epoch exhausted")?};
    if required!=next{return Err("Native lease receipt epoch changed".into());}
    store_epoch(&tx,id,next)?;
    tx.execute("INSERT OR REPLACE INTO leases(agent_id,chat_id) VALUES(?,?)",params![id,chat]).map_err(|e|e.to_string())?;
    tx.commit().map_err(|e|e.to_string())
}

/// No task, FIFO, mail, job, model service, profile or proof is modified here.
pub(crate) fn reassign_native_lease(root:&Path,id:&str,old:&str,epoch:u64,new:&str,config:&str)->Result<u64,String>{
    valid_chat(old)?;valid_chat(new)?;if old==new{return Err("Native reassignment requires distinct chats".into());}
    let next=epoch.checked_add(1).filter(|n|*n<=i64::MAX as u64).ok_or("Native lease epoch exhausted")?;
    let mut db=open(&root.to_path_buf())?;
    let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    checked_slot(&tx,id,config)?;
    if native_lease_epoch(&tx,id)?!=epoch||held(&tx,id)?.as_deref()!=Some(old){return Err("Native assignment changed; no reassignment committed".into());}
    let changed=tx.execute("UPDATE leases SET chat_id=? WHERE agent_id=? AND chat_id=?",params![new,id,old]).map_err(|e|e.to_string())?;
    if changed!=1{return Err("Native assignment changed".into());}
    store_epoch(&tx,id,next)?;
    let evidence=json!({"agent_id":id,"old_chat_id":old,"expected_epoch":epoch,"new_chat_id":new,"epoch":next,"config_hash":config});
    tx.execute("INSERT INTO events(action,record) VALUES('native_reassign',?)",[evidence.to_string()]).map_err(|e|e.to_string())?;
    tx.commit().map_err(|e|e.to_string())?;Ok(next)
}
pub(crate) fn release_native_lease(root:&Path,id:&str,chat:&str,epoch:u64)->Result<bool,String>{
    let mut db=open(&root.to_path_buf())?;
    let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    qualification::reject_owner_edit(&tx,id)?;
    let current=held(&tx,id)?;
    if current.is_none(){tx.commit().map_err(|e|e.to_string())?;return Ok(false);}
    if current.as_deref()!=Some(chat)||native_lease_epoch(&tx,id)?!=epoch{return Err("Native lease ownership or epoch changed; not released".into());}
    tx.execute("DELETE FROM leases WHERE agent_id=? AND chat_id=?",params![id,chat]).map_err(|e|e.to_string())?;
    tx.commit().map_err(|e|e.to_string())?;Ok(true)
}
