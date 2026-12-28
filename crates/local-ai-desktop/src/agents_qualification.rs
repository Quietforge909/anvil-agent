//! Job-owned trials share the ordinary lease table without enabling a slot or
//! manufacturing its verification proof. Only the exact retained permit may
//! reacquire, inspect or release its reservation.
use super::*;
use local_ai_core::Sha256Digest;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QualificationReservation {
    pub agent_id:String,
    pub chat_id:String,
    pub config_hash:Sha256Digest,
    pub permit_sha256:Sha256Digest,
}
impl QualificationReservation {
    /// Cancellation-only metadata cleanup, after exact worker/resource shutdown.
    /// Never release an ordinary or another permit's current reservation.
    pub(crate) fn finalize_cancelled(&self,root:&Path)->Result<(),String> {
        valid(self)?;
        inspect_readonly(root)?.ok_or("Cancelled qualification registry is absent")?;
        let mut db=open(&root.to_owned())?;
        let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
        let held:Option<(String,String)>=tx.query_row("SELECT chat_id,permit_sha256 FROM qualification_leases WHERE agent_id=?",[&self.agent_id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|e|e.to_string())?;
        let ordinary:Option<String>=tx.query_row("SELECT chat_id FROM leases WHERE agent_id=?",[&self.agent_id],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        let record=serde_json::to_string(self).map_err(|e|e.to_string())?;
        if held.is_none()&&ordinary.is_none(){
            let done:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE action IN('qualification_release','qualification_cancel_absent') AND record=?)",[&record],|r|r.get(0)).map_err(|e|e.to_string())?;
            if !done {tx.execute("INSERT INTO events(action,record) VALUES('qualification_cancel_absent',?)",[&record]).map_err(|e|e.to_string())?;}
            return tx.commit().map_err(|e|e.to_string());
        }
        let exact=(self.chat_id.clone(),self.permit_sha256.to_string());
        if held.as_ref()!=Some(&exact) {
            // A completed exact release is durable even if a successor already
            // acquired this slot before our finalization receipt was written.
            let released:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE action IN('qualification_release','qualification_cancel_absent') AND record=?)",[&record],|r|r.get(0)).map_err(|e|e.to_string())?;
            if released&&ordinary.as_deref()!=Some(self.chat_id.as_str()){return tx.commit().map_err(|e|e.to_string());}
            return Err("Cancelled qualification no longer owns this reservation; current leases were preserved".into());
        }
        check(&tx,self)?;
        tx.execute("DELETE FROM qualification_leases WHERE agent_id=? AND chat_id=? AND permit_sha256=?",params![self.agent_id,self.chat_id,self.permit_sha256.to_string()]).map_err(|e|e.to_string())?;
        tx.execute("DELETE FROM leases WHERE agent_id=? AND chat_id=?",params![self.agent_id,self.chat_id]).map_err(|e|e.to_string())?;
        tx.execute("INSERT INTO events(action,record) VALUES('qualification_release',?)",[serde_json::to_string(self).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e|e.to_string())
    }
}
fn valid(reservation:&QualificationReservation)->Result<(),String> {
    if !uuid::Uuid::parse_str(&reservation.chat_id).is_ok_and(|id|id.get_version_num()==4 && id.to_string()==reservation.chat_id)
        || [reservation.config_hash,reservation.permit_sha256].contains(&Sha256Digest::from_bytes([0;32])) {
        return Err("Qualification requires an exact retained chat, configuration and permit".into());
    }
    Ok(())
}
pub(super) fn reject_owner_edit(db:&Connection,id:&str)->Result<(),String> {
    let held:i64=db.query_row("SELECT count(*) FROM qualification_leases WHERE agent_id=?",[id],|row|row.get(0)).map_err(|e|e.to_string())?;
    if held!=0 {return Err("This slot has a retained qualification reservation; settle or cancel its job before changing it".into());}
    Ok(())
}
fn check(db:&Connection,reservation:&QualificationReservation)->Result<(),String> {
    valid(reservation)?;
    let agent=selection(db,std::slice::from_ref(&reservation.agent_id))?.remove(0);
    if agent.hash()!=reservation.config_hash.to_string(){return Err("Qualification configuration changed".into());}
    let held:Option<(String,String)>=db.query_row("SELECT chat_id,permit_sha256 FROM qualification_leases WHERE agent_id=?",[&reservation.agent_id],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(|e|e.to_string())?;
    if held.as_ref()!=Some(&(reservation.chat_id.clone(),reservation.permit_sha256.to_string())) {return Err("Qualification reservation belongs to another permit or is absent".into());}
    let lease:Option<String>=db.query_row("SELECT chat_id FROM leases WHERE agent_id=?",[&reservation.agent_id],|row|row.get(0)).optional().map_err(|e|e.to_string())?;
    if lease.as_deref()!=Some(&reservation.chat_id){return Err("Qualification lease changed; reconcile before continuing".into());}
    Ok(())
}
use rusqlite::OptionalExtension;
pub(crate) fn qualification_acquire(root:&Path,reservation:&QualificationReservation)->Result<(),String> {
    valid(reservation)?;
    let mut db=open(&root.to_owned())?;let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    let agent=selection(&tx,std::slice::from_ref(&reservation.agent_id))?.remove(0);
    if agent.hash()!=reservation.config_hash.to_string(){return Err("Qualification configuration changed before admission".into());}
    let old:Option<(String,String)>=tx.query_row("SELECT chat_id,permit_sha256 FROM qualification_leases WHERE agent_id=?",[&reservation.agent_id],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(|e|e.to_string())?;
    if old.is_some() {
        check(&tx,reservation)?;
    } else {
        let occupied:i64=tx.query_row("SELECT count(*) FROM leases WHERE agent_id=?",[&reservation.agent_id],|row|row.get(0)).map_err(|e|e.to_string())?;
        if occupied!=0 {return Err("This slot is already reserved by an ordinary or unreconciled worker".into());}
        tx.execute("INSERT INTO qualification_leases VALUES(?,?,?)",params![reservation.agent_id,reservation.chat_id,reservation.permit_sha256.to_string()]).map_err(|e|e.to_string())?;
        tx.execute("INSERT INTO leases VALUES(?,?)",params![reservation.agent_id,reservation.chat_id]).map_err(|e|e.to_string())?;
        tx.execute("INSERT INTO events(action,record) VALUES('qualification_lease',?)",[serde_json::to_string(reservation).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
    }
    tx.commit().map_err(|e|e.to_string())
}
pub(crate) fn qualification_check(root:&Path,reservation:&QualificationReservation)->Result<(),String> {
    // Inspect performs the existing strict read-only custody/snapshot checks.
    inspect_readonly(root)?.ok_or("Qualification registry is absent")?;
    let uri=readonly_uri(&root.join("agents.db"),!root.join("agents.db-wal").try_exists().map_err(|e|e.to_string())?)?;
    let db=Connection::open_with_flags(uri,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_URI).map_err(|e|e.to_string())?;
    check(&db,reservation)
}
pub(crate) fn qualification_release(root:&Path,reservation:&QualificationReservation)->Result<(),String> {
    let mut db=open(&root.to_owned())?;let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    check(&tx,reservation)?;
    tx.execute("DELETE FROM qualification_leases WHERE agent_id=? AND chat_id=? AND permit_sha256=?",params![reservation.agent_id,reservation.chat_id,reservation.permit_sha256.to_string()]).map_err(|e|e.to_string())?;
    tx.execute("DELETE FROM leases WHERE agent_id=? AND chat_id=?",params![reservation.agent_id,reservation.chat_id]).map_err(|e|e.to_string())?;
    tx.execute("INSERT INTO events(action,record) VALUES('qualification_release',?)",[serde_json::to_string(reservation).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
    tx.commit().map_err(|e|e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_reservation_finalizer_is_exact_idempotent_and_preserves_successors() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("registry");
        let a=Agent{id:"D1".into(),connection_id:"fixture".into(),gpu:"0".into(),profile:"accepted".into(),context_tokens:65536,role:"worker".into(),temporary:false};
        execute(&root,&serde_json::to_vec(&json!({"action":"save","agent":a})).unwrap()).unwrap();
        let old=QualificationReservation{agent_id:a.id.clone(),chat_id:uuid::Uuid::new_v4().to_string(),config_hash:a.hash().parse().unwrap(),permit_sha256:Sha256Digest::hash(b"old cancelled owner permit")};
        qualification_acquire(&root,&old).unwrap();
        let before=inspect_readonly(&root).unwrap().unwrap();
        let mut foreign=old.clone();foreign.permit_sha256=Sha256Digest::hash(b"foreign");
        assert!(foreign.finalize_cancelled(&root).is_err());
        let mut wrong=old.clone();wrong.config_hash=Sha256Digest::hash(b"wrong configuration");
        assert!(wrong.finalize_cancelled(&root).is_err());
        assert_eq!(inspect_readonly(&root).unwrap().unwrap(),before);
        old.finalize_cancelled(&root).unwrap();
        let released=inspect_readonly(&root).unwrap().unwrap();
        assert!(released["agents"][0]["chat_id"].is_null());
        assert_eq!(released["agents"][0]["enabled"],false);assert_eq!(released["agents"][0]["verified"],false);
        old.finalize_cancelled(&root).unwrap();assert_eq!(inspect_readonly(&root).unwrap().unwrap(),released);
        let mut next=old.clone();next.chat_id=uuid::Uuid::new_v4().to_string();next.permit_sha256=Sha256Digest::hash(b"new owner permit");
        qualification_acquire(&root,&next).unwrap();let successor=inspect_readonly(&root).unwrap().unwrap();
        old.finalize_cancelled(&root).unwrap(); // crash after old release, before receipt
        assert_eq!(inspect_readonly(&root).unwrap().unwrap(),successor);qualification_check(&root,&next).unwrap();
        let mut never_owned=next.clone();never_owned.permit_sha256=Sha256Digest::hash(b"never held");
        assert!(never_owned.finalize_cancelled(&root).is_err());assert_eq!(inspect_readonly(&root).unwrap().unwrap(),successor);
    }
    #[test]
    fn cancelled_finalizer_does_not_delete_unpaired_ordinary_lease_or_create_missing_registry() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("registry");
        let a=Agent{id:"D1".into(),connection_id:"fixture".into(),gpu:"0".into(),profile:"accepted".into(),context_tokens:65536,role:"worker".into(),temporary:false};
        let old=QualificationReservation{agent_id:a.id.clone(),chat_id:uuid::Uuid::new_v4().to_string(),config_hash:a.hash().parse().unwrap(),permit_sha256:Sha256Digest::hash(b"old")};
        assert!(old.finalize_cancelled(&root).is_err());assert!(!root.exists());
        execute(&root,&serde_json::to_vec(&json!({"action":"save","agent":a})).unwrap()).unwrap();qualification_acquire(&root,&old).unwrap();
        // Isolated corruption fixture only, never a live/manual owner DB edit.
        let db=open(&root).unwrap();db.execute("DELETE FROM qualification_leases WHERE agent_id=?",[&old.agent_id]).unwrap();drop(db);
        let before=inspect_readonly(&root).unwrap().unwrap();
        assert!(old.finalize_cancelled(&root).is_err());assert_eq!(inspect_readonly(&root).unwrap().unwrap(),before);
    }
    #[test]
    fn cancelled_never_acquired_reservation_has_durable_absence_before_successor() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("registry");
        let a=Agent{id:"D1".into(),connection_id:"fixture".into(),gpu:"0".into(),profile:"accepted".into(),context_tokens:65536,role:"worker".into(),temporary:false};
        execute(&root,&serde_json::to_vec(&json!({"action":"save","agent":a})).unwrap()).unwrap();
        let old=QualificationReservation{agent_id:a.id.clone(),chat_id:uuid::Uuid::new_v4().to_string(),config_hash:a.hash().parse().unwrap(),permit_sha256:Sha256Digest::hash(b"cancelled before acquisition")};
        old.finalize_cancelled(&root).unwrap();old.finalize_cancelled(&root).unwrap();
        let db=open(&root).unwrap();assert_eq!(db.query_row("SELECT count(*) FROM events WHERE action='qualification_cancel_absent'",[],|r|r.get::<_,i64>(0)).unwrap(),1);assert_eq!(db.query_row("SELECT count(*) FROM events WHERE action='qualification_release'",[],|r|r.get::<_,i64>(0)).unwrap(),0);drop(db);
        let mut next=old.clone();next.chat_id=uuid::Uuid::new_v4().to_string();next.permit_sha256=Sha256Digest::hash(b"actual successor");qualification_acquire(&root,&next).unwrap();
        let before=inspect_readonly(&root).unwrap().unwrap();old.finalize_cancelled(&root).unwrap();
        assert_eq!(inspect_readonly(&root).unwrap().unwrap(),before);qualification_check(&root,&next).unwrap();
    }
    #[test]
    fn off_slot_trial_preserves_flags_and_fences_ordinary_and_stale_operations() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("registry");
        let a=Agent{id:"Q1".into(),connection_id:"pod".into(),gpu:"0".into(),profile:"accepted".into(),context_tokens:65536,role:"worker".into(),temporary:false};
        execute(&root,&serde_json::to_vec(&json!({"action":"save","agent":a})).unwrap()).unwrap();
        let r=QualificationReservation{agent_id:a.id.clone(),chat_id:uuid::Uuid::new_v4().to_string(),config_hash:a.hash().parse().unwrap(),permit_sha256:Sha256Digest::hash(b"retained-owner-job-permit")};
        qualification_acquire(&root,&r).unwrap();qualification_check(&root,&r).unwrap();qualification_acquire(&root,&r).unwrap();
        let view=inspect_readonly(&root).unwrap().unwrap();assert_eq!(view["agents"][0]["enabled"],false);assert_eq!(view["agents"][0]["verified"],false);
        for call in [json!({"action":"save","agent":a}),json!({"action":"remove","id":"Q1"}),json!({"action":"lease","id":"Q1","chat_id":r.chat_id}),json!({"action":"release","id":"Q1","chat_id":r.chat_id})] {assert!(execute(&root,&serde_json::to_vec(&call).unwrap()).is_err());}
        let mut foreign=r.clone();foreign.permit_sha256=Sha256Digest::hash(b"other-permit");assert!(qualification_release(&root,&foreign).is_err());
        qualification_check(&root,&r).unwrap();qualification_release(&root,&r).unwrap();
        let view=inspect_readonly(&root).unwrap().unwrap();assert!(view["agents"][0]["chat_id"].is_null());assert_eq!(view["agents"][0]["enabled"],false);assert_eq!(view["agents"][0]["verified"],false);
    }
}
