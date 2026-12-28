//! Explicit owner launch continuations retained inside the existing activation job.
//! Claimed work is never replayed after restart without caller reconciliation.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOwnerStartIntent {
    pub chat_id: String,
    pub selection_sha256: Sha256Digest,
    pub agent_id: String,
    pub config_hash: Sha256Digest,
    /// The exact accepted prompt, or explicit Resume request identity.
    pub owner_request_id: String,
    #[serde(default)]
    pub stop_fence: Option<crate::native_chat_coordinator::NativeChatControlToken>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOwnerStartWaiter {
    pub intent: NativeOwnerStartIntent,
    pub state: NativeOwnerStartState,
    pub claim_token: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all="snake_case")]
pub enum NativeOwnerStartState { Pending, Claimed, Complete, Cancelled, NeedsReconciliation }
impl NativeAgentActivationService {
    pub fn defer_owner_start(&self, job_id: &str, intent: NativeOwnerStartIntent) -> io::Result<Value> {
        if [&intent.chat_id, &intent.agent_id, &intent.owner_request_id].iter().any(|s| s.is_empty() || s.len()>256 || s.chars().any(char::is_control)) {
            return Err(fail("Invalid exact owner launch identity"));
        }
        let selected = self.selected(&intent.agent_id)?;
        let (config, _) = self.proof(&selected, &intent.agent_id)?;
        if config != intent.config_hash { return Err(fail("Owner launch configuration changed")); }
        let _gate = self.gate.lock().map_err(|_| fail("Activation journal unavailable"))?;
        let mut job = self.load(job_id)?;
        self.check_retirement_fence(&job.service_id)?;
        self.check_selected_current(&selected)?;
        if job.agent_id != intent.agent_id || job.config_hash != config || job.descriptor_sha256 != selected.pin.sha256 || !matches!(job.phase, Phase::Complete) && job.phase.terminal() {
            return Err(fail("Owner launch does not match selected activation"));
        }
        if let Some(existing) = job.pending_owner_starts.iter().find(|w| w.intent.chat_id == intent.chat_id && w.intent.owner_request_id == intent.owner_request_id && w.intent.stop_fence == intent.stop_fence) {
            if existing.intent != intent { return Err(fail("Owner launch retry changed its retained identity")); }
            return Ok(json!({"retained":true,"waiter":existing}));
        }
        if let Some(existing) = job.pending_owner_starts.iter().find(|w| w.intent.chat_id == intent.chat_id && matches!(w.state, NativeOwnerStartState::Pending|NativeOwnerStartState::Claimed)) {
            if existing.intent.selection_sha256 != intent.selection_sha256 || existing.intent.agent_id != intent.agent_id || existing.intent.config_hash != intent.config_hash || existing.intent.stop_fence != intent.stop_fence {
                return Err(fail("Pending owner launch belongs to another exact saved binding"));
            }
            return Ok(json!({"retained":true,"waiter":existing,"coalesced":true}));
        }
        if job.pending_owner_starts.len() >= 128 { return Err(fail("Activation owner launch queue is full")); }
        job.pending_owner_starts.push(NativeOwnerStartWaiter {intent, state:NativeOwnerStartState::Pending, claim_token:None});
        job.revision += 1;
        self.save(&job, false)?;
        Ok(json!({"retained":true,"waiter":job.pending_owner_starts.last()}))
    }
    /// Pending launches are runnable only after their exact activation completes.
    /// A claimed entry is surfaced for independent reconciliation, never retried.
    pub fn owner_start_waiters(&self) -> io::Result<Value> {
        let _gate = self.gate.lock().map_err(|_| fail("Activation journal unavailable"))?;
        let entries: Vec<Value> = self.jobs()?.into_iter().flat_map(|job| {
            let ready = matches!(job.phase, Phase::Complete);
            job.pending_owner_starts.into_iter().filter(|w| matches!(w.state, NativeOwnerStartState::Pending|NativeOwnerStartState::Claimed|NativeOwnerStartState::NeedsReconciliation))
                .map(move |w| json!({"job_id":job.id,"ready":ready && w.state == NativeOwnerStartState::Pending,"needs_reconciliation":matches!(w.state,NativeOwnerStartState::Claimed|NativeOwnerStartState::NeedsReconciliation),"waiter":w}))
        }).collect();
        Ok(json!({"entries":entries}))
    }
    pub fn claim_owner_start(&self, job_id:&str, intent:&NativeOwnerStartIntent) -> io::Result<String> {
        let _gate = self.gate.lock().map_err(|_| fail("Activation journal unavailable"))?;
        let mut job = self.load(job_id)?;
        self.check_retirement_fence(&job.service_id)?;
        if !matches!(job.phase, Phase::Complete) { return Err(fail("Owner launch activation is not ready")); }
        let waiter = job.pending_owner_starts.iter_mut().find(|w| &w.intent == intent).ok_or_else(||fail("Exact owner launch not retained"))?;
        if waiter.state != NativeOwnerStartState::Pending { return Err(fail("Owner launch needs reconciliation or was cancelled; never replay a claimed launch")); }
        let token = uuid::Uuid::new_v4().to_string();
        waiter.state = NativeOwnerStartState::Claimed;
        waiter.claim_token = Some(token.clone());
        job.revision += 1;
        self.save(&job, false)?;
        Ok(token)
    }
    /// Caller must first reconcile actual worker/Core/queue evidence. This method
    /// only closes the claimed journal entry; it cannot authorize a replay.
    pub fn settle_owner_start(&self, job_id:&str, intent:&NativeOwnerStartIntent, token:&str) -> io::Result<()> {
        let _gate = self.gate.lock().map_err(|_| fail("Activation journal unavailable"))?;
        let mut job = self.load(job_id)?;
        let waiter = job.pending_owner_starts.iter_mut().find(|w| &w.intent == intent).ok_or_else(||fail("Exact owner launch not retained"))?;
        if waiter.claim_token.as_deref() != Some(token) || !matches!(waiter.state, NativeOwnerStartState::Claimed|NativeOwnerStartState::Complete) { return Err(fail("Owner launch claim is no longer current")); }
        waiter.state = NativeOwnerStartState::Complete;
        job.revision += 1;
        self.save(&job, false)
    }
    pub fn cancel_owner_starts(&self, chat_id:&str) -> io::Result<()> {
        self.cancel_owner_starts_matching(chat_id, |_|true)
    }
    pub fn cancel_owner_starts_before(&self,chat_id:&str,cutoff:&crate::native_chat_coordinator::NativeChatControlToken)->io::Result<()> {
        self.cancel_owner_starts_matching(chat_id,|intent|intent.stop_fence.as_ref().is_none_or(|fence|fence.precedes_stop(cutoff)))
    }
    pub fn cancel_owner_start(&self,intent:&NativeOwnerStartIntent)->io::Result<()> {
        self.cancel_owner_starts_matching(&intent.chat_id,|candidate|candidate==intent)
    }
    fn cancel_owner_starts_matching(&self,chat_id:&str,select:impl Fn(&NativeOwnerStartIntent)->bool)->io::Result<()> {
        let _gate = self.gate.lock().map_err(|_| fail("Activation journal unavailable"))?;
        for mut job in self.jobs()? {
            let mut changed = false;
            for waiter in &mut job.pending_owner_starts {
                if waiter.intent.chat_id == chat_id && select(&waiter.intent) && matches!(waiter.state, NativeOwnerStartState::Pending|NativeOwnerStartState::Claimed|NativeOwnerStartState::NeedsReconciliation) { waiter.state = NativeOwnerStartState::Cancelled; changed = true; }
            }
            if changed { job.revision += 1; self.save(&job, false)?; }
        }
        Ok(())
    }
    pub fn reconcile_owner_start_required(&self,job_id:&str,intent:&NativeOwnerStartIntent)->io::Result<()> {
        let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
        let mut job=self.load(job_id)?;
        let waiter=job.pending_owner_starts.iter_mut().find(|w|&w.intent==intent).ok_or_else(||fail("Exact owner launch unavailable"))?;
        if waiter.state==NativeOwnerStartState::Pending {waiter.state=NativeOwnerStartState::NeedsReconciliation;job.revision+=1;self.save(&job,false)?;}
        Ok(())
    }
}
