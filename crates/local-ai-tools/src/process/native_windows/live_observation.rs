//! Read-only view of already-owned process journals. Never constructs a manager,
//! launches, reconciles, cancels, creates directories or changes ACLs.
use super::*;
#[derive(Clone,Debug,Serialize)]
pub struct WindowsLiveProcessObservation {
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub observation_sha256: Sha256Digest,
    pub finished: bool,
    pub output: Value,
}
/// Exact profile comes from the executing native runtime, never a UI path.
/// None means a prepared attempt has not published its owned request/progress yet.
pub fn observe_live_process(
    profile: &WindowsProcessProfile,
    attempt: ActionAttemptId,
    expected_request_sha256: Option<Sha256Digest>,
    execution_workspace_root: Option<&Path>,
    draft_overlay_sha256: Option<Sha256Digest>,
) -> Result<Option<WindowsLiveProcessObservation>> {
    let parent=Root::open(&profile.state_root)?;
    let chat=parent.open_directory(&profile.chat_id.to_string())?;
    let root=match chat.open_directory(&attempt.to_string()) {
        Ok(v)=>v,
        Err(local_ai_host::filesystem::OpenError::Io(e)) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e.into()),
    };
    let Some((record,request_sha256))=read_retained_optional::<RequestRecord>(&root,REQUEST)? else{return Ok(None)};
    if record.version!=1 || record.attempt!=attempt || record.profile!=*profile
        || record.execution_workspace_root.as_deref()!=execution_workspace_root
        || record.draft_overlay_sha256!=draft_overlay_sha256
        || expected_request_sha256.is_some_and(|sha|sha!=request_sha256) {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    // launch.claim is the existing supervisor's exact-once request custody.
    let (mut claim,before)=match root.open_read("launch.claim") {
        Ok(v)=>v,
        Err(local_ai_host::filesystem::OpenError::Io(e)) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e.into()),
    };
    if !private_fs::is_owner_private(&root.path().join("launch.claim"))? {return Err(WindowsProcessError::IdentityMismatch)}
    let mut bytes=Vec::new();Read::by_ref(&mut claim).take(65).read_to_end(&mut bytes)?;
    if before!=local_ai_host::filesystem::file_state(&claim)? || bytes!=request_sha256.to_string().as_bytes() {return Err(WindowsProcessError::IdentityMismatch)}
    let result=read_retained_optional::<OutputRecord>(&root,RESULT)?;
    let finished=result.is_some();
    let value=match result {Some(v)=>Some(v),None=>read_retained_optional::<OutputRecord>(&root,PROGRESS)?};
    let Some((record,observation_sha256))=value else{return Ok(None)};
    if record.request_sha256!=request_sha256 || digest(&record.output)?!=record.output_sha256 {return Err(WindowsProcessError::IdentityMismatch)}
    if finished {
        match (record.finished_at_ms,record.completion_sha256) {
            (None,None)=>{},
            (Some(at),Some(sha)) if sha==completion_digest(request_sha256,record.output_sha256,at)?=>{},
            _=>return Err(WindowsProcessError::IdentityMismatch),
        }
    } else if record.finished_at_ms.is_some() || record.completion_sha256.is_some() {return Err(WindowsProcessError::IdentityMismatch)}
    verify_retained_streams(&profile.evidence_root,&record.output)?;
    Ok(Some(WindowsLiveProcessObservation {action_attempt_id:attempt,request_sha256,
        configuration_sha256:digest(profile)?,observation_sha256,finished,output:record.output}))
}
