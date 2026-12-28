//! Owner lifecycle cancellation from retained exact chat/request custody.
//! No new command, supervisor, shell, or model is started here.
use super::*;

pub fn cancel_chat_processes(state_root: &Path, chat: ConversationId, wait_ms: u64) -> Result<Value> {
    let chat_path = state_root.join(chat.to_string());
    if !chat_path.try_exists()? { return Ok(json!({"complete":true,"jobs":[],"errors":[]})); }
    let parent = Root::open(state_root)?;
    let owned = parent.open_directory(&chat.to_string())?;
    if !private_fs::is_owner_private(owned.path())? { return Err(WindowsProcessError::IdentityMismatch); }
    let mut jobs = Vec::new();
    let mut errors = Vec::new();
    // Signal all jobs before waiting for any one job to finish.
    for entry in fs::read_dir(owned.path())? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(attempt) = serde_json::from_value::<ActionAttemptId>(json!(name)) else { continue; };
        let item = (|| -> Result<_> {
            let directory = owned.open_directory(&name)?;
            let (record, _) = read::<RequestRecord>(&directory, REQUEST)?;
            if !attempt.is_v7() || record.version != 1 || record.attempt != attempt
                || record.profile.version != 1 || record.profile.chat_id != chat
                || record.profile.state_root != parent.path() {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            // Observation/cancellation needs the saved identity, not current
            // executables or even an existing project folder. Never launch.
            let manager = WindowsProcessManager {
                profile: record.profile, root: parent.open_directory(&chat.to_string())?, _workspace: None,
            };
            let observation = manager.cancel(attempt)?;
            Ok((attempt, manager, observation))
        })();
        match item {
            Ok(item) => jobs.push(item),
            Err(error) => errors.push(format!("{name}: {error}")),
        }
    }
    let deadline = Instant::now() + Duration::from_millis(wait_ms.min(60_000));
    loop {
        let mut pending = false;
        for (attempt, manager, observation) in &mut jobs {
            if observation.output.is_none() {
                match manager.observe(*attempt) {
                    Ok(current) => *observation = current,
                    Err(error) => { errors.push(format!("{attempt}: {error}")); continue; }
                }
                pending |= observation.output.is_none();
            }
        }
        if !pending || Instant::now() >= deadline { break; }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(json!({"complete":errors.is_empty() && jobs.iter().all(|(_,_,o)|o.output.is_some()),
        "jobs":jobs.into_iter().map(|(_,_,o)|json!({"action_attempt_id":o.action_attempt_id,
            "request_sha256":o.request_sha256,"state":o.state,"cancel_requested":o.cancel_requested,
            "result_present":o.output.is_some()})).collect::<Vec<_>>(),"errors":errors}))
}
