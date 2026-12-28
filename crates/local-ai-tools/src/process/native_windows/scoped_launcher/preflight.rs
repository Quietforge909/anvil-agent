//! One operation's verified resources, anchored to its private native intent.
//! This is not a persistent model/runtime cache or model-supplied evidence.
use super::*;
use local_ai_host::{filesystem::{Root,file_state},private_fs};
use std::{io::Read,path::PathBuf,time::Instant};

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reference {
    pub path:PathBuf,
    pub sha256:Sha256Digest,
}
pub(super) struct VerifiedInvocation {
    seed:LauncherSeed,
    invocation:ScopedInvocation,
    elapsed_ms:u64,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version:u16,
    intent_sha256:Sha256Digest,
    seed_sha256:Sha256Digest,
    invocation_sha256:Sha256Digest,
    scope_sha256:Sha256Digest,
    request_sha256:Sha256Digest,
    resource_verification_elapsed_ms:u64,
}
fn digest(value:&impl Serialize)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))}
fn fail()->io::Error{io::Error::other("Native scoped preflight differs from its exact private invocation intent")}
fn seed(launcher:&NativeScopedWindowsLauncher)->LauncherSeed{LauncherSeed{profile:launcher.profile.clone(),authority:launcher.authority.clone(),service:launcher.service.clone(),evidence_root:launcher.evidence.root().into()}}
fn private_read<T:serde::de::DeserializeOwned>(root:&Root,name:&str)->io::Result<(T,Sha256Digest)> {
    if !private_fs::is_owner_private(root.path())? || !private_fs::is_owner_private(&root.path().join(name))? {return Err(fail())}
    let(mut file,before)=root.open_read(name).map_err(|_|fail())?;
    if before.links!=1 || before.size<1 || before.size>8*1024*1024{return Err(fail())}
    let mut bytes=vec![];Read::by_ref(&mut file).take(8*1024*1024+1).read_to_end(&mut bytes)?;
    if bytes.len()>8*1024*1024 || file_state(&file)?!=before{return Err(fail())}
    Ok((serde_json::from_slice(&bytes)?,Sha256Digest::hash(&bytes)))
}
fn root_for(seed:&LauncherSeed,invocation:&ScopedInvocation)->PathBuf {
    seed.profile.state_root.join("scoped-programs").join(invocation.invocation_sha256().to_string())
}
pub(super) fn verify(launcher:&NativeScopedWindowsLauncher,invocation:&ScopedInvocation)->io::Result<VerifiedInvocation>{
    let begin=Instant::now();
    launcher.verify_invocation(invocation)?;
    Ok(VerifiedInvocation{seed:seed(launcher),invocation:invocation.clone(),elapsed_ms:u64::try_from(begin.elapsed().as_millis()).unwrap_or(u64::MAX)})
}
pub(super) fn retain(root:&Root,verified:&VerifiedInvocation)->io::Result<Reference>{
    let expected=root_for(&verified.seed,&verified.invocation);
    if root.path()!=expected.canonicalize()? {return Err(fail())}
    let(intent,intent_sha)=private_read::<Value>(root,"intent.json")?;
    if intent["version"]!=1 || intent["launcher"]!=json!(verified.seed) || intent["invocation"]!=json!(verified.invocation)
        || intent["container_id"]!=verified.invocation.container_id().replace('-',"") {return Err(fail())}
    let receipt=Receipt{version:1,intent_sha256:intent_sha,seed_sha256:digest(&verified.seed)?,invocation_sha256:verified.invocation.invocation_sha256(),scope_sha256:verified.invocation.scope_sha256(),request_sha256:verified.invocation.request.request_evidence_sha256,resource_verification_elapsed_ms:verified.elapsed_ms};
    super::super::write(root,"preflight.json",&receipt,false).map_err(|e|io::Error::other(e.to_string()))?;
    let(_,sha)=private_read::<Receipt>(root,"preflight.json")?;
    Ok(Reference{path:root.path().join("preflight.json"),sha256:sha})
}
pub(in crate::process::native_windows) fn verify_reference(launcher:&NativeScopedWindowsLauncher,invocation:&ScopedInvocation,reference:&Reference,launch:bool)->io::Result<()> {
    invocation.verify_identity().map_err(|_|fail())?;
    let seed=seed(launcher);
    let expected=root_for(&seed,invocation).canonicalize()?;
    if reference.path!=expected.join("preflight.json") || reference.path.file_name().is_none_or(|n|n!="preflight.json") {return Err(fail())}
    let root=Root::open(&expected).map_err(|_|fail())?;
    if root.path()!=expected {return Err(fail())}
    let(receipt,sha)=private_read::<Receipt>(&root,"preflight.json")?;
    let(intent,intent_sha)=private_read::<Value>(&root,"intent.json")?;
    if receipt.version!=1 || sha!=reference.sha256 || receipt.intent_sha256!=intent_sha
        || receipt.seed_sha256!=digest(&seed)? || receipt.invocation_sha256!=invocation.invocation_sha256()
        || receipt.scope_sha256!=invocation.scope_sha256() || receipt.request_sha256!=invocation.request.request_evidence_sha256
        || intent["version"]!=1 || intent["launcher"]!=json!(seed) || intent["invocation"]!=json!(invocation)
        || intent["container_id"]!=invocation.container_id().replace('-',"") {return Err(fail())}
    launcher.evidence.verify(invocation.request.request_evidence_sha256).map_err(|_|fail())?;
    if launch {let _pin=super::super::verify_executable(&invocation.request.program).map_err(|_|fail())?;}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::resources::tests::{harness,pdf_request};
    fn retain_fixture(launcher:&NativeScopedWindowsLauncher,invocation:&ScopedInvocation)->(Root,Reference){
        // The shared resource fixture performs real pinned-file/tree checks;
        // only the controller-intent component is synthetic, with no launch.
        let verified=verify(launcher,invocation).unwrap();
        let parent=launcher.profile.state_root.join("scoped-programs");
        std::fs::create_dir_all(&parent).unwrap();
        let path=parent.join(invocation.invocation_sha256().to_string());
        private_fs::create_directory(&path).unwrap();
        let root=Root::open(&path).unwrap();
        super::super::super::write(&root,"intent.json",&json!({"version":1,"launcher":seed(launcher),"invocation":invocation,"job_name":"Local\\LocalAI.Project.component-preflight","container_id":invocation.container_id().replace('-',"")}),false).unwrap();
        let reference=retain(&root,&verified).unwrap();
        (root,reference)
    }
    #[test]
    fn native_preflight_is_exact_invocation_bound_and_not_arbitrary_evidence(){
        let temporary=tempfile::tempdir().unwrap();
        let(launcher,profile,_guard)=harness(temporary.path());
        let request=pdf_request(&launcher,&profile);
        let invocation=ScopedInvocation::for_current_attempt(launcher.authority.clone(),request.clone()).unwrap();
        let(root,reference)=retain_fixture(&launcher,&invocation);
        verify_reference(&launcher,&invocation,&reference,true).unwrap();
        let mut changed=request.clone();changed.arguments[1]="different-encoding".into();
        let other=ScopedInvocation::for_current_attempt(launcher.authority.clone(),changed).unwrap();
        assert!(verify_reference(&launcher,&other,&reference,true).is_err());
        let mut changed=request.clone();changed.runtime_read_execute[0].sha256=Sha256Digest::hash(b"different resource");
        let other=ScopedInvocation::for_current_attempt(launcher.authority.clone(),changed).unwrap();
        assert!(verify_reference(&launcher,&other,&reference,true).is_err());
        let arbitrary=launcher.evidence.put_bytes(&std::fs::read(&reference.path).unwrap()).unwrap();
        let mut wrong=reference.clone();wrong.path=launcher.evidence.object_path(arbitrary.sha256);
        assert!(verify_reference(&launcher,&invocation,&wrong,true).is_err());
        let mut wrong=reference.clone();wrong.sha256=Sha256Digest::hash(b"different source pin");
        assert!(verify_reference(&launcher,&invocation,&wrong,true).is_err());
        let mut intent:Value=serde_json::from_slice(&std::fs::read(root.path().join("intent.json")).unwrap()).unwrap();
        intent["job_name"]=json!("changed native intent");
        std::fs::write(root.path().join("intent.json"),serde_json::to_vec(&intent).unwrap()).unwrap();
        assert!(verify_reference(&launcher,&invocation,&reference,true).is_err());
    }
    #[test]
    fn every_new_invocation_still_verifies_actual_resources(){
        let temporary=tempfile::tempdir().unwrap();
        let(launcher,profile,_guard)=harness(temporary.path());
        let invocation=ScopedInvocation::for_current_attempt(launcher.authority.clone(),pdf_request(&launcher,&profile)).unwrap();
        let(_root,reference)=retain_fixture(&launcher,&invocation);
        std::fs::write(&profile.parser.path,b"changed pinned program").unwrap();
        assert!(verify(&launcher,&invocation).is_err());
        assert!(verify_reference(&launcher,&invocation,&reference,true).is_err());
        // Cleanup authenticates retained authority even after an owned program
        // image disappears; it does not launch or admit a successor operation.
        verify_reference(&launcher,&invocation,&reference,false).unwrap();
    }
}
