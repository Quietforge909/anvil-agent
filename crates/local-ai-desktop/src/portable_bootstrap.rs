//! New-device template preparation. Does not import running agents, keys, chats or launch rights.
use crate::native_chat_startup::{NativeChatStartupManifest,NativeStartupScope,NativeStartupMemory,NativeStartupCommunication,NativeProjectScope};
use crate::native_worker_vault::NativeVaultSelection;
use local_ai_core::Sha256Digest;
use std::{io,path::Path};

/// Paths to tools/skills/vector providers must already be rebound by the installed
/// payload. Only fresh per-device state is created here; no inference is started.
pub fn prepare_template(mut template:NativeChatStartupManifest,platform:&Path,host:&str,workspace:&Path)->io::Result<NativeChatStartupManifest>{
    if !platform.is_absolute()||!workspace.is_absolute()||host.is_empty()||host.len()>128||host.chars().any(char::is_control){return Err(io::Error::other("Choose absolute new-device state/workspace and a host identity"));}
    let platform_buf=platform.canonicalize().unwrap_or_else(|_|platform.to_path_buf());
    let platform=platform_buf.as_path();
    let workspace_buf=workspace.canonicalize().unwrap_or_else(|_|workspace.to_path_buf());
    let workspace=workspace_buf.as_path();
    if template.scope!=NativeStartupScope::Production{return Err(io::Error::other("Portable installation retains the full Production tool platform"));}
    let capabilities=local_ai_tools::AgentWorkflowManager::supported_workbench_capabilities().collect::<std::collections::BTreeSet<_>>();
    for agent in &template.agents {
        if agent.approved_capabilities.iter().map(String::as_str).collect::<std::collections::BTreeSet<_>>()!=capabilities{return Err(io::Error::other("Portable template is missing supported platform tools"));}
    }
    template.setup_only=true;
    template.execution_host_id=host.into();template.platform_config.state.directory=platform.into();
    template.defaults.general_working_directory=workspace.into();template.defaults.connection_id="portable-setup".into();
    template.agent_services.clear();template.profile_catalog_sources.clear();
    let general=vec![NativeProjectScope{source_project_id:None,scope:"General".into()}];
    let identity=Sha256Digest::hash(format!("local-ai.portable-device.v1:{host}:{}",platform.display()).as_bytes());
    for agent in &mut template.agents {
        agent.launch_authority=None;agent.connection_id=Some("portable-setup".into());
        #[cfg(windows)]
        if let Some(vector)=&mut agent.resources.vector {
            if let Some(pin)=&vector.native_index {
                // During trusted installation the provider metadata has already
                // been rebound; its new pin is published after template preparation.
                if std::fs::metadata(&pin.path).is_ok_and(|m|m.len()<=1024*1024) {
                    let index:serde_json::Value=serde_json::from_slice(&std::fs::read(&pin.path)?)?;
                    if let Some(address)=index.get("address").and_then(serde_json::Value::as_str){
                        if let local_ai_tools::vector_connector::VectorEndpoint::LoopbackHttp{address:selected}=&mut vector.endpoint {
                            *selected=address.parse().map_err(|_|io::Error::other("Installed vector endpoint is invalid"))?;
                        }
                    }
                }
            }
        }

        agent.vault=NativeVaultSelection::OwnerPrivateFile{platform_identity_sha256:identity,path:platform.join("private").join("worker-master-key")};
        if let NativeStartupMemory::Selected{root,scopes,..}=&mut agent.resources.memory{*root=platform.join("memory");*scopes=general.clone();}
        if !matches!(agent.resources.communication,NativeStartupCommunication::Disabled){agent.resources.communication=NativeStartupCommunication::OwnerRouted{scopes:general.clone()};}
    }
    Ok(template)
}

/// Re-pin only installer-listed bounded JSON metadata. Never opens model payloads.
/// Iteration resolves the acyclic dependency graph (provider -> tools -> startup -> catalog).
pub fn refresh_document_pins(root:&Path,documents:&[std::path::PathBuf])->io::Result<()> {
 refresh_document_pins_with_origins(root,documents,&std::collections::BTreeMap::new())
}
pub fn refresh_document_pins_with_origins(root:&Path,documents:&[std::path::PathBuf],origins:&std::collections::BTreeMap<std::path::PathBuf,String>)->io::Result<()> {
 use serde_json::Value;
 use std::collections::BTreeMap;
 if documents.len()>4096{return Err(io::Error::other("Portable metadata inventory exceeds 4096 documents"));}
 let root=root.canonicalize()?;
 let mut values=BTreeMap::new();let mut aliases=BTreeMap::<String,String>::new();
 let mut lineage=BTreeMap::<String,std::path::PathBuf>::new();
 for relative in documents {
   if relative.is_absolute()||relative.components().any(|c|!matches!(c,std::path::Component::Normal(_))){return Err(io::Error::other("Portable document paths must stay inside the installed payload"));}
   let path=root.join(relative).canonicalize()?;
   if !path.starts_with(&root)||!path.extension().is_some_and(|e|e=="json")||std::fs::metadata(&path)?.len()>16*1024*1024{return Err(io::Error::other("Portable pins only read listed bounded JSON metadata"));}
   let bytes=std::fs::read(&path)?;let current=Sha256Digest::hash(&bytes).to_string();
   if let Some(origin)=origins.get(relative){lineage.insert(origin.clone(),path.clone());}
   lineage.insert(current.clone(),path.clone());
   values.insert(path,(current,serde_json::from_slice::<Value>(&bytes)?));
 }
 fn pin_key(path:&str)->String {
  let path=path.strip_prefix(r"\\?\").unwrap_or(path);
  let bytes=path.as_bytes();
  if bytes.len()>7 && path.starts_with("/mnt/") && bytes[5].is_ascii_alphabetic() && bytes[6]==b'/' {return format!("{}:\\{}",(bytes[5] as char).to_ascii_uppercase(),path[7..].replace('/',"\\"));}
  path.to_owned()
 }
 fn rewrite(value:&mut Value,pins:&BTreeMap<String,String>,aliases:&BTreeMap<String,String>){
   match value {
    Value::Array(rows)=>for row in rows {rewrite(row,pins,aliases)},
    Value::Object(object)=>{
      let mut protected=Vec::new();
      for (path_key,hash_key) in [("path","sha256"),("manifest_path","manifest_sha256")] {
       if let Some(path)=object.get(path_key).and_then(Value::as_str).map(str::to_owned) {
        if object.contains_key(hash_key) {
         if let Some(hash)=pins.get(&pin_key(&path)) {object.insert(hash_key.into(),Value::String(hash.clone()));}
         // An immutable evidence copy can have the same original hash as a
         // rewritten metadata file. Its own explicit path determines its pin.
         protected.push(hash_key);
        }
       }
      }
      for (key,value) in object.iter_mut(){if !protected.contains(&key.as_str()){rewrite(value,pins,aliases)}}
    },
    Value::String(text)=>if let Some(next)=aliases.get(text){*text=next.clone()},_=>{}
   }
 }
 // Built-in Windows executables stay on their new host. Re-pin only their
 // tiny executable references; no OS tree/model payload is scanned or copied.
 let mut system_pins=BTreeMap::new();
 fn system_references(value:&mut Value,windows:&Path,result:&mut BTreeMap<String,String>,aliases:&mut BTreeMap<String,String>)->io::Result<()>{
  match value {
   Value::Object(object)=>{
    let reference=object.get("path").and_then(Value::as_str).zip(object.get("sha256").and_then(Value::as_str)).map(|(p,h)|(p.to_owned(),h.to_owned()));
    if let Some((path,old))=reference {
      let file=Path::new(&path);
      if file.extension().is_some_and(|e|e.eq_ignore_ascii_case("exe")) {
       if let Ok(canonical)=file.canonicalize(){
        if canonical.starts_with(windows)&&std::fs::metadata(&canonical).is_ok_and(|m|m.len()<=32*1024*1024){
         let new=Sha256Digest::hash(&std::fs::read(&canonical)?).to_string();let text=canonical.to_string_lossy();
         result.insert(text.strip_prefix(r"\\?\").unwrap_or(&text).into(),new.clone());aliases.insert(old,new);
         object.insert("path".into(),Value::String(text.into_owned()));
        }
       }
      }
    }
    for child in object.values_mut(){system_references(child,windows,result,aliases)?}
   },Value::Array(rows)=>for row in rows{system_references(row,windows,result,aliases)?},_=>{}
  }Ok(())
 }
 if let Some(windows)=std::env::var_os("SystemRoot").and_then(|p|Path::new(&p).canonicalize().ok()){for(_,value)in values.values_mut(){system_references(value,&windows,&mut system_pins,&mut aliases)?;}}
 let system_aliases=aliases.clone();
 for _ in 0..documents.len()+2 {
   let mut pins=values.iter().map(|(path,(_,value))|Ok((path.to_string_lossy().strip_prefix(r"\\?\").unwrap_or(&path.to_string_lossy()).to_owned(),Sha256Digest::hash(&serde_json::to_vec_pretty(value)?).to_string()))).collect::<io::Result<BTreeMap<_,_>>>()?;
   // Canonical serialization itself can change a document's first hash
   // before any child pin is rewritten. Keep that intermediate identity too.
   for (path,(_,value)) in &values {lineage.insert(Sha256Digest::hash(&serde_json::to_vec_pretty(value)?).to_string(),path.clone());}
   pins.extend(system_pins.clone());
   aliases=system_aliases.clone();
   for(old,path)in &lineage {if let Some(new)=pins.get(path.to_string_lossy().strip_prefix(r"\\?\").unwrap_or(&path.to_string_lossy())) {aliases.insert(old.clone(),new.clone());}}
   let mut changed=false;
   for (path,(old,value)) in &mut values {let before=value.clone();rewrite(value,&pins,&aliases);changed|=*value!=before;let new=Sha256Digest::hash(&serde_json::to_vec_pretty(value)?).to_string();lineage.insert(new.clone(),path.clone());*old=new;}
   if !changed {for(path,(_,value))in values{std::fs::write(path,serde_json::to_vec_pretty(&value)?)?;}return Ok(())}
 }
 Err(io::Error::other("Portable metadata contains a cyclic pin dependency; no files were published"))
}

#[cfg(test)]
mod tests {
 use super::*;use serde_json::json;use std::{fs,path::PathBuf,collections::BTreeMap};
 #[test]fn metadata_repin_preserves_model_identity_and_updates_transitive_refs(){
  let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
  let leaf=root.join("provider.json");let startup=root.join("startup.json");let catalog=root.join("catalog.json");
  let old=Sha256Digest::hash(b"old machine provider").to_string();let old_start=Sha256Digest::hash(b"old machine startup").to_string();let model=Sha256Digest::hash(b"model identity must not change").to_string();
  fs::write(&leaf,serde_json::to_vec(&json!({"installed":"new host","model_sha256":model})).unwrap()).unwrap();
  fs::write(&startup,serde_json::to_vec(&json!({"provider":{"path":leaf,"sha256":old},"model_sha256":model})).unwrap()).unwrap();
  fs::write(&catalog,serde_json::to_vec(&json!({"startup_sha256":old_start,"source":{"path":startup,"sha256":old_start}})).unwrap()).unwrap();
  let docs=vec![PathBuf::from("provider.json"),PathBuf::from("startup.json"),PathBuf::from("catalog.json")];
  refresh_document_pins_with_origins(&root,&docs,&BTreeMap::from([(docs[0].clone(),old),(docs[1].clone(),old_start)])).unwrap();
  let after:serde_json::Value=serde_json::from_slice(&fs::read(&startup).unwrap()).unwrap();
  assert_eq!(after["provider"]["sha256"],Sha256Digest::hash(&fs::read(&leaf).unwrap()).to_string());assert_eq!(after["model_sha256"],model);
  let catalog:serde_json::Value=serde_json::from_slice(&fs::read(&catalog).unwrap()).unwrap();
  assert_eq!(catalog["startup_sha256"],Sha256Digest::hash(&fs::read(&startup).unwrap()).to_string());
  assert_eq!(catalog["source"]["sha256"],catalog["startup_sha256"]);
 }
 #[test]fn deep_metadata_chain_resolves_direct_hash_lineage_without_a_fixed_32_pass_limit(){
  let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let mut docs=vec![];
  for n in 0..40 {let name=format!("node{n:02}.json");docs.push(PathBuf::from(&name));let value=if n==39{json!({"id":n,"leaf":"installed host"})}else{json!({"id":n,"next":{"path":root.join(format!("node{:02}.json",n+1)),"sha256":Sha256Digest::hash(format!("source-{n}").as_bytes())}})};fs::write(root.join(name),serde_json::to_vec(&value).unwrap()).unwrap();}
  refresh_document_pins(&root,&docs).unwrap();
  for n in 0..39 {let value:serde_json::Value=serde_json::from_slice(&fs::read(root.join(format!("node{n:02}.json"))).unwrap()).unwrap();assert_eq!(value["next"]["sha256"],Sha256Digest::hash(&fs::read(root.join(format!("node{:02}.json",n+1))).unwrap()).to_string());}
 }
 #[test]fn immutable_evidence_copy_keeps_its_own_pin_when_matching_metadata_changes(){
  let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let original=serde_json::to_vec(&json!({"host":"old"})).unwrap();let old=Sha256Digest::hash(&original).to_string();
  let metadata=root.join("metadata.json");let evidence=root.join("evidence.json");let manifest=root.join("manifest.json");
  fs::write(&evidence,&original).unwrap();fs::write(&metadata,serde_json::to_vec(&json!({"host":"new"})).unwrap()).unwrap();
  fs::write(&manifest,serde_json::to_vec(&json!({"metadata":{"path":metadata,"sha256":old},"proof":{"path":evidence,"sha256":old},"selected_profile":{"manifest_path":metadata,"manifest_sha256":old}})).unwrap()).unwrap();
  refresh_document_pins_with_origins(&root,&[PathBuf::from("metadata.json"),PathBuf::from("manifest.json")],&BTreeMap::from([(PathBuf::from("metadata.json"),old.clone())])).unwrap();
  let result:serde_json::Value=serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
  assert_eq!(result["proof"]["sha256"],old);assert_eq!(fs::read(evidence).unwrap(),original);
  assert_eq!(result["metadata"]["sha256"],Sha256Digest::hash(&fs::read(metadata).unwrap()).to_string());assert_eq!(result["selected_profile"]["manifest_sha256"],result["metadata"]["sha256"]);
 }
 #[cfg(windows)]
 #[test]fn wsl_mount_metadata_alias_uses_the_same_installed_support_file_pin(){
  let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let file=root.join("support.json");let plain=file.to_string_lossy().trim_start_matches(r"\\?\").to_owned();let drive=plain.chars().next().unwrap().to_ascii_lowercase();let linux=format!("/mnt/{drive}/{}",plain[3..].replace('\\',"/"));
  fs::write(&file,b"{\"new_host\":true}").unwrap();let binding=root.join("bindings.json");fs::write(&binding,serde_json::to_vec(&json!({"windows":{"path":file,"sha256":Sha256Digest::hash(b"old")},"linux":{"path":linux,"sha256":Sha256Digest::hash(b"old")}})).unwrap()).unwrap();
  refresh_document_pins(&root,&[PathBuf::from("support.json"),PathBuf::from("bindings.json")]).unwrap();
  let result:serde_json::Value=serde_json::from_slice(&fs::read(binding).unwrap()).unwrap();assert_eq!(result["windows"]["sha256"],result["linux"]["sha256"]);assert_eq!(result["linux"]["sha256"],Sha256Digest::hash(&fs::read(file).unwrap()).to_string());
 }
 #[test]fn metadata_inventory_rejects_traversal_and_model_payload_before_reads(){
  let temp=tempfile::tempdir().unwrap();
  assert!(refresh_document_pins(temp.path(),&[PathBuf::from("../secret.json")]).is_err());
  let payload=temp.path().join("model.gguf");fs::write(&payload,b"not metadata").unwrap();
  assert!(refresh_document_pins(temp.path(),&[PathBuf::from("model.gguf")]).is_err());
  assert_eq!(fs::read(payload).unwrap(),b"not metadata");
 }
}

/// Apply the existing private-file contract with Win32 long-path support.
/// The installed folder is explicit; symlinks/junctions are never followed.
pub fn make_payload_private(root:&Path)->io::Result<()> {
 let root=root.canonicalize()?;
 fn visit(path:&Path)->io::Result<()> {
  let meta=std::fs::symlink_metadata(path)?;
  if meta.file_type().is_symlink(){return Err(io::Error::other("Portable payload must not include linked owner state"));}
  local_ai_host::private_fs::restrict(path)?;
  if meta.is_dir(){for entry in std::fs::read_dir(path)?{visit(&entry?.path())?;}}
  Ok(())
 }
 visit(&root)
}
