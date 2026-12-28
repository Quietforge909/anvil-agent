//! Bounded installer helper, not an inference/test runner.
#[cfg(windows)]
fn main(){if let Err(error)=run(){eprintln!("Portable setup: {error}");std::process::exit(1)}}
#[cfg(not(windows))]
fn main(){eprintln!("Portable desktop installation currently targets Windows");std::process::exit(1)}
#[cfg(windows)]
fn run()->Result<(),Box<dyn std::error::Error>>{
 use std::{path::PathBuf,fs};
 let args=std::env::args().skip(1).collect::<Vec<_>>();
 match args.first().map(String::as_str){
 Some("template") if args.len()==7=>{
 let input=PathBuf::from(&args[1]);let output=PathBuf::from(&args[2]);
 let mut template:local_ai_desktop::native_chat_startup::NativeChatStartupManifest=serde_json::from_slice(&fs::read(input)?)?;
 template=local_ai_desktop::portable_bootstrap::prepare_template(template,PathBuf::from(&args[3]).as_path(),&args[4],PathBuf::from(&args[5]).as_path())?;
 // Last argument is an explicit schema sentinel to prevent accidental old CLI calls.
 if args[6]!="v1"{return Err("Use template INPUT OUTPUT PLATFORM HOST WORKSPACE v1".into())}
 fs::write(output,serde_json::to_vec_pretty(&template)?)?;
 },
 Some("private") if args.len()==2=>{
  local_ai_desktop::portable_bootstrap::make_payload_private(PathBuf::from(&args[1]).as_path())?;
 },
 Some("pins") if args.len()==3=>{
 let root=PathBuf::from(&args[1]);let docs:std::collections::BTreeMap<PathBuf,String>=serde_json::from_slice(&fs::read(&args[2])?)?;
 local_ai_desktop::portable_bootstrap::refresh_document_pins_with_origins(&root,&docs.keys().cloned().collect::<Vec<_>>(),&docs)?;
 },
 _=>return Err("Use template INPUT OUTPUT PLATFORM HOST WORKSPACE v1, or pins INSTALL_ROOT DOCUMENT_LIST".into())
 }
 Ok(())
}
