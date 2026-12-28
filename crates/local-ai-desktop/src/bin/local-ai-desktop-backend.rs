//! Explicit isolated-candidate startup. The accepted installed launcher does
//! not use this executable until full platform/UI qualification and promotion.
use local_ai_desktop::service::NativeService;
use std::{net::SocketAddr, path::PathBuf};

fn main() {
    if let Err(error) = run() {
        eprintln!("Native desktop backend: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    local_ai_host::windows_security_handle::use_current_user_default_owner()?;
    let mut args = std::env::args_os().skip(1);
    let mut state: Option<PathBuf> = None;
    let mut address: SocketAddr = "127.0.0.1:0".parse()?;
    let mut platform_state: Option<PathBuf> = None;
    let mut host_id: Option<String> = None;
    let mut assets: Option<PathBuf> = None;
    let mut chat_startup: Option<PathBuf> = None;
    let mut chat_startup_sha256: Option<local_ai_core::Sha256Digest> = None;
    let mut runtime_refresh: Option<PathBuf> = None;
    let mut runtime_refresh_sha256: Option<local_ai_core::Sha256Digest> = None;
    let mut connector_catalog:Option<PathBuf>=None;
    let mut connector_catalog_sha256:Option<local_ai_core::Sha256Digest>=None;
    let mut memory_sync:Option<PathBuf>=None;
    let mut memory_sync_sha256:Option<local_ai_core::Sha256Digest>=None;
    while let Some(arg) = args.next() {
        if arg == "--state-root" && state.is_none() {
            state = Some(args.next().ok_or("Missing --state-root value")?.into());
        } else if arg == "--chat-startup" && chat_startup.is_none() {
            chat_startup = Some(args.next().ok_or("Missing --chat-startup value")?.into());
        } else if arg == "--chat-startup-sha256" && chat_startup_sha256.is_none() {
            chat_startup_sha256 = Some(
                args.next()
                    .ok_or("Missing --chat-startup-sha256 value")?
                    .to_str()
                    .ok_or("Invalid chat startup identity")?
                    .parse()?,
            );
        } else if arg == "--runtime-refresh" && runtime_refresh.is_none() {
            runtime_refresh=Some(args.next().ok_or("Missing --runtime-refresh value")?.into());
        } else if arg == "--runtime-refresh-sha256" && runtime_refresh_sha256.is_none() {
            runtime_refresh_sha256=Some(args.next().ok_or("Missing --runtime-refresh-sha256 value")?.to_str().ok_or("Invalid runtime refresh identity")?.parse()?);
        } else if arg == "--connector-catalog" && connector_catalog.is_none() {
            connector_catalog=Some(args.next().ok_or("Missing --connector-catalog value")?.into());
        } else if arg == "--connector-catalog-sha256" && connector_catalog_sha256.is_none() {
            connector_catalog_sha256=Some(args.next().ok_or("Missing --connector-catalog-sha256 value")?.to_str().ok_or("Invalid connector catalog identity")?.parse()?);
        } else if arg == "--memory-sync" && memory_sync.is_none() {
            memory_sync=Some(args.next().ok_or("Missing --memory-sync value")?.into());
        } else if arg == "--memory-sync-sha256" && memory_sync_sha256.is_none() {
            memory_sync_sha256=Some(args.next().ok_or("Missing --memory-sync-sha256 value")?.to_str().ok_or("Invalid memory-sync identity")?.parse()?);
        } else if arg == "--assets-root" && assets.is_none() {
            assets = Some(args.next().ok_or("Missing --assets-root value")?.into());
        } else if arg == "--platform-state-root" && platform_state.is_none() {
            platform_state = Some(
                args.next()
                    .ok_or("Missing --platform-state-root value")?
                    .into(),
            );
        } else if arg == "--execution-host-id" && host_id.is_none() {
            host_id = Some(
                args.next()
                    .ok_or("Missing --execution-host-id value")?
                    .into_string()
                    .map_err(|_| "Invalid execution host identity")?,
            );
        } else if arg == "--listen" {
            address = args
                .next()
                .ok_or("Missing --listen value")?
                .to_str()
                .ok_or("Invalid address")?
                .parse()?;
        } else {
            return Err(
                "Use --state-root ABSOLUTE-CANDIDATE-FOLDER [--listen LOOPBACK:PORT] [--assets-root DESKTOP-ASSETS] [--platform-state-root PRIVATE-PLATFORM-ROOT --execution-host-id HOST-ID] [--chat-startup PRIVATE-STARTUP-DOCUMENT --chat-startup-sha256 SHA256] [--runtime-refresh PRIVATE-CATALOG --runtime-refresh-sha256 SHA256] [--memory-sync PRIVATE-CONFIG --memory-sync-sha256 SHA256] [--connector-catalog PRIVATE-CATALOG --connector-catalog-sha256 SHA256]".into(),
            );
        }
    }
    let state = state.ok_or("Explicit isolated --state-root is required")?;
    let platform_binding = match (&platform_state, &host_id) {
        (Some(root), Some(host)) => Some((root, host)),
        (None, None) => None,
        _ => return Err("Select both the platform state root and execution host identity".into()),
    };
    let startup_pin =
        match (chat_startup, chat_startup_sha256) {
            (Some(path), Some(sha256)) if platform_binding.is_some() => Some(
                local_ai_desktop::native_runtime_profile::NativeSupportingEvidence { path, sha256 },
            ),
            (None, None) => None,
            _ => return Err(
                "Select the platform binding and both the chat startup document and its SHA-256"
                    .into(),
            ),
        };
    let connector_catalog_pin=paired_connector_catalog(connector_catalog,connector_catalog_sha256,startup_pin.is_some())?;
    #[cfg(not(windows))]
    if connector_catalog_pin.is_some(){return Err("Native connector catalog installation requires Windows".into());}
    let refresh_pin=match (runtime_refresh,runtime_refresh_sha256) {
        (Some(path),Some(sha256)) if startup_pin.is_some()=>Some(local_ai_desktop::native_runtime_profile::NativeSupportingEvidence{path,sha256}),
        (None,None)=>None,
        _=>return Err("Runtime refresh requires the complete native startup and both catalog path and SHA-256".into()),
    };
    let memory_sync_pin=match(memory_sync,memory_sync_sha256) {
        (Some(path),Some(sha256)) if startup_pin.is_some()=>Some(local_ai_desktop::native_runtime_profile::NativeSupportingEvidence {path,sha256}),
        (None,None)=>None,
        _=>return Err("Memory sync requires the selected complete startup and both private config path and SHA-256".into()),
    };
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    let chat_binding = startup_pin
        .as_ref()
        .map(|pin| {
            let (root, host) = platform_binding.expect("validated startup binding");
            local_ai_desktop::native_chat_startup::load_native_chat_startup(pin, root, host)
                .map_err(|error| std::io::Error::other(format!("Chat startup: {error}")))
        })
        .transpose()?;
    #[cfg(not(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    )))]
    if startup_pin.is_some() {
        return Err("Native chat startup requires the native-attached-inference build".into());
    }
    let service = NativeService::bind(&state, address)?;
    let service = match platform_binding {
        Some((root, host)) => service.with_owner_registry(root, host)
            .map_err(|error| format!("Owner registry: {error}"))?,
        None => service,
    };
    #[cfg(any(
        windows,
        all(target_os = "linux", feature = "native-attached-inference")
    ))]
    let service = match chat_binding {
        Some(binding) => service
            .with_chat_ingress(binding).map_err(|error| format!("Chat ingress: {error}"))?
            .with_chat_startup_identity(startup_pin.expect("loaded startup pin").sha256)
                .map_err(|error| format!("Chat startup identity: {error}"))?
            .with_native_skill_comparisons().map_err(|error| format!("Skill comparisons: {error}"))?
            .with_native_agent_activations().map_err(|error| format!("Agent activations: {error}"))?,
        None => service,
    };
    let service=if let Some(pin)=memory_sync_pin {service.with_memory_sync_from_pin(&pin).map_err(|error|format!("Owner memory synchronization: {error}"))?}else{service};
    #[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
    let service=if let Some(pin)=refresh_pin {service.with_runtime_refresh(&pin)?}else{service};
    #[cfg(not(any(windows,all(target_os="linux",feature="native-attached-inference"))))]
    if refresh_pin.is_some(){return Err("Runtime refresh requires native-attached-inference".into());}
    #[cfg(windows)]
    let service=if let Some(pin)=connector_catalog_pin {
        service.with_native_connector_setup_sources(&pin).map_err(|error|format!("Connector source installation: {error}"))?
    }else{service.with_native_connector_jobs().map_err(|error| format!("Connector setup recovery: {error}"))?};
    let service = if let Some(assets) = assets {
        service.with_frontend_assets(&assets)?
    } else {
        service
    };
    println!("{}", serde_json::to_string(service.descriptor())?);
    service.serve()?;
    Ok(())
}

fn paired_connector_catalog(path:Option<PathBuf>,sha256:Option<local_ai_core::Sha256Digest>,startup:bool)->Result<Option<local_ai_desktop::native_runtime_profile::NativeSupportingEvidence>,Box<dyn std::error::Error>> {
    match(path,sha256) {
        (None,None)=>Ok(None),
        (Some(path),Some(sha256)) if startup&&path.is_absolute()=>Ok(Some(local_ai_desktop::native_runtime_profile::NativeSupportingEvidence{path,sha256})),
        _=>Err("Connector catalog requires complete native startup, an absolute private catalog path and its SHA-256".into()),
    }
}
#[cfg(test)]
mod connector_catalog_cli_tests {
 use super::*;
 #[test]
 fn connector_catalog_flags_are_paired_and_cannot_publish_without_selected_startup() {
  let path=std::env::temp_dir().join("unopened-private-source-catalog.json");let sha=local_ai_core::Sha256Digest::hash(b"exact catalog bytes");
  assert!(paired_connector_catalog(None,None,false).unwrap().is_none());
  assert!(paired_connector_catalog(Some(path.clone()),None,true).is_err());
  assert!(paired_connector_catalog(None,Some(sha),true).is_err());
  assert!(paired_connector_catalog(Some(path.clone()),Some(sha),false).is_err());
  assert!(paired_connector_catalog(Some("relative.json".into()),Some(sha),true).is_err());
  let pin=paired_connector_catalog(Some(path.clone()),Some(sha),true).unwrap().unwrap();assert_eq!(pin.path,path);assert_eq!(pin.sha256,sha);
  assert!("not-a-sha".parse::<local_ai_core::Sha256Digest>().is_err());
  assert!(!path.exists(),"Flag parsing never creates/publishes a source catalog");
 }
}
