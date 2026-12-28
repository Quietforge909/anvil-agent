use super::*;

pub(super) fn call(peer: &StoredPeer, route: &str, request: &Value) -> Result<Value> {
    if !peer.enabled {return Err("This paired device is disabled".into());}
    if !matches!(route,"status"|"models"|"software"|"control"|"inference"|"owner"|"bundle/begin"|"bundle/chunk"|"bundle/manifest"|"bundle/finish"|"bundle/receipt") {
        return Err("Unknown paired-device route".into());
    }
    let endpoint=endpoint_url(peer.endpoint.as_deref().ok_or("This peer has no imported address")?)?;
    let token=peer.outgoing_credential.as_deref().ok_or("Import this peer's pairing package first")?;
    credential(token)?;
    let agent=ureq::Agent::config_builder()
        .http_status_as_error(false).proxy(None).max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(30)))
        .build().new_agent();
    let bytes=serde_json::to_vec(request)?;
    if bytes.len()>1_048_576 {return Err("Device command exceeds the one-request bound".into());}
    let mut response=agent.post(format!("{endpoint}/api/device-peer/{route}"))
        .header("Authorization",format!("Device {token}"))
        .header("Content-Type","application/json").send(&bytes)?;
    let status=response.status().as_u16();
    let bytes=response.body_mut().with_config().limit(if route=="models" {16*1024*1024}else{1_048_576}).read_to_vec()?;
    let value:Value=serde_json::from_slice(&bytes)?;
    if !(200..300).contains(&status) {return Err(format!("Device request returned HTTP {status}: {}",value["error"].as_str().unwrap_or("request failed")).into());}
    Ok(value)
}
