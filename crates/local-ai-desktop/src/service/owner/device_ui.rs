//! The same UI and tools remain on the selected execution device. Scoped peers
//! use this HTTP bridge; the native owner's bearer never leaves this process.
use super::{OwnerApi,devices::DeviceAuthorization};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeMap,io::{self,BufRead,BufReader,Read,Write},net::{Shutdown,SocketAddr,TcpStream},sync::Arc,time::{Duration,Instant}};

const MAX_BUFFERED_RESPONSE: usize = 1024 * 1024;

fn response_head(source: &mut impl BufRead) -> io::Result<(Vec<u8>, Option<usize>)> {
    let mut head = Vec::new();
    let mut bounded = source.take(16 * 1024);
    loop {
        let previous = head.len();
        if bounded.read_until(b'\n', &mut head)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Incomplete workspace response headers"));
        }
        if &head[previous..] == b"\r\n" { break; }
    }
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut response = httparse::Response::new(&mut headers);
    response.parse(&head).map_err(io::Error::other)?;
    let length = response.headers.iter().find(|h| h.name.eq_ignore_ascii_case("content-length"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(|v| v.parse().ok());
    Ok((head, length))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {method:String,path:String,#[serde(default)]headers:BTreeMap<String,String>,#[serde(default)]body_base64:String}

fn allowed(auth:&DeviceAuthorization,method:&str,route:&str)->bool {
    if route=="/healthz" {return method=="GET"&&(auth.permissions.execution_control||auth.permissions.owner_manage);}
    if !route.starts_with("/api/")||route.starts_with("//")||route.bytes().any(|b|b.is_ascii_control()||b==b'#') {return false;}
    let path=route.split('?').next().unwrap_or(route);
    if path.starts_with("/api/device-peer/")||matches!(path,"/api/native/devices"|"/api/connection-keys"|"/api/native/exit")||path.starts_with("/api/native/memory-sync"){return false;}
    let p=auth.permissions;
    if method=="GET" {
        return (p.execution_control||p.owner_manage)&&(
            path.starts_with("/api/chat/")||path.starts_with("/api/team/")||
            matches!(path,"/api/connector"|"/api/native/owner"|"/api/native/status"|"/api/native/client-state"|"/api/teams"|"/api/connections"|"/api/agents"|"/api/settings"|"/api/hardware"|"/api/hardware/live"|"/api/information"|"/api/skills"|"/api/library"|"/api/memory"|"/api/thinking-budget"|"/api/storage"|"/api/schedules"|"/api/wsl"));
    }
    if p.execution_control && matches!(method,"POST"|"PUT"|"DELETE") && (
        matches!(path,"/api/messages"|"/api/prompt-queue"|"/api/pause"|"/api/resume"|"/api/stop"|"/api/attachment-chat"|"/api/chat-goal"|"/api/schedules"|"/api/schedules/action"|"/api/native/client-state"|"/api/native/activity")||
        super::attachments::address(route).is_some()) {return true;}
    p.owner_manage&&method=="POST"&&(
        matches!(path,"/api/native/owner"|"/api/teams"|"/api/connections"|"/api/agents"|"/api/settings"|"/api/takeover"|"/api/library"|"/api/memory"|"/api/thinking-budget"|"/api/chat-goal"|"/api/storage"|"/api/chats/delete"|"/api/schedules"|"/api/wsl"|"/api/skills")||path.starts_with("/api/skill-drafts/")||
        (path.starts_with("/api/chat/")&&(path.ends_with("/skills")||path.ends_with("/skill-drafts"))))
}

fn allowed_body(auth:&DeviceAuthorization,method:&str,path:&str,bytes:&[u8])->bool {
    if method!="POST" {return false;}
    let Ok(value)=serde_json::from_slice::<serde_json::Value>(bytes) else{return false;};
    let action=value["action"].as_str();
    match path {
        "/api/native/owner"=>auth.permissions.execution_control&&matches!(action,Some("chat_create"|"chat_rename"|"chat_preferences")),
        "/api/teams"=>auth.permissions.execution_control&&matches!(action,Some("post"|"state")),
        "/api/native/activity"=>auth.permissions.owner_manage&&action==Some("history"),
        _=>false,
    }
}

impl OwnerApi {
    pub(in crate::service) fn attach_device_frontend(&self,frontend:Arc<crate::frontend_assets::FrontendAssets>)->io::Result<()> {
        *self.device_frontend.lock().map_err(|_|io::Error::other("Device UI unavailable"))?=Some(frontend);Ok(())
    }
    pub(in crate::service) fn device_frontend_serve(&self,path:&str,stream:&mut TcpStream)->io::Result<()> {
        let frontend=self.device_frontend.lock().map_err(|_|io::Error::other("Device UI unavailable"))?.clone();
        let Some(frontend)=frontend else{return super::devices::listener::write_reply(stream,503,&json!({"error":"This device has no UI assets attached"}));};
        let asset=match frontend.serve_get(path){Ok(asset)=>asset,Err(_)=>return super::devices::listener::write_reply(stream,404,&json!({"error":"UI asset not found"}))};
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; font-src 'self' data:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n\r\n",asset.content_type,asset.bytes.len());
        // Send the header and body together. Separate writes intermittently
        // truncated browser assets on the Windows tailnet connection.
        let mut response = headers.into_bytes();
        response.extend_from_slice(&asset.bytes);
        stream.write_all(&response)?;
        stream.flush()?;
        stream.shutdown(Shutdown::Write)
    }
    pub(in crate::service) fn device_ui_serve(&self,auth:&DeviceAuthorization,body:&[u8],stream:&mut TcpStream)->io::Result<()> {
        let request:Request=match serde_json::from_slice(body){Ok(value)=>value,Err(_)=>return super::devices::listener::write_reply(stream,422,&json!({"error":"Invalid device UI request"}))};
        let bytes=match STANDARD.decode(&request.body_base64){Ok(bytes)if bytes.len()<=crate::native_attachments::MAX_FILE_BYTES as usize=>bytes,_=>return super::devices::listener::write_reply(stream,413,&json!({"error":"Device UI upload exceeds the normal request bound"}))};
        if !allowed(auth,&request.method,&request.path)&&!allowed_body(auth,&request.method,&request.path,&bytes){return super::devices::listener::write_reply(stream,403,&json!({"error":"This device has not granted that workspace operation"}));}
        let mut headers=Vec::new();
        for (name,value) in request.headers {
            let name=name.to_ascii_lowercase();
            if !matches!(name.as_str(),"content-type"|"accept"|"range"|"if-none-match")||value.len()>8192||value.bytes().any(|b|b.is_ascii_control()){return super::devices::listener::write_reply(stream,422,&json!({"error":"Unsupported device UI header"}));}
            headers.push((name,value));
        }
        let descriptor:serde_json::Value=serde_json::from_slice(&std::fs::read(self.control_root.join("native-service.json"))?)?;
        let upstream:SocketAddr=descriptor["address"].as_str().ok_or_else(||io::Error::other("Native UI address unavailable"))?.parse().map_err(io::Error::other)?;
        if !upstream.ip().is_loopback(){return Err(io::Error::other("Native UI must remain on its loopback listener"));}
        let token=std::fs::read_to_string(self.control_root.join("native-service.key"))?;
        if token.len()!=64||!token.bytes().all(|b|b.is_ascii_hexdigit()){return Err(io::Error::other("Native UI credential unavailable"));}
        let mut socket=TcpStream::connect_timeout(&upstream,Duration::from_secs(10))?;
        socket.set_write_timeout(Some(Duration::from_secs(30)))?;
        // Keep the ordinary foreground API's response semantics: a slow setup
        // or takeover is not converted to a new thirty-second UI failure.
        socket.set_read_timeout(None)?;
        write!(socket,"{} {} HTTP/1.1\r\nHost: {upstream}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n",request.method,request.path,bytes.len())?;
        for (name,value) in headers {write!(socket,"{name}: {value}\r\n")?;}
        socket.write_all(b"\r\n")?;socket.write_all(&bytes)?;socket.flush()?;
        let start = Instant::now();
        let mut source = BufReader::new(socket);
        let response = (|| -> io::Result<_> {
            let (mut head, length) = response_head(&mut source)?;
            if let Some(length) = length.filter(|length| *length <= MAX_BUFFERED_RESPONSE) {
                let header_len = head.len();
                head.resize(header_len + length, 0);
                source.read_exact(&mut head[header_len..])?;
                return Ok((head, true));
            }
            Ok((head, false))
        })();
        let (response, complete) = match response {
            Ok(response) => response,
            Err(error) => return super::devices::listener::write_reply(stream, 502, &json!({
                "error": format!("Device UI connection ended after {} seconds: {error}; request was not replayed", start.elapsed().as_secs())
            })),
        };
        stream.write_all(&response)?;
        if !complete {
            // Large downloads and responses without a length stay streaming.
            io::copy(&mut source, stream)?;
        }
        stream.flush()?;
        stream.shutdown(Shutdown::Write)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn inference_only_never_grants_ui_or_pairing_control(){
        let auth=DeviceAuthorization{peer_id:"peer".into(),peer_host_id:"host".into(),permissions:super::super::devices::DevicePermissions{remote_inference:true,..Default::default()}};
        assert!(!allowed(&auth,"GET","/api/connector"));assert!(!allowed(&auth,"POST","/api/messages"));
    }
    #[test] fn execution_and_owner_grants_do_not_become_pairing_or_credential_grants(){
        let mut auth=DeviceAuthorization{peer_id:"peer".into(),peer_host_id:"host".into(),permissions:super::super::devices::DevicePermissions{execution_control:true,..Default::default()}};
        assert!(allowed(&auth,"GET","/api/connector"));assert!(allowed(&auth,"POST","/api/messages"));
        assert!(!allowed(&auth,"POST","/api/connections"));
        auth.permissions.owner_manage=true;
        assert!(allowed(&auth,"POST","/api/connections"));
        for path in ["/api/native/devices","/api/connection-keys","/api/native/exit","/api/native/memory-sync","/api/device-peer/control"] {assert!(!allowed(&auth,"POST",path),"{path}");}
        assert!(!allowed(&auth,"GET","/api/chat/a\r\nInjected: true"));
    }
    #[test] fn work_control_routes_preserve_team_messages_and_browser_reads_without_role_changes(){
        let mut auth=DeviceAuthorization{peer_id:"peer".into(),peer_host_id:"host".into(),permissions:super::super::devices::DevicePermissions{execution_control:true,..Default::default()}};
        assert!(allowed(&auth,"GET","/healthz"));
        for action in ["post","state"] {assert!(allowed_body(&auth,"POST","/api/teams",&serde_json::to_vec(&json!({"action":action})).unwrap()));}
        assert!(!allowed_body(&auth,"POST","/api/teams",br#"{"action":"members"}"#));
        auth.permissions.execution_control=false;auth.permissions.owner_manage=true;
        assert!(allowed_body(&auth,"POST","/api/native/activity",br#"{"action":"history"}"#));
        assert!(!allowed_body(&auth,"POST","/api/native/activity",br#"{"action":"execute"}"#));
        auth.permissions.owner_manage=false;auth.permissions.remote_inference=true;
        assert!(!allowed(&auth,"GET","/healthz"));
    }
    #[test] fn original_binary_http_response_is_forwarded_without_exporting_owner_credential(){
        use std::net::TcpListener;
        use local_ai_host::private_fs;
        let temp=tempfile::tempdir().unwrap();let control=temp.path().join("control");let metadata=control.join("owner-ui");let platform=temp.path().join("platform");
        for path in [&control,&metadata,&platform]{private_fs::create_directory(path).unwrap();}
        let registry=crate::owner_ui_registry::OwnerUiRegistry::open(&metadata,&platform,"source").unwrap();
        let owner=OwnerApi::new(registry,"source".into(),platform,control.clone());
        let source=TcpListener::bind("127.0.0.1:0").unwrap();let address=source.local_addr().unwrap();
        std::fs::write(control.join("native-service.json"),serde_json::to_vec(&json!({"address":address})).unwrap()).unwrap();
        std::fs::write(control.join("native-service.key"),"a".repeat(64)).unwrap();
        let upstream=std::thread::spawn(move||{
            let(mut socket,_)=source.accept().unwrap();let mut reader=BufReader::new(&mut socket);let mut headers=String::new();
            loop{let mut line=String::new();reader.read_line(&mut line).unwrap();headers.push_str(&line);if line=="\r\n"{break;}}
            assert!(headers.contains(&format!("Authorization: Bearer {}","a".repeat(64))));
            assert!(!headers.contains("Device "));assert!(headers.starts_with("GET /api/chat/a/captures/b HTTP/1.1"));
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\nConnection: close\r\n\r\n").unwrap();
            socket.write_all(b"\x00\xff\x0d\x80").unwrap();
        });
        let output=TcpListener::bind("127.0.0.1:0").unwrap();let mut client=TcpStream::connect(output.local_addr().unwrap()).unwrap();let(mut server,_)=output.accept().unwrap();
        let auth=DeviceAuthorization{peer_id:"peer".into(),peer_host_id:"host".into(),permissions:super::super::devices::DevicePermissions{execution_control:true,..Default::default()}};
        let request=serde_json::to_vec(&json!({"method":"GET","path":"/api/chat/a/captures/b","headers":{"accept":"image/png"}})).unwrap();
        owner.device_ui_serve(&auth,&request,&mut server).unwrap();drop(server);let mut response=Vec::new();client.read_to_end(&mut response).unwrap();upstream.join().unwrap();
        assert!(response.ends_with(&[0,255,13,128]));assert!(!String::from_utf8_lossy(&response).contains(&"a".repeat(64)));
    }

    #[test]
    fn response_head_keeps_buffered_body_available_for_streaming() {
        let mut source = BufReader::new(&b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: hello\n\n"[..]);
        let (head, length) = response_head(&mut source).unwrap();
        assert_eq!(length, None);
        assert!(head.ends_with(b"\r\n\r\n"));
        let mut body = Vec::new();
        source.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"data: hello\n\n");
    }
}
