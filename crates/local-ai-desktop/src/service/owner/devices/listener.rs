//! Optional peer-only listener. The regular owner service remains loopback;
//! explicit device credentials cannot access its master owner endpoints.
use super::*;
use std::{io::{Read,Write}, net::{SocketAddr,TcpListener,TcpStream}, sync::{Mutex,Weak,atomic::{AtomicBool,Ordering}}, thread};

#[derive(Default)]
pub(in crate::service) struct DevicePeerListener {
    owner: Mutex<Weak<OwnerApi>>,
    running: Mutex<Option<Running>>,
}
struct Running { address: SocketAddr, stop: std::sync::Arc<AtomicBool> }
impl Drop for Running {fn drop(&mut self){self.stop.store(true,Ordering::Release);}}

impl DevicePeerListener {
    pub(super) fn status(&self) -> Value {
        let address=self.running.lock().ok().and_then(|r|r.as_ref().map(|r|r.address));
        json!({"enabled":address.is_some(),"address":address})
    }
    pub(super) fn configure(&self, address: Option<SocketAddr>) -> Result<()> {
        let mut current=self.running.lock().map_err(|_|"Device listener unavailable")?;
        if current.as_ref().map(|r|r.address)==address {return Ok(());}
        let Some(address)=address else {*current=None;return Ok(());};
        if address.port()==0 || address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err("Choose this device's exact local address and port; Tailscale or your local network can be used".into());
        }
        let owner=self.owner.lock().map_err(|_|"Device owner unavailable")?.clone();
        if owner.upgrade().is_none() {return Err("Device listener is not attached to its owner service".into());}
        let socket=TcpListener::bind(address)?;socket.set_nonblocking(true)?;
        let stop=std::sync::Arc::new(AtomicBool::new(false));let stopped=stop.clone();
        thread::Builder::new().name("paired-device-listener".into()).spawn(move|| {
            let mut clients:Vec<thread::JoinHandle<()>>=Vec::new();
            while !stopped.load(Ordering::Acquire) && owner.strong_count()>0 {
                clients.retain(|thread|!thread.is_finished());
                match socket.accept() {
                    Ok((stream,_))=>{
                        let owner=owner.clone();
                        if clients.len()<64 {clients.push(thread::spawn(move||{if let Some(owner)=owner.upgrade(){let _=serve(stream,&owner);}}));}
                    }
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(20)),
                    Err(_)=>break,
                }
            }
        })?;
        *current=Some(Running{address,stop});Ok(())
    }
}
impl OwnerApi {
    pub(in crate::service) fn attach_device_listener(&self, owner: Weak<OwnerApi>) -> io::Result<()> {
        *self.device_listener.owner.lock().map_err(|_|io::Error::other("Device listener unavailable"))?=owner;
        let store=DeviceStore::open(&self.control_root).map_err(|e|io::Error::other(e.to_string()))?;
        bundle::recover_device_transfers(&store).map_err(|e|io::Error::other(e.to_string()))?;
        let raw:Option<String>=store.db.query_row("SELECT value FROM identity WHERE key='listen'",[],|r|r.get(0)).optional().map_err(io::Error::other)?;
        if let Some(raw)=raw {
            let address:Option<SocketAddr>=serde_json::from_str(&raw)?;
            self.device_listener.configure(address).map_err(|e|io::Error::other(e.to_string()))?;
        }
        Ok(())
    }
}
fn serve(mut stream: TcpStream, owner: &OwnerApi) -> io::Result<()> {
    // Windows accepts inherit listener nonblocking mode. A fragmented vision
    // or transfer body must wait for the next packet within its deadline.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let request=read_request(&mut stream,owner);
    let (route,token,body)=match request {Ok(value)=>value,Err(error)=>return write_reply(&mut stream,if error.kind()==io::ErrorKind::PermissionDenied {401}else{400},&json!({"error":error.to_string()}))};
    if token.is_empty(){return owner.device_frontend_serve(&route,&mut stream);}
    let authorization=match owner.device_peer_authorized(&token) {Ok(value)=>value,Err((status,value))=>return write_reply(&mut stream,status,&value)};
    if route=="/api/device-peer/inference" {
        return owner.device_inference_serve(&authorization,&body,&mut stream);
    }
    if route=="/api/device-peer/ui" {return owner.device_ui_serve(&authorization,&body,&mut stream);}
    let (status,value)=owner.device_peer_control("POST",&route,&token,&body);
    write_reply(&mut stream,status,&value)
}
fn read_request(stream: &mut TcpStream, owner: &OwnerApi) -> io::Result<(String,String,Vec<u8>)> {
    let invalid=|message:&str|io::Error::new(io::ErrorKind::InvalidInput,message);
    let mut bytes=Vec::new();let mut buffer=[0_u8;8192];
    let deadline=std::time::Instant::now()+Duration::from_secs(10);
    let (head,route,token,length)=loop {
        if std::time::Instant::now()>deadline {return Err(invalid("Device request header timed out"));}
        let count=stream.read(&mut buffer)?;if count==0 {return Err(invalid("Device request interrupted"));}
        bytes.extend_from_slice(&buffer[..count]);
        let mut headers=[httparse::EMPTY_HEADER;48];let mut request=httparse::Request::new(&mut headers);
        if let httparse::Status::Complete(head)=request.parse(&bytes).map_err(|_|invalid("Invalid device HTTP request"))? {
            if head>16_384 {return Err(invalid("Device request header exceeds its bound"));}
            let route=request.path.unwrap_or("");
            if request.method==Some("GET")&&!route.starts_with("/api") {return Ok((route.to_owned(),String::new(),Vec::new()));}
            if request.method!=Some("POST") {return Err(invalid("Use POST on paired-device routes"));}
            if !route.starts_with("/api/device-peer/") || route.contains('?') {return Err(invalid("This listener serves paired-device routes only"));}
            let all=|name:&str|request.headers.iter().filter(|h|h.name.eq_ignore_ascii_case(name)).map(|h|h.value).collect::<Vec<_>>();
            let auth=all("authorization");let lengths=all("content-length");
            if auth.len()!=1 || lengths.len()!=1 || !all("transfer-encoding").is_empty() {return Err(invalid("Provide one device credential and exact body length"));}
            let token=std::str::from_utf8(auth[0]).map_err(|_|invalid("Invalid device credential"))?.strip_prefix("Device ").ok_or_else(||invalid("Use a paired-device credential, not an owner bearer"))?;
            let length=std::str::from_utf8(lengths[0]).map_err(|_|invalid("Invalid body length"))?.parse::<usize>().map_err(|_|invalid("Invalid body length"))?;
            let maximum=if route=="/api/device-peer/ui" {96*1024*1024}else if route=="/api/device-peer/inference"{64*1024*1024}else{1_048_576};
            if length>maximum {return Err(invalid("Device request exceeds its byte bound"));}
            owner.device_peer_authorized(token).map_err(|_|io::Error::new(io::ErrorKind::PermissionDenied,"Device credential is unavailable or revoked"))?;
            break(head,route.to_owned(),token.to_owned(),length);
        }
        if bytes.len()>16_384 {return Err(invalid("Device request header exceeds its bound"));}
    };
    // Large native vision/context envelopes use the selected inference
    // profile's own byte/response bounds after decoding. Body reception uses
    // the existing device transport's 30-second inactivity timeout, rather
    // than treating a ten-second total Wi-Fi upload as a model failure.
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut body=bytes[head..].to_vec();if body.len()>length {return Err(invalid("Device body exceeds declared length"));}
    while body.len()<length {
        let remaining=(length-body.len()).min(buffer.len());let n=stream.read(&mut buffer[..remaining])?;
        if n==0 {return Err(invalid("Device request body interrupted"));}body.extend_from_slice(&buffer[..n]);
    }
    Ok((route,token,body))
}
pub(in crate::service) fn write_reply(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let bytes=serde_json::to_vec(value)?;
    let mut response = format!("HTTP/1.1 {status} Device\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len()).into_bytes();
    response.extend_from_slice(&bytes);
    stream.write_all(&response)?;
    stream.flush()
}
