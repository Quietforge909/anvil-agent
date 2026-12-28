//! Bounded one-request HTTP boundary for the native owner control service.
//! JSON dispatch requires a complete body. Authenticated uploads stream into
//! private staging and publish a receipt only after all declared bytes arrive.
use super::ControlApi;
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const MAX_HEADERS: usize = 16_384;
const MAX_BODY: usize = 1_048_576;
const RECEIVE_DEADLINE: Duration = Duration::from_secs(10);

struct Request {
    method: String,
    route: String,
    body: Vec<u8>,
    response: Option<(u16, Value)>,
}

pub(super) fn serve(mut stream: TcpStream, api: &ControlApi) -> io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let result = receive(&mut stream, api);
    if let Ok(request) = &result {
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if request.method=="GET" && super::owner::transcript_address(&request.route).is_some() {
            return match api.owner_api.as_ref().map(|owner|owner.transcript_download(&request.route)) {
                Some(Ok(download)) => respond_generated_file(&mut stream,download),
                Some(Err((status,value))) => respond(&mut stream,status,&value),
                None => respond(&mut stream,503,&json!({"error":"Native owner metadata is not configured"})),
            };
        }
        #[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
        if request.method=="GET" && super::owner::activity_stream_address(&request.route) {
            return match api.owner_api.as_ref().map(|owner|owner.activity_stream_download(&request.route)) {Some(Ok(download))=>respond_generated_file(&mut stream,download),Some(Err((status,value)))=>respond(&mut stream,status,&value),None=>respond(&mut stream,503,&json!({"error":"Native owner unavailable"}))};
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if request.method=="GET" && super::owner::generated_file_address(&request.route).is_some() {
            return match api.owner_api.as_ref().map(|owner|owner.generated_file_download(&request.route)) {
                Some(Ok(download)) => respond_generated_file(&mut stream,download),
                Some(Err((status,value))) => respond(&mut stream,status,&value),
                None => respond(&mut stream,503,&json!({"error":"Native owner metadata is not configured"})),
            };
        }
        if request.method=="GET" && super::owner::attachments::address(&request.route).is_some() {
            return match api.owner_api.as_ref().map(|owner|owner.attachment_download(&request.route)) {
                Some(Ok(download)) => respond_attachment(&mut stream,download),
                Some(Err((status,value))) => respond(&mut stream,status,&value),
                None => respond(&mut stream,503,&json!({"error":"Native owner metadata is not configured"})),
            };
        }
        if api.public_asset_request(&request.method, &request.route) {
            let frontend = api.frontend.as_ref().expect("public assets require a bound inventory");
            return match frontend.serve_get(&request.route) {
                Ok(asset) => respond_asset(&mut stream, &asset),
                Err(error) => {
                    use crate::frontend_assets::FrontendAssetError as AssetError;
                    let status = match error {
                        AssetError::MalformedPath => 400,
                        AssetError::NotFound => 404,
                        AssetError::Oversize => 413,
                        AssetError::Changed => 409,
                        AssetError::Io(_) | AssetError::Resolution(_) => 503,
                    };
                    respond(&mut stream, status, &json!({"error":"Frontend asset unavailable"}))
                }
            };
        }
    }
    let (status, value) = match result {
        Ok(request) => request.response.unwrap_or_else(||api.dispatch(&request.method, &request.route, &request.body)),
        Err(status) => (
            status,
            json!({"error":match status {
                401 => "Pair this device with the Local AI host",
                403 => "Request origin is not this native desktop",
                405 => "Unsupported method for this desktop route",
                408 => "Incomplete native desktop request",
                413 => "Native desktop request is too large",
                415 => "Unsupported request content type",
                421 => "Request host is not this native desktop",
                431 => "Native desktop headers are too large",
                _ => "Invalid native desktop request",
            }}),
        ),
    };
    respond(&mut stream, status, &value)
}

fn receive(stream: &mut TcpStream, api: &ControlApi) -> Result<Request, u16> {
    let started = Instant::now();
    let mut buffer = Vec::new();
    let header_end;
    loop {
        if let Some(index) = buffer.windows(4).position(|part| part == b"\r\n\r\n") {
            header_end = index + 4;
            if header_end > MAX_HEADERS {
                return Err(431);
            }
            break;
        }
        if buffer.len() >= MAX_HEADERS {
            return Err(431);
        }
        read_more(stream, &mut buffer, started, MAX_HEADERS)?;
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    if parsed.parse(&buffer[..header_end]).map_err(|_| 400_u16)?
        != httparse::Status::Complete(header_end)
        || parsed.version != Some(1)
    {
        return Err(400);
    }
    let method = parsed.method.ok_or(400_u16)?.to_string();
    let route = parsed.path.ok_or(400_u16)?.to_string();
    if !route.starts_with('/')
        || route.starts_with("//")
        || route.bytes().any(|b| b.is_ascii_control() || b == b'#')
    {
        return Err(400);
    }
    let upload_route=super::owner::attachments::address(&route).is_some_and(|(_,_,preview)|!preview);
    if !matches!(method.as_str(),"GET"|"POST") && !(upload_route && matches!(method.as_str(),"PUT"|"DELETE")) {return Err(405);}
    let host = single(parsed.headers, "host")?.ok_or(400_u16)?;
    if host != api.descriptor.address.to_string().as_bytes() {
        return Err(421);
    }
    if single(parsed.headers, "transfer-encoding")?.is_some()
        || single(parsed.headers, "expect")?.is_some()
    {
        return Err(400);
    }
    let expected_origin = format!("http://{}", api.descriptor.address);
    if single(parsed.headers, "origin")?.is_some_and(|origin| origin != expected_origin.as_bytes())
        || single(parsed.headers, "sec-fetch-site")?.is_some_and(|site| site == b"cross-site")
    {
        return Err(403);
    }
    let authorization = single(parsed.headers, "authorization")?;
    if !(route == "/healthz" && method == "GET") && !api.public_asset_request(&method, &route) {
        let expected = format!("Bearer {}", api.token);
        if !authorization.is_some_and(|actual| equal_secret(actual, expected.as_bytes())) {
            return Err(401);
        }
    }
    let length = body_length(parsed.headers, &method)?;
    let total = header_end.checked_add(length).ok_or(413_u16)?;
    if buffer.len() > total {
        return Err(400);
    }
    if method=="PUT" {
        stream.set_read_timeout(Some(Duration::from_secs(45))).map_err(|_|503_u16)?;
        let prefix=buffer.split_off(header_end);let remaining=length-prefix.len();
        let mut body=io::Cursor::new(prefix).chain(stream.take(remaining as u64));
        let response=api.owner_api.as_ref().map_or_else(
            ||(503,json!({"error":"Native owner metadata is not configured"})),
            |owner|owner.attachment_put(&route,length as u64,&mut body),
        );
        return Ok(Request{method,route,body:Vec::new(),response:Some(response)});
    }
    while buffer.len() < total {
        read_more(stream, &mut buffer, started, total)?;
    }
    let body = buffer.split_off(header_end);
    if method == "POST"
        && !serde_json::from_slice::<Value>(&body)
            .map_err(|_| 400_u16)?
            .is_object()
    {
        return Err(400);
    }
    Ok(Request {
        method,
        route,
        body,
        response:None,
    })
}

fn body_length<'a>(headers: &'a [httparse::Header<'a>], method: &str) -> Result<usize, u16> {
    let length = match single(headers, "content-length")? {
        Some(value) if !value.is_empty() && value.iter().all(u8::is_ascii_digit) => {
            std::str::from_utf8(value)
                .map_err(|_| 400_u16)?
                .parse::<usize>()
                .map_err(|_| 413_u16)?
        }
        Some(_) => return Err(400),
        None if matches!(method,"POST"|"PUT") => return Err(400),
        None => 0,
    };
    let maximum=if method=="PUT"{crate::native_attachments::MAX_FILE_BYTES as usize}else{MAX_BODY};
    if length > maximum {
        return Err(413);
    }
    if matches!(method,"GET"|"DELETE") && length != 0 {
        return Err(400);
    }
    if matches!(method,"POST"|"PUT") {
        let mime = single(headers, "content-type")?.ok_or(415_u16)?;
        if !mime
            .split(|b| *b == b';')
            .next()
            .unwrap_or_default()
            .eq_ignore_ascii_case(if method=="PUT"{b"application/octet-stream"}else{b"application/json"})
        {
            return Err(415);
        }
    }
    Ok(length)
}

fn single<'a>(headers: &'a [httparse::Header<'a>], name: &str) -> Result<Option<&'a [u8]>, u16> {
    let mut values = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(name));
    let value = values.next().map(|header| header.value);
    if values.next().is_some() {
        return Err(400);
    }
    Ok(value)
}

fn equal_secret(actual: &[u8], expected: &[u8]) -> bool {
    bool::from(actual.ct_eq(expected))
}

fn read_more(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
    started: Instant,
    limit: usize,
) -> Result<(), u16> {
    let remaining = RECEIVE_DEADLINE
        .checked_sub(started.elapsed())
        .ok_or(408_u16)?;
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| 400_u16)?;
    let mut chunk = [0_u8; 4096];
    let available = chunk.len().min(limit.saturating_sub(buffer.len()));
    if available == 0 {
        return Err(413);
    }
    match stream.read(&mut chunk[..available]) {
        Ok(0) => Err(400),
        Ok(count) => {
            buffer.extend_from_slice(&chunk[..count]);
            Ok(())
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(408)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
        Err(_) => Err(400),
    }
}

fn respond(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(value)?;
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        408 => "Request Timeout",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        _ => "Service Unavailable",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)
}

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
fn respond_generated_file(stream:&mut TcpStream,download:super::owner::GeneratedFileDownload)->io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(45)))?;
    let name=download.name.bytes().map(|byte|format!("%{byte:02X}")).collect::<String>();
    let content_type=generated_image_type(&download.name,&download.bytes);
    write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"file\"; filename*=UTF-8''{name}\r\nX-Local-AI-SHA256: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\r\n",download.bytes.len(),download.sha256)?;
    stream.write_all(&download.bytes)
}
fn generated_image_type(name:&str,bytes:&[u8])->&'static str {
    let extension=name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if extension=="png"&&bytes.starts_with(b"\x89PNG\r\n\x1a\n"){"image/png"}
    else if matches!(extension.as_str(),"jpg"|"jpeg")&&bytes.starts_with(b"\xff\xd8\xff"){"image/jpeg"}
    else{"application/octet-stream"}
}
#[cfg(all(test,any(windows,all(target_os="linux",feature="native-attached-inference"))))]
mod media_response_tests {
    use super::*;
    #[test]
    fn retained_images_have_preview_mime_and_nonimage_downloads_remain_opaque() {
        let image=b"\x89PNG\r\n\x1a\nretained-image-fixture";
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address=listener.local_addr().unwrap();
        let thread=std::thread::spawn(move||{
            let(mut stream,_)=listener.accept().unwrap();
            respond_generated_file(&mut stream,super::super::owner::GeneratedFileDownload{bytes:image.to_vec(),sha256:local_ai_core::Sha256Digest::hash(image),name:"1-image.png".into()}).unwrap();
        });
        let mut client=std::net::TcpStream::connect(address).unwrap();client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();let mut response=Vec::new();client.read_to_end(&mut response).unwrap();thread.join().unwrap();
        assert!(String::from_utf8_lossy(&response).contains("Content-Type: image/png\r\n"));assert!(response.ends_with(image));
        assert_eq!(generated_image_type("forged.png",b"<html>not image</html>"),"application/octet-stream");
        assert_eq!(generated_image_type("report.html",image),"application/octet-stream");
        assert_eq!(generated_image_type("capture.jpg",b"\xff\xd8\xffjpeg"),"image/jpeg");
    }
}

fn respond_attachment(stream:&mut TcpStream,mut download:super::owner::attachments::AttachmentDownload)->io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(45)))?;
    let file_name=download.receipt.name.bytes().map(|byte|format!("%{byte:02X}")).collect::<String>();
    let content_type=download.preview_type.unwrap_or("application/octet-stream");
    let disposition=if download.preview_type.is_some(){"inline"}else{"attachment"};
    write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Disposition: {disposition}; filename=\"attachment\"; filename*=UTF-8''{file_name}\r\nX-Local-AI-SHA256: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\r\n",download.receipt.size,download.receipt.sha256)?;
    let copied=io::copy(&mut Read::by_ref(&mut download.file).take(download.receipt.size),stream)?;
    if copied!=download.receipt.size{return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"Attachment changed during download"));}
    Ok(())
}

fn respond_asset(stream: &mut TcpStream, asset: &crate::frontend_assets::FrontendAsset) -> io::Result<()> {
    write!(stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; font-src 'self' data:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n\r\n",
        asset.content_type, asset.bytes.len())?;
    stream.write_all(&asset.bytes)
}
