//! Paired-device inference forwarding. The grant never authorizes tools, chat
//! control, downloads, setup, or arbitrary upstream addresses. Responses stream
//! once; an interrupted generation is never replayed here.
use super::{OwnerApi, devices::DeviceAuthorization};
use crate::{
    native_inference_recipe::NativeInferenceRecipe, native_launch_authority::NativeLaunchAuthority,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

#[path = "device_inference/claims.rs"]
mod claims;
use std::sync::Arc;

type Reply = (u16, Value);
const MAX_ENVELOPE: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferenceRequest {
    #[serde(default)]
    action: Option<String>,
    agent_id: String,
    #[serde(default)]
    claim_id: String,
    #[serde(default)]
    conversation_id: String,
    method: String,
    path: String,
    /// Exact native request bytes encoded as a JSON string. Preserve whitespace
    /// and key order rather than rebuilding the stable prompt/tool payload.
    #[serde(default)]
    body: String,
}

pub(in crate::service) struct AuthorizedDeviceInference {
    claim: Option<Arc<claims::RemoteClaim>>,
    upstream: SocketAddr,
    method: String,
    path: String,
    body: Vec<u8>,
    bearer: Option<String>,
    conversation_id: String,
    timeout: Duration,
    max_response_bytes: usize,
}

fn valid_conversation(value:&str)->bool{value.len()<=512&&value.bytes().all(|byte|(32..=126).contains(&byte))}

fn allowed_route(method: &str, path: &str, body: &str) -> bool {
    match (method, path) {
        ("GET", "/health" | "/v1/models" | "/slots?fail_on_no_slot=1") => body.is_empty(),
        (
            "POST",
            "/v1/chat/completions"
            | "/v1/chat/completions/input_tokens"
            | "/tokenize"
            | "/apply-template",
        ) => serde_json::from_str::<Value>(body).is_ok_and(|v| v.is_object()),
        ("POST", "/v1/chat/completions/control") => {
            serde_json::from_str::<Value>(body).is_ok_and(|v| {
                matches!(
                    v["action"].as_str(),
                    Some("parent_preserve" | "parent_restore" | "continuation_preflight")
                )
            })
        }
        _ => false,
    }
}

impl OwnerApi {
    pub(in crate::service) fn device_inference_serve(
        &self,
        authorization: &DeviceAuthorization,
        body: &[u8],
        stream: &mut TcpStream,
    ) -> io::Result<()> {
        let prepared = if let Some((status, value)) =
            self.device_inference_session_control(authorization, body)
        {
            Err((status, value))
        } else {
            self.device_inference_prepare(authorization, body)
        };
        match prepared {
            Ok(request) => request.forward(stream),
            Err((status, value)) => {
                let bytes = serde_json::to_vec(&value).map_err(io::Error::other)?;
                write!(
                    stream,
                    "HTTP/1.1 {status} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                )?;
                stream.write_all(&bytes)?;
                stream.flush()
            }
        }
    }

    pub(in crate::service) fn device_inference_prepare(
        &self,
        authorization: &DeviceAuthorization,
        body: &[u8],
    ) -> Result<AuthorizedDeviceInference, Reply> {
        if !authorization.permissions.remote_inference {
            return Err((
                403,
                json!({"error":"This device is not allowed to use remote inference"}),
            ));
        }
        if body.len() > MAX_ENVELOPE {
            return Err((
                413,
                json!({"error":"Inference request exceeds the configured transport bound"}),
            ));
        }
        let request: InferenceRequest = serde_json::from_slice(body)
            .map_err(|_| (422, json!({"error":"Invalid device inference request"})))?;
        if !valid_conversation(&request.conversation_id){return Err((422,json!({"error":"Invalid native conversation header"})))}
        if request
            .action
            .as_deref()
            .is_some_and(|action| action != "forward")
            || !allowed_route(&request.method, &request.path, &request.body)
        {
            return Err((
                403,
                json!({"error":"This grant permits native inference routes only"}),
            ));
        }
        let claim = if request.method == "GET"
            && matches!(request.path.as_str(), "/health" | "/v1/models")
        {
            None
        } else {
            Some(self.inference_claim(authorization, &request.claim_id, &request.agent_id)?)
        };
        let ingress = self.chat_ingress().ok_or((
            503,
            json!({"error":"This device has no attached inference connector"}),
        ))?;
        let agent = ingress
            .coordinator
            .logical_agents()
            .map_err(|_| {
                (
                    503,
                    json!({"error":"Selected inference agents are unavailable"}),
                )
            })?
            .into_iter()
            .find(|a| a.agent_id == request.agent_id)
            .ok_or((404, json!({"error":"Select a configured inference agent"})))?;
        let selection = agent.launch_authority.clone().ok_or((
            409,
            json!({"error":"The selected inference agent is not enabled"}),
        ))?;
        let connection = agent
            .connection_id
            .clone()
            .unwrap_or_else(|| ingress.connection_id.clone());
        let authority = NativeLaunchAuthority::select(
            selection,
            self.host_id.clone(),
            agent.agent_id.clone(),
            connection,
            agent.model.clone(),
        )
        .map_err(|_| {
            (
                409,
                json!({"error":"The selected inference agent is unavailable"}),
            )
        })?;
        if !authority
            .inspect()
            .map_err(|_| {
                (
                    409,
                    json!({"error":"The selected inference agent is unavailable"}),
                )
            })?
            .enabled()
        {
            return Err((
                409,
                json!({"error":"Enable this inference agent before sharing it"}),
            ));
        }
        let pin = ingress
            .coordinator
            .effective_runtime_recipe(&agent.agent_id, agent.inference_recipe.sha256)
            .map_err(|_| {
                (
                    503,
                    json!({"error":"The selected inference transport is unavailable"}),
                )
            })?
            .unwrap_or(agent.inference_recipe);
        let bytes = crate::native_model_admission::pinned(&pin).map_err(|_| {
            (
                409,
                json!({"error":"The selected inference transport changed"}),
            )
        })?;
        let recipe: NativeInferenceRecipe = serde_json::from_slice(&bytes).map_err(|_| {
            (
                409,
                json!({"error":"The selected inference recipe is unavailable"}),
            )
        })?;
        if recipe.version != 1
            || recipe.selected_profile.id != agent.model.profile_id
            || recipe.profile.context_size != agent.model.context_tokens
            || !recipe.connector_address.ip().is_loopback()
        {
            return Err((
                409,
                json!({"error":"The selected native inference binding does not match this agent"}),
            ));
        }
        if request.body.len() > recipe.profile.transport_limits.max_request_bytes {
            return Err((
                413,
                json!({"error":"Native inference request is too large for the selected profile"}),
            ));
        }
        if request.method == "POST"
            && let Some(slot) = recipe.adapter.llama_cpp_slot
        {
            let parsed: Value = serde_json::from_str(&request.body)
                .map_err(|_| (422, json!({"error":"Invalid native inference body"})))?;
            if parsed
                .get("id_slot")
                .is_some_and(|id| id.as_u64() != Some(u64::from(slot)))
                || (matches!(
                    request.path.as_str(),
                    "/v1/chat/completions" | "/v1/chat/completions/input_tokens"
                ) && parsed.get("id_slot").is_none())
            {
                return Err((
                    409,
                    json!({"error":"The request names another inference slot"}),
                ));
            }
        }
        let bearer = recipe
            .profile
            .bearer_token_file
            .as_ref()
            .map(|path| std::fs::read_to_string(path))
            .transpose()
            .map_err(|_| {
                (
                    503,
                    json!({"error":"Inference connector credentials are unavailable"}),
                )
            })?
            .map(|text| text.trim().to_owned());
        if bearer
            .as_ref()
            .is_some_and(|token| token.is_empty() || token.bytes().any(|b| b.is_ascii_control()))
        {
            return Err((
                503,
                json!({"error":"Inference connector credential is invalid"}),
            ));
        }
        Ok(AuthorizedDeviceInference {
            claim,
            upstream: recipe.connector_address,
            method: request.method,
            path: request.path,
            body: request.body.into_bytes(),
            bearer,
            conversation_id:request.conversation_id,
            timeout: recipe.profile.request_timeout,
            max_response_bytes: recipe
                .profile
                .transport_limits
                .max_body_bytes
                .saturating_add(recipe.profile.transport_limits.max_response_header_bytes),
        })
    }
}

impl AuthorizedDeviceInference {
    /// Writes the upstream HTTP status/headers/body incrementally. Caller must
    /// not append a second HTTP/JSON response after an error once bytes begin.
    pub(in crate::service) fn forward(self, output: &mut dyn Write) -> io::Result<()> {
        let _operation = self.claim.as_ref().map(|claim| {
            claim
                .operation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        if let Some(claim) = &self.claim {
            claim.recheck()?;
        }
        let deadline = Instant::now() + self.timeout;
        let mut upstream =
            TcpStream::connect_timeout(&self.upstream, self.timeout.min(Duration::from_secs(10)))?;
        upstream.set_read_timeout(Some(Duration::from_millis(250)))?;
        upstream.set_write_timeout(Some(self.timeout))?;
        write!(
            upstream,
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n",
            self.method,
            self.path,
            self.upstream,
            self.body.len()
        )?;
        if let Some(bearer) = &self.bearer {
            write!(upstream, "Authorization: Bearer {bearer}\r\n")?;
        }
        if !self.conversation_id.is_empty(){write!(upstream,"X-Conversation-Id: {}\r\n",self.conversation_id)?;}
        upstream.write_all(b"\r\n")?;
        upstream.write_all(&self.body)?;
        upstream.flush()?;
        let mut buffer = [0u8; 16384];
        let mut total = 0usize;
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Remote inference response deadline reached; generation was not replayed",
                ));
            }
            match upstream.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > self.max_response_bytes {
                        return Err(io::Error::other(
                            "Remote inference response exceeded selected profile transport bound",
                        ));
                    }
                    output.write_all(&buffer[..n])?;
                    output.flush()?;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        sync::{Arc, Mutex, mpsc},
    };
    #[test]
    fn inference_grant_route_allowlist_cannot_reach_tools_or_host_control() {
        for path in [
            "/api/messages",
            "/api/stop",
            "/api/connections",
            "/api/native/owner",
            "http://other/v1/chat/completions",
            "/v1/chat/completions\r\nX: y",
        ] {
            assert!(!allowed_route("POST", path, "{}"));
        }
        assert!(valid_conversation("native-conversation-1"));assert!(!valid_conversation("x\r\nAuthorization: extra"));assert!(!valid_conversation(&"x".repeat(513)));
        assert!(allowed_route(
            "POST",
            "/v1/chat/completions",
            "{\"messages\":[]}"
        ));
        assert!(!allowed_route(
            "POST",
            "/v1/chat/completions/control",
            "{\"action\":\"shutdown\"}"
        ));
    }
    #[test]
    fn raw_inference_stream_preserves_exact_body_and_forwards_before_completion() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let retained = received.clone();
        let (first_tx, first_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            let mut length = 0;
            let mut conversation_seen=false;
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value)=line.strip_prefix("X-Conversation-Id: "){assert_eq!(value.trim(),"original-native-conversation");conversation_seen=true;}
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.trim().parse().unwrap();
                }
            }
            assert!(conversation_seen,"Native cache conversation header must survive relay");
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            *retained.lock().unwrap() = body;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: first\n\n").unwrap();
            socket.flush().unwrap();
            first_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("first SSE chunk must arrive before completion");
            socket.write_all(b"data: [DONE]\n\n").unwrap();
        });
        let exact = b"{ \"messages\" : [], \"stream\":true }".to_vec();
        let request = AuthorizedDeviceInference {
            claim: None,
            upstream: address,
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            body: exact.clone(),
            bearer: None,
            conversation_id:"original-native-conversation".into(),
            timeout: Duration::from_secs(2),
            max_response_bytes: 4096,
        };
        struct StreamingSink {
            bytes: Vec<u8>,
            first: Option<mpsc::Sender<()>>,
        }
        impl Write for StreamingSink {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.bytes.extend_from_slice(data);
                if self
                    .bytes
                    .windows(b"data: first".len())
                    .any(|w| w == b"data: first")
                {
                    if let Some(sender) = self.first.take() {
                        sender.send(()).unwrap();
                    }
                }
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut output = StreamingSink {
            bytes: Vec::new(),
            first: Some(first_tx),
        };
        request.forward(&mut output).unwrap();
        server.join().unwrap();
        assert_eq!(*received.lock().unwrap(), exact);
        let text = String::from_utf8(output.bytes).unwrap();
        assert!(text.contains("data: first"));
        assert!(text.ends_with("data: [DONE]\n\n"));
    }
}
