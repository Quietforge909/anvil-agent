use local_ai_core::Sha256Digest;
#[cfg(unix)]
use rustix::event::{PollFd, PollFlags, Timespec, poll};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use rustix::net::sockopt::socket_error;
#[cfg(unix)]
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnixSseLimits {
    pub max_request_bytes: usize,
    pub max_response_header_bytes: usize,
    pub max_chunk_line_bytes: usize,
    pub max_chunk_bytes: usize,
    pub max_event_bytes: usize,
    pub max_events: usize,
    pub max_body_bytes: usize,
}

impl Default for UnixSseLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: 4 * 1024 * 1024,
            max_response_header_bytes: 64 * 1024,
            max_chunk_line_bytes: 256,
            max_chunk_bytes: 4 * 1024 * 1024,
            max_event_bytes: 2 * 1024 * 1024,
            max_events: 262_144,
            max_body_bytes: 64 * 1024 * 1024,
        }
    }
}

impl UnixSseLimits {
    fn validate(self) -> Result<Self, UnixSseError> {
        if self.max_request_bytes == 0
            || self.max_response_header_bytes < 16
            || self.max_chunk_line_bytes < 3
            || self.max_chunk_bytes == 0
            || self.max_event_bytes == 0
            || self.max_events == 0
            || self.max_body_bytes == 0
        {
            return Err(UnixSseError::InvalidConfig(
                "all limits must be nonzero and protocol headers must have room",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixSseClientConfig {
    pub socket_path: PathBuf,
    pub request_timeout: Duration,
    pub poll_interval: Duration,
    pub limits: UnixSseLimits,
}

impl UnixSseClientConfig {
    #[cfg(unix)]
    fn validate(self) -> Result<Self, UnixSseError> {
        if !self.socket_path.is_absolute() {
            return Err(UnixSseError::InvalidConfig(
                "Unix socket path must be absolute",
            ));
        }
        if self.request_timeout.is_zero() || self.poll_interval.is_zero() {
            return Err(UnixSseError::InvalidConfig(
                "request timeout and poll interval must be nonzero",
            ));
        }
        self.limits.validate()?;
        Ok(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SseStreamResponse {
    pub status_code: u16,
    pub data_events: Vec<String>,
    pub body_bytes: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UnixJsonResponse {
    pub status_code: u16,
    pub body: Value,
    pub body_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnixEmptyResponse {
    pub status_code: u16,
    pub body_bytes: usize,
}

/// Actual transport identity, separate from model weights and prompt policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InferenceConnectorEndpoint {
    UnixSocket(PathBuf),
    LoopbackTcp(SocketAddr),
}

#[derive(Clone, Copy, Debug)]
pub struct ConnectorSseClientConfig {
    pub address: SocketAddr,
    pub request_timeout: Duration,
    pub poll_interval: Duration,
    pub limits: UnixSseLimits,
}

#[derive(Debug)]
struct BoundClientConfig {
    endpoint: InferenceConnectorEndpoint,
    request_timeout: Duration,
    poll_interval: Duration,
    limits: UnixSseLimits,
}

#[derive(Debug)]
pub struct UnixSseClient {
    config: BoundClientConfig,
    bearer_header: BearerHeader,
}

#[derive(Default)]
struct BearerHeader(String);
impl std::fmt::Debug for BearerHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl UnixSseClient {
    /// Create a bounded HTTP/SSE client for one private pathname Unix socket.
    ///
    /// # Errors
    ///
    /// Returns [`UnixSseError::InvalidConfig`] for unsafe or empty limits,
    /// relative socket paths, or zero timeouts.
    pub fn new(config: UnixSseClientConfig) -> Result<Self, UnixSseError> {
        #[cfg(unix)]
        {
            let config = config.validate()?;
            Ok(Self {
                config: BoundClientConfig {
                    endpoint: InferenceConnectorEndpoint::UnixSocket(config.socket_path),
                    request_timeout: config.request_timeout,
                    poll_interval: config.poll_interval,
                    limits: config.limits,
                },
                bearer_header: BearerHeader::default(),
            })
        }
        #[cfg(windows)]
        {
            let _ = config;
            Err(UnixSseError::InvalidConfig(
                "Select a native inference connector on Windows",
            ))
        }
    }

    /// Connect only to an explicitly configured local endpoint. SSH/WSL
    /// supervision and remote identity stay with the owner connector.
    pub fn new_connector(config: ConnectorSseClientConfig) -> Result<Self, UnixSseError> {
        if !config.address.ip().is_loopback() || config.address.port() == 0 {
            return Err(UnixSseError::InvalidConfig(
                "Inference connector must use a nonzero loopback address",
            ));
        }
        if config.request_timeout.is_zero() || config.poll_interval.is_zero() {
            return Err(UnixSseError::InvalidConfig(
                "request timeout and poll interval must be nonzero",
            ));
        }
        config.limits.validate()?;
        Ok(Self {
            config: BoundClientConfig {
                endpoint: InferenceConnectorEndpoint::LoopbackTcp(config.address),
                request_timeout: config.request_timeout,
                poll_interval: config.poll_interval,
                limits: config.limits,
            },
            bearer_header: BearerHeader::default(),
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> &InferenceConnectorEndpoint {
        &self.config.endpoint
    }

    /// Authenticate all generation and control routes without exposing credentials in Debug.
    pub fn set_bearer_token(&mut self, token: String) -> Result<(), UnixSseError> {
        if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(UnixSseError::InvalidConfig("invalid bearer credential"));
        }
        self.bearer_header.0 = format!("Authorization: Bearer {token}\r\n");
        Ok(())
    }

    /// Send one JSON POST and require a complete SSE stream ending in `[DONE]`.
    ///
    /// # Errors
    ///
    /// Returns an error for cancellation, timeout, I/O failure, invalid HTTP,
    /// unsupported response framing, malformed/oversized SSE, or a missing
    /// terminal event. Interrupted requests are never retried.
    pub fn post_json_stream(
        &self,
        route: &str,
        body: &Value,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SseStreamResponse, UnixSseError> {
        self.post_json_stream_inner(route, body, None, None, cancelled)
    }

    /// Send one JSON POST with an exact server-side conversation identifier.
    /// The identifier enables explicit, idempotent cancellation through the
    /// separate stream-control route.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::post_json_stream`] and rejects an
    /// identifier that is unsafe in an HTTP field value or URL query.
    pub fn post_json_stream_with_conversation_id(
        &self,
        route: &str,
        body: &Value,
        conversation_id: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SseStreamResponse, UnixSseError> {
        validate_conversation_id(conversation_id)?;
        self.post_json_stream_inner(route, body, Some(conversation_id), None, cancelled)
    }

    /// Send one identified JSON POST while passively reporting each complete
    /// non-terminal SSE data event as soon as it is decoded. Observation is
    /// synchronous and cannot alter the request or response bytes.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::post_json_stream_with_conversation_id`].
    pub fn post_json_stream_with_conversation_id_observed(
        &self,
        route: &str,
        body: &Value,
        conversation_id: &str,
        observe: &mut dyn FnMut(&str),
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SseStreamResponse, UnixSseError> {
        validate_conversation_id(conversation_id)?;
        self.post_json_stream_inner(route, body, Some(conversation_id), Some(observe), cancelled)
    }

    fn post_json_stream_inner(
        &self,
        route: &str,
        body: &Value,
        conversation_id: Option<&str>,
        observe: Option<&mut dyn FnMut(&str)>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SseStreamResponse, UnixSseError> {
        validate_route(route)?;
        let body = serde_json::to_vec(body).map_err(UnixSseError::EncodeRequest)?;
        if body.len() > self.config.limits.max_request_bytes {
            return Err(UnixSseError::RequestTooLarge {
                observed: body.len(),
                limit: self.config.limits.max_request_bytes,
            });
        }

        if cancelled() {
            return Err(UnixSseError::Cancelled);
        }
        let deadline = Instant::now()
            .checked_add(self.config.request_timeout)
            .ok_or(UnixSseError::InvalidConfig("request timeout overflows"))?;
        let stream = connect_bounded(
            &self.config.endpoint,
            deadline,
            self.config.poll_interval,
            cancelled,
        )?;
        stream
            .set_read_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        stream
            .set_write_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;

        let conversation_header = conversation_id
            .map(|value| format!("X-Conversation-Id: {value}\r\n"))
            .unwrap_or_default();
        let head = format!(
            "POST {route} HTTP/1.1\r\nHost: localhost\r\n{authorization}Content-Type: application/json\r\nAccept: text/event-stream\r\n{conversation_header}Connection: close\r\nContent-Length: {}\r\n\r\n",
            body.len(),
            authorization = self.bearer_header.0
        );
        let mut stream = stream;
        write_cancelled(&mut stream, head.as_bytes(), deadline, cancelled)?;
        write_cancelled(&mut stream, &body, deadline, cancelled)?;
        stream.flush().map_err(UnixSseError::Write)?;

        // Keep the streaming receive on the same TCP connection. On Windows,
        // poll a nonblocking socket rather than using a short blocking receive
        // timeout for every gap between streamed chunks.
        #[cfg(windows)]
        let read_poll_interval = {
            let ConnectorStream::Tcp(socket) = &stream;
            socket
                .set_read_timeout(None)
                .map_err(UnixSseError::ConfigureSocket)?;
            socket
                .set_nonblocking(true)
                .map_err(UnixSseError::ConfigureSocket)?;
            Some(self.config.poll_interval.min(Duration::from_millis(5)))
        };
        #[cfg(not(windows))]
        let read_poll_interval = None;

        // Generation can legitimately run longer than one request-timeout
        // interval when a local model is still producing tokens. Treat the
        // bound as an inactivity timeout once response bytes begin arriving;
        // the caller's cancellation callback retains the outer task deadline.
        let mut reader = PollingReader::new(
            stream,
            deadline,
            Some(self.config.request_timeout),
            cancelled,
        );
        reader.read_poll_interval = read_poll_interval;
        let header = reader.read_until(
            b"\r\n\r\n",
            self.config.limits.max_response_header_bytes,
            "response headers",
        )?;
        let parsed = parse_headers(&header)?;
        if !(200..300).contains(&parsed.status_code) {
            const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
            let mut error_limits = self.config.limits;
            error_limits.max_body_bytes = error_limits.max_body_bytes.min(MAX_ERROR_BODY_BYTES);
            error_limits.max_chunk_bytes = error_limits.max_chunk_bytes.min(MAX_ERROR_BODY_BYTES);
            let bytes = read_bounded_body(&mut reader, parsed.framing, error_limits)?;
            return Err(UnixSseError::HttpStatus {
                status: parsed.status_code,
                body_bytes: bytes.len(),
                body_sha256: Sha256Digest::hash(&bytes),
                diagnostic_code: safe_http_diagnostic_code(&bytes),
            });
        }
        let content_type = parsed
            .content_type
            .ok_or(UnixSseError::MissingContentType)?;
        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
        {
            return Err(UnixSseError::UnsupportedContentType(content_type));
        }

        let mut decoder = SseDecoder::new(self.config.limits, observe);
        match parsed.framing {
            BodyFraming::Chunked => read_chunked(&mut reader, &mut decoder)?,
            BodyFraming::ContentLength(length) => {
                if length > self.config.limits.max_body_bytes {
                    return Err(UnixSseError::BodyTooLarge {
                        observed: length,
                        limit: self.config.limits.max_body_bytes,
                    });
                }
                let bytes = reader.read_exact_bytes(length, "response body")?;
                decoder.feed(&bytes)?;
            }
            BodyFraming::UntilEof => {
                while let Some(bytes) = reader.read_some()? {
                    decoder.feed(&bytes)?;
                }
            }
        }
        decoder.finish(parsed.status_code)
    }

    /// Send one bounded JSON POST and decode one bounded JSON response.
    ///
    /// Non-success HTTP status codes are returned to the caller with their
    /// decoded body, matching [`Self::get_json`].
    ///
    /// # Errors
    ///
    /// Returns an error for cancellation, timeout, I/O failure, invalid HTTP,
    /// unsupported framing/content type, request/response overflow, or invalid
    /// JSON.
    pub fn post_json(
        &self,
        route: &str,
        body: &Value,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<UnixJsonResponse, UnixSseError> {
        validate_route(route)?;
        let body = serde_json::to_vec(body).map_err(UnixSseError::EncodeRequest)?;
        if body.len() > self.config.limits.max_request_bytes {
            return Err(UnixSseError::RequestTooLarge {
                observed: body.len(),
                limit: self.config.limits.max_request_bytes,
            });
        }
        if cancelled() {
            return Err(UnixSseError::Cancelled);
        }
        let deadline = Instant::now()
            .checked_add(self.config.request_timeout)
            .ok_or(UnixSseError::InvalidConfig("request timeout overflows"))?;
        let mut stream = connect_bounded(
            &self.config.endpoint,
            deadline,
            self.config.poll_interval,
            cancelled,
        )?;
        stream
            .set_read_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        stream
            .set_write_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        let head = format!(
            "POST {route} HTTP/1.1\r\nHost: localhost\r\n{authorization}Content-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len(),
            authorization = self.bearer_header.0
        );
        write_cancelled(&mut stream, head.as_bytes(), deadline, cancelled)?;
        write_cancelled(&mut stream, &body, deadline, cancelled)?;
        stream.flush().map_err(UnixSseError::Write)?;

        let mut reader = PollingReader::new(stream, deadline, None, cancelled);
        let header = reader.read_until(
            b"\r\n\r\n",
            self.config.limits.max_response_header_bytes,
            "response headers",
        )?;
        let parsed = parse_headers(&header)?;
        let content_type = parsed
            .content_type
            .ok_or(UnixSseError::MissingContentType)?;
        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err(UnixSseError::UnsupportedContentType(content_type));
        }
        let bytes = read_bounded_body(&mut reader, parsed.framing, self.config.limits)?;
        let body = serde_json::from_slice(&bytes).map_err(UnixSseError::DecodeJson)?;
        Ok(UnixJsonResponse {
            status_code: parsed.status_code,
            body,
            body_bytes: bytes.len(),
        })
    }

    /// Send one bounded JSON GET over the private Unix socket.
    ///
    /// Unlike the inference path, this returns non-success HTTP status codes to
    /// the caller so a supervisor can distinguish a loading `503` health reply
    /// from a ready `200` reply. Transport and framing errors still fail.
    ///
    /// # Errors
    ///
    /// Returns an error for cancellation, timeout, I/O failure, invalid HTTP,
    /// unsupported framing or content type, an oversized body, or invalid JSON.
    pub fn get_json(
        &self,
        route: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<UnixJsonResponse, UnixSseError> {
        validate_route(route)?;
        if cancelled() {
            return Err(UnixSseError::Cancelled);
        }
        let deadline = Instant::now()
            .checked_add(self.config.request_timeout)
            .ok_or(UnixSseError::InvalidConfig("request timeout overflows"))?;
        let mut stream = connect_bounded(
            &self.config.endpoint,
            deadline,
            self.config.poll_interval,
            cancelled,
        )?;
        stream
            .set_read_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        stream
            .set_write_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        let head = format!(
            "GET {route} HTTP/1.1\r\nHost: localhost\r\n{authorization}Accept: application/json\r\nConnection: close\r\n\r\n",
            authorization = self.bearer_header.0
        );
        write_cancelled(&mut stream, head.as_bytes(), deadline, cancelled)?;
        stream.flush().map_err(UnixSseError::Write)?;

        let mut reader = PollingReader::new(stream, deadline, None, cancelled);
        let header = reader.read_until(
            b"\r\n\r\n",
            self.config.limits.max_response_header_bytes,
            "response headers",
        )?;
        let parsed = parse_headers(&header)?;
        let content_type = parsed
            .content_type
            .ok_or(UnixSseError::MissingContentType)?;
        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err(UnixSseError::UnsupportedContentType(content_type));
        }
        let bytes = read_bounded_body(&mut reader, parsed.framing, self.config.limits)?;
        let body = serde_json::from_slice(&bytes).map_err(UnixSseError::DecodeJson)?;
        Ok(UnixJsonResponse {
            status_code: parsed.status_code,
            body,
            body_bytes: bytes.len(),
        })
    }

    /// Send one bounded DELETE and return its status after consuming an empty
    /// or bounded response body.
    ///
    /// # Errors
    ///
    /// Returns an error for cancellation, timeout, I/O failure, invalid HTTP,
    /// unsupported framing/content type, or an oversized body.
    pub fn delete_empty(
        &self,
        route: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<UnixEmptyResponse, UnixSseError> {
        validate_route(route)?;
        if cancelled() {
            return Err(UnixSseError::Cancelled);
        }
        let deadline = Instant::now()
            .checked_add(self.config.request_timeout)
            .ok_or(UnixSseError::InvalidConfig("request timeout overflows"))?;
        let mut stream = connect_bounded(
            &self.config.endpoint,
            deadline,
            self.config.poll_interval,
            cancelled,
        )?;
        stream
            .set_read_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        stream
            .set_write_timeout(Some(self.config.poll_interval))
            .map_err(UnixSseError::ConfigureSocket)?;
        let head = format!(
            "DELETE {route} HTTP/1.1\r\nHost: localhost\r\n{authorization}Accept: application/json\r\nConnection: close\r\n\r\n",
            authorization = self.bearer_header.0
        );
        write_cancelled(&mut stream, head.as_bytes(), deadline, cancelled)?;
        stream.flush().map_err(UnixSseError::Write)?;

        let mut reader = PollingReader::new(stream, deadline, None, cancelled);
        let header = reader.read_until(
            b"\r\n\r\n",
            self.config.limits.max_response_header_bytes,
            "response headers",
        )?;
        let parsed = parse_headers(&header)?;
        let content_type = parsed
            .content_type
            .ok_or(UnixSseError::MissingContentType)?;
        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err(UnixSseError::UnsupportedContentType(content_type));
        }
        let body = read_bounded_body(&mut reader, parsed.framing, self.config.limits)?;
        Ok(UnixEmptyResponse {
            status_code: parsed.status_code,
            body_bytes: body.len(),
        })
    }
}

enum ConnectorStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}
impl Read for ConnectorStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(output),
            Self::Tcp(stream) => stream.read(output),
        }
    }
}
impl Write for ConnectorStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(input),
            Self::Tcp(stream) => stream.write(input),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
            Self::Tcp(stream) => stream.flush(),
        }
    }
}
impl ConnectorStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.set_read_timeout(timeout),
            Self::Tcp(stream) => stream.set_read_timeout(timeout),
        }
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.set_write_timeout(timeout),
            Self::Tcp(stream) => stream.set_write_timeout(timeout),
        }
    }
}
fn connect_bounded(
    endpoint: &InferenceConnectorEndpoint,
    deadline: Instant,
    poll_interval: Duration,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ConnectorStream, UnixSseError> {
    match endpoint {
        InferenceConnectorEndpoint::UnixSocket(path) => {
            #[cfg(unix)]
            {
                connect_unix_bounded(path, deadline, poll_interval, cancelled)
                    .map(ConnectorStream::Unix)
            }
            #[cfg(windows)]
            {
                let _ = path;
                Err(UnixSseError::InvalidConfig(
                    "Unix socket transport is unavailable on this desktop",
                ))
            }
        }
        InferenceConnectorEndpoint::LoopbackTcp(address) => loop {
            if cancelled() {
                return Err(UnixSseError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(UnixSseError::Timeout);
            }
            let connected = TcpStream::connect_timeout(address, remaining.min(poll_interval));
            if cancelled() {
                return Err(UnixSseError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(UnixSseError::Timeout);
            }
            let stream = match connected {
                Ok(stream) => stream,
                // No request bytes were sent. Continue only a pending local
                // connection, bounded by the original deadline and cancellation.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(UnixSseError::Connect(error)),
            };
            stream
                .set_nodelay(true)
                .map_err(UnixSseError::ConfigureSocket)?;
            // Winsock documents a blocking SO_SNDTIMEO/SO_RCVTIMEO expiry
            // as an indeterminate connection, not a safe polling boundary.
            // All Windows phases (upload, count/control and SSE) must poll
            // nonblocking I/O; keep actual deadlines/cancellation above.
            #[cfg(windows)]
            stream.set_nonblocking(true).map_err(UnixSseError::ConfigureSocket)?;
            return Ok(ConnectorStream::Tcp(stream));
        },
    }
}

#[cfg(unix)]
fn connect_unix_bounded(
    path: &std::path::Path,
    deadline: Instant,
    poll_interval: Duration,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<UnixStream, UnixSseError> {
    let address = SocketAddrUnix::new(path).map_err(|error| UnixSseError::Connect(errno(error)))?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|error| UnixSseError::Connect(errno(error)))?;
    match connect(&socket, &address) {
        Ok(()) => {}
        Err(Errno::INPROGRESS | Errno::WOULDBLOCK | Errno::ALREADY) => loop {
            if cancelled() {
                return Err(UnixSseError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(UnixSseError::Timeout);
            }
            let wait = poll_interval.min(remaining);
            let timeout = Timespec::try_from(wait)
                .map_err(|_| UnixSseError::InvalidConfig("poll interval overflows"))?;
            let mut descriptors = [PollFd::new(
                &socket,
                PollFlags::OUT | PollFlags::ERR | PollFlags::HUP,
            )];
            match poll(&mut descriptors, Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => {}
                Ok(_) => match socket_error(&socket)
                    .map_err(|error| UnixSseError::Connect(errno(error)))?
                {
                    Ok(()) => break,
                    Err(error) => return Err(UnixSseError::Connect(errno(error))),
                },
                Err(error) => return Err(UnixSseError::Connect(errno(error))),
            }
        },
        Err(error) => return Err(UnixSseError::Connect(errno(error))),
    }
    let stream = UnixStream::from(socket);
    stream
        .set_nonblocking(false)
        .map_err(UnixSseError::ConfigureSocket)?;
    Ok(stream)
}

#[cfg(unix)]
fn errno(error: Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

fn validate_route(route: &str) -> Result<(), UnixSseError> {
    if !route.starts_with('/')
        || route.is_empty()
        || route
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(UnixSseError::InvalidRoute);
    }
    Ok(())
}

fn validate_conversation_id(value: &str) -> Result<(), UnixSseError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err(UnixSseError::InvalidConversationId);
    }
    Ok(())
}

fn write_cancelled(
    stream: &mut ConnectorStream,
    mut bytes: &[u8],
    deadline: Instant,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), UnixSseError> {
    while !bytes.is_empty() {
        if cancelled() {
            return Err(UnixSseError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(UnixSseError::Timeout);
        }
        match stream.write(bytes) {
            Ok(0) => return Err(UnixSseError::WriteZero),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if is_retryable(&error) => {
                #[cfg(windows)]
                std::thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())));
            }
            Err(error) => return Err(UnixSseError::Write(error)),
        }
    }
    Ok(())
}

fn is_retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

struct PollingReader<'a> {
    stream: ConnectorStream,
    pending: Vec<u8>,
    deadline: Instant,
    progress_timeout: Option<Duration>,
    read_poll_interval: Option<Duration>,
    cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> PollingReader<'a> {
    fn new(
        stream: ConnectorStream,
        deadline: Instant,
        progress_timeout: Option<Duration>,
        cancelled: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        Self {
            stream,
            pending: Vec::new(),
            deadline,
            progress_timeout,
            read_poll_interval: if cfg!(windows) {Some(Duration::from_millis(5))} else {None},
            cancelled,
        }
    }

    fn read_until(
        &mut self,
        delimiter: &[u8],
        limit: usize,
        part: &'static str,
    ) -> Result<Vec<u8>, UnixSseError> {
        loop {
            if let Some(position) = find_bytes(&self.pending, delimiter) {
                let end = position + delimiter.len();
                if end > limit {
                    return Err(UnixSseError::PartTooLarge { part, limit });
                }
                let rest = self.pending.split_off(end);
                let result = std::mem::replace(&mut self.pending, rest);
                return Ok(result);
            }
            if self.pending.len() >= limit {
                return Err(UnixSseError::PartTooLarge { part, limit });
            }
            let bytes = self.read_from_socket()?;
            let Some(bytes) = bytes else {
                return Err(UnixSseError::UnexpectedEof(part));
            };
            self.pending.extend_from_slice(&bytes);
        }
    }

    fn read_exact_bytes(
        &mut self,
        length: usize,
        part: &'static str,
    ) -> Result<Vec<u8>, UnixSseError> {
        while self.pending.len() < length {
            let Some(bytes) = self.read_from_socket()? else {
                return Err(UnixSseError::UnexpectedEof(part));
            };
            self.pending.extend_from_slice(&bytes);
        }
        let rest = self.pending.split_off(length);
        Ok(std::mem::replace(&mut self.pending, rest))
    }

    fn read_some(&mut self) -> Result<Option<Vec<u8>>, UnixSseError> {
        if !self.pending.is_empty() {
            return Ok(Some(std::mem::take(&mut self.pending)));
        }
        self.read_from_socket()
    }

    fn read_from_socket(&mut self) -> Result<Option<Vec<u8>>, UnixSseError> {
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            if (self.cancelled)() {
                return Err(UnixSseError::Cancelled);
            }
            if Instant::now() >= self.deadline {
                return Err(UnixSseError::Timeout);
            }
            match self.stream.read(&mut buffer) {
                Ok(0) => return Ok(None),
                Ok(count) => {
                    buffer.truncate(count);
                    if let Some(timeout) = self.progress_timeout {
                        self.deadline = Instant::now()
                            .checked_add(timeout)
                            .ok_or(UnixSseError::InvalidConfig("progress timeout overflows"))?;
                    }
                    return Ok(Some(buffer));
                }
                Err(error) if is_retryable(&error) => {
                    if let Some(interval) = self.read_poll_interval {
                        let remaining = self.deadline.saturating_duration_since(Instant::now());
                        std::thread::sleep(interval.min(remaining));
                    }
                }
                Err(error) => return Err(UnixSseError::Read(error)),
            }
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[derive(Debug)]
struct ParsedHeaders {
    status_code: u16,
    content_type: Option<String>,
    framing: BodyFraming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BodyFraming {
    Chunked,
    ContentLength(usize),
    UntilEof,
}

fn parse_headers(bytes: &[u8]) -> Result<ParsedHeaders, UnixSseError> {
    let text = std::str::from_utf8(bytes).map_err(|_| UnixSseError::InvalidHeaders)?;
    let mut lines = text
        .strip_suffix("\r\n\r\n")
        .ok_or(UnixSseError::InvalidHeaders)?
        .split("\r\n");
    let status_line = lines.next().ok_or(UnixSseError::InvalidHeaders)?;
    let mut status_parts = status_line.split_ascii_whitespace();
    let version = status_parts.next().ok_or(UnixSseError::InvalidHeaders)?;
    let status = status_parts.next().ok_or(UnixSseError::InvalidHeaders)?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(UnixSseError::InvalidHeaders);
    }
    let status_code = status
        .parse::<u16>()
        .map_err(|_| UnixSseError::InvalidHeaders)?;
    if !(100..=599).contains(&status_code) {
        return Err(UnixSseError::InvalidHeaders);
    }

    let mut content_type = None;
    let mut transfer_encoding = None;
    let mut content_length = None;
    for line in lines {
        if line.is_empty() || line.starts_with([' ', '\t']) {
            return Err(UnixSseError::InvalidHeaders);
        }
        let (name, value) = line.split_once(':').ok_or(UnixSseError::InvalidHeaders)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(UnixSseError::InvalidHeaders);
        }
        let value = value.trim();
        if value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(UnixSseError::InvalidHeaders);
        }
        if name.eq_ignore_ascii_case("content-type") {
            set_once(&mut content_type, value.to_owned())?;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            set_once(&mut transfer_encoding, value.to_owned())?;
        } else if name.eq_ignore_ascii_case("content-length") {
            let length = value
                .parse::<usize>()
                .map_err(|_| UnixSseError::InvalidHeaders)?;
            set_once(&mut content_length, length)?;
        }
    }

    let framing = match (transfer_encoding, content_length) {
        (Some(encoding), None) if encoding.eq_ignore_ascii_case("chunked") => BodyFraming::Chunked,
        (Some(_), None) => return Err(UnixSseError::UnsupportedTransferEncoding),
        (None, Some(length)) => BodyFraming::ContentLength(length),
        (None, None) => BodyFraming::UntilEof,
        (Some(_), Some(_)) => return Err(UnixSseError::AmbiguousBodyFraming),
    };
    Ok(ParsedHeaders {
        status_code,
        content_type,
        framing,
    })
}

fn safe_http_diagnostic_code(bytes: &[u8]) -> Option<String> {
    let body: Value = serde_json::from_slice(bytes).ok()?;
    let error = body.get("error").unwrap_or(&body);
    ["code", "type"]
        .into_iter()
        .filter_map(|key| error.get(key).and_then(Value::as_str))
        .find(|value| {
            !value.is_empty()
                && value.len() <= 80
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
                })
        })
        .map(str::to_owned)
}

fn set_once<T>(target: &mut Option<T>, value: T) -> Result<(), UnixSseError> {
    if target.replace(value).is_some() {
        return Err(UnixSseError::DuplicateHeader);
    }
    Ok(())
}

fn read_chunked(
    reader: &mut PollingReader<'_>,
    decoder: &mut SseDecoder,
) -> Result<(), UnixSseError> {
    loop {
        let line = reader.read_until(
            b"\r\n",
            decoder.limits.max_chunk_line_bytes,
            "chunk-size line",
        )?;
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or(UnixSseError::InvalidChunk)?;
        let size_text = line
            .split(|byte| *byte == b';')
            .next()
            .ok_or(UnixSseError::InvalidChunk)?;
        let size_text = std::str::from_utf8(size_text).map_err(|_| UnixSseError::InvalidChunk)?;
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(UnixSseError::InvalidChunk);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| UnixSseError::InvalidChunk)?;
        if size == 0 {
            let mut trailer_bytes = 0_usize;
            loop {
                let trailer = reader.read_until(
                    b"\r\n",
                    decoder.limits.max_response_header_bytes,
                    "chunk trailer",
                )?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
                trailer_bytes =
                    trailer_bytes
                        .checked_add(trailer.len())
                        .ok_or(UnixSseError::PartTooLarge {
                            part: "chunk trailers",
                            limit: decoder.limits.max_response_header_bytes,
                        })?;
                if trailer_bytes > decoder.limits.max_response_header_bytes {
                    return Err(UnixSseError::PartTooLarge {
                        part: "chunk trailers",
                        limit: decoder.limits.max_response_header_bytes,
                    });
                }
                if !trailer.contains(&b':') {
                    return Err(UnixSseError::InvalidChunk);
                }
            }
        }
        if size > decoder.limits.max_chunk_bytes {
            return Err(UnixSseError::ChunkTooLarge {
                observed: size,
                limit: decoder.limits.max_chunk_bytes,
            });
        }
        let bytes = reader.read_exact_bytes(size, "chunk data")?;
        let ending = reader.read_exact_bytes(2, "chunk terminator")?;
        if ending != b"\r\n" {
            return Err(UnixSseError::InvalidChunk);
        }
        decoder.feed(&bytes)?;
    }
}

fn read_bounded_body(
    reader: &mut PollingReader<'_>,
    framing: BodyFraming,
    limits: UnixSseLimits,
) -> Result<Vec<u8>, UnixSseError> {
    match framing {
        BodyFraming::ContentLength(length) => {
            if length > limits.max_body_bytes {
                return Err(UnixSseError::BodyTooLarge {
                    observed: length,
                    limit: limits.max_body_bytes,
                });
            }
            reader.read_exact_bytes(length, "response body")
        }
        BodyFraming::UntilEof => {
            let mut body = Vec::new();
            while let Some(bytes) = reader.read_some()? {
                append_bounded(&mut body, &bytes, limits.max_body_bytes)?;
            }
            Ok(body)
        }
        BodyFraming::Chunked => read_chunked_body(reader, limits),
    }
}

fn read_chunked_body(
    reader: &mut PollingReader<'_>,
    limits: UnixSseLimits,
) -> Result<Vec<u8>, UnixSseError> {
    let mut body = Vec::new();
    loop {
        let line = reader.read_until(b"\r\n", limits.max_chunk_line_bytes, "chunk-size line")?;
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or(UnixSseError::InvalidChunk)?;
        let size_text = line
            .split(|byte| *byte == b';')
            .next()
            .ok_or(UnixSseError::InvalidChunk)?;
        let size_text = std::str::from_utf8(size_text).map_err(|_| UnixSseError::InvalidChunk)?;
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(UnixSseError::InvalidChunk);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| UnixSseError::InvalidChunk)?;
        if size == 0 {
            read_chunk_trailers(reader, limits.max_response_header_bytes)?;
            return Ok(body);
        }
        if size > limits.max_chunk_bytes {
            return Err(UnixSseError::ChunkTooLarge {
                observed: size,
                limit: limits.max_chunk_bytes,
            });
        }
        let bytes = reader.read_exact_bytes(size, "chunk data")?;
        let ending = reader.read_exact_bytes(2, "chunk terminator")?;
        if ending != b"\r\n" {
            return Err(UnixSseError::InvalidChunk);
        }
        append_bounded(&mut body, &bytes, limits.max_body_bytes)?;
    }
}

fn read_chunk_trailers(reader: &mut PollingReader<'_>, limit: usize) -> Result<(), UnixSseError> {
    let mut bytes = 0_usize;
    loop {
        let trailer = reader.read_until(b"\r\n", limit, "chunk trailer")?;
        if trailer == b"\r\n" {
            return Ok(());
        }
        bytes = bytes
            .checked_add(trailer.len())
            .ok_or(UnixSseError::PartTooLarge {
                part: "chunk trailers",
                limit,
            })?;
        if bytes > limit {
            return Err(UnixSseError::PartTooLarge {
                part: "chunk trailers",
                limit,
            });
        }
        if !trailer.contains(&b':') {
            return Err(UnixSseError::InvalidChunk);
        }
    }
}

fn append_bounded(body: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), UnixSseError> {
    let observed = body
        .len()
        .checked_add(bytes.len())
        .ok_or(UnixSseError::BodyTooLarge {
            observed: usize::MAX,
            limit,
        })?;
    if observed > limit {
        return Err(UnixSseError::BodyTooLarge { observed, limit });
    }
    body.extend_from_slice(bytes);
    Ok(())
}

struct SseDecoder<'observer> {
    limits: UnixSseLimits,
    pending_line: Vec<u8>,
    event_data: Vec<String>,
    data_events: Vec<String>,
    body_bytes: usize,
    terminal_seen: bool,
    observe: Option<&'observer mut dyn FnMut(&str)>,
}

impl<'observer> SseDecoder<'observer> {
    fn new(limits: UnixSseLimits, observe: Option<&'observer mut dyn FnMut(&str)>) -> Self {
        Self {
            limits,
            pending_line: Vec::new(),
            event_data: Vec::new(),
            data_events: Vec::new(),
            body_bytes: 0,
            terminal_seen: false,
            observe,
        }
    }

    fn feed(&mut self, bytes: &[u8]) -> Result<(), UnixSseError> {
        self.body_bytes =
            self.body_bytes
                .checked_add(bytes.len())
                .ok_or(UnixSseError::BodyTooLarge {
                    observed: usize::MAX,
                    limit: self.limits.max_body_bytes,
                })?;
        if self.body_bytes > self.limits.max_body_bytes {
            return Err(UnixSseError::BodyTooLarge {
                observed: self.body_bytes,
                limit: self.limits.max_body_bytes,
            });
        }
        self.pending_line.extend_from_slice(bytes);
        if self.pending_line.len() > self.limits.max_event_bytes
            && !self.pending_line.contains(&b'\n')
        {
            return Err(UnixSseError::EventTooLarge {
                limit: self.limits.max_event_bytes,
            });
        }
        while let Some(position) = self.pending_line.iter().position(|byte| *byte == b'\n') {
            let rest = self.pending_line.split_off(position + 1);
            let mut line = std::mem::replace(&mut self.pending_line, rest);
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.line(&line)?;
        }
        Ok(())
    }

    fn line(&mut self, line: &[u8]) -> Result<(), UnixSseError> {
        if line.len() > self.limits.max_event_bytes {
            return Err(UnixSseError::EventTooLarge {
                limit: self.limits.max_event_bytes,
            });
        }
        if line.is_empty() {
            return self.dispatch();
        }
        if line.starts_with(b":") {
            return Ok(());
        }
        let Some(mut value) = line.strip_prefix(b"data:") else {
            return Ok(());
        };
        if value.first() == Some(&b' ') {
            value = &value[1..];
        }
        let value = std::str::from_utf8(value).map_err(|_| UnixSseError::InvalidEventUtf8)?;
        let current = self.event_data.iter().map(String::len).sum::<usize>();
        let projected = current
            .checked_add(value.len())
            .and_then(|count| count.checked_add(self.event_data.len()))
            .ok_or(UnixSseError::EventTooLarge {
                limit: self.limits.max_event_bytes,
            })?;
        if projected > self.limits.max_event_bytes {
            return Err(UnixSseError::EventTooLarge {
                limit: self.limits.max_event_bytes,
            });
        }
        self.event_data.push(value.to_owned());
        Ok(())
    }

    fn dispatch(&mut self) -> Result<(), UnixSseError> {
        if self.event_data.is_empty() {
            return Ok(());
        }
        let data = self.event_data.join("\n");
        self.event_data.clear();
        if self.terminal_seen {
            return Err(UnixSseError::DataAfterDone);
        }
        if data == "[DONE]" {
            self.terminal_seen = true;
            return Ok(());
        }
        if self.data_events.len() >= self.limits.max_events {
            return Err(UnixSseError::TooManyEvents {
                limit: self.limits.max_events,
            });
        }
        if let Some(observe) = &mut self.observe {
            observe(&data);
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&data)
            && value.get("error").is_some_and(|error| !error.is_null())
        {
            // OpenAI-compatible servers can send an error inside HTTP 200 and
            // close without [DONE]. Keep it a failed request, with a bounded
            // diagnostic rather than incorrectly blaming a truncated socket.
            let diagnostic_code = if value["error"]["message"].as_str().is_some_and(|message| {
                message.contains("does not match the expected peg-native format")
            }) {
                Some("peg_native_format".to_owned())
            } else {
                safe_http_diagnostic_code(data.as_bytes())
            };
            return Err(UnixSseError::StreamError {
                event_sha256: Sha256Digest::hash(data.as_bytes()),
                diagnostic_code,
            });
        }
        self.data_events.push(data);
        Ok(())
    }

    fn finish(self, status_code: u16) -> Result<SseStreamResponse, UnixSseError> {
        if !self.pending_line.is_empty() || !self.event_data.is_empty() {
            return Err(UnixSseError::TruncatedEvent);
        }
        if !self.terminal_seen {
            return Err(UnixSseError::MissingDone);
        }
        Ok(SseStreamResponse {
            status_code,
            data_events: self.data_events,
            body_bytes: self.body_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum UnixSseError {
    #[error("invalid Unix SSE client configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid HTTP request route")]
    InvalidRoute,
    #[error("invalid inference conversation identifier")]
    InvalidConversationId,
    #[error("failed to encode request JSON: {0}")]
    EncodeRequest(serde_json::Error),
    #[error("failed to decode response JSON: {0}")]
    DecodeJson(serde_json::Error),
    #[error("request body has {observed} bytes, exceeding limit {limit}")]
    RequestTooLarge { observed: usize, limit: usize },
    #[error("failed to connect to private inference socket: {0}")]
    Connect(io::Error),
    #[error("failed to configure private inference socket: {0}")]
    ConfigureSocket(io::Error),
    #[error("request was cancelled")]
    Cancelled,
    #[error("request timed out")]
    Timeout,
    #[error("failed to write inference request: {0}")]
    Write(io::Error),
    #[error("inference socket accepted a zero-byte write")]
    WriteZero,
    #[error("failed to read inference response: {0}")]
    Read(io::Error),
    #[error("unexpected EOF while reading {0}")]
    UnexpectedEof(&'static str),
    #[error("{part} exceeded byte limit {limit}")]
    PartTooLarge { part: &'static str, limit: usize },
    #[error("invalid HTTP response headers")]
    InvalidHeaders,
    #[error("duplicate singleton HTTP response header")]
    DuplicateHeader,
    #[error("HTTP response omitted Content-Type")]
    MissingContentType,
    #[error(
        "HTTP status {status} is not successful (bounded body: {body_bytes} bytes, sha256 {body_sha256}, diagnostic code {diagnostic_code:?})"
    )]
    HttpStatus {
        status: u16,
        body_bytes: usize,
        body_sha256: Sha256Digest,
        diagnostic_code: Option<String>,
    },
    #[error("unsupported response Content-Type: {0}")]
    UnsupportedContentType(String),
    #[error("unsupported Transfer-Encoding")]
    UnsupportedTransferEncoding,
    #[error("response declared both Transfer-Encoding and Content-Length")]
    AmbiguousBodyFraming,
    #[error("invalid HTTP chunk framing")]
    InvalidChunk,
    #[error("HTTP chunk has {observed} bytes, exceeding limit {limit}")]
    ChunkTooLarge { observed: usize, limit: usize },
    #[error("response body has {observed} bytes, exceeding limit {limit}")]
    BodyTooLarge { observed: usize, limit: usize },
    #[error("SSE event exceeds byte limit {limit}")]
    EventTooLarge { limit: usize },
    #[error("SSE event contains invalid UTF-8")]
    InvalidEventUtf8,
    #[error("SSE stream exceeded event limit {limit}")]
    TooManyEvents { limit: usize },
    #[error("SSE stream sent data after [DONE]")]
    DataAfterDone,
    #[error("SSE stream ended in a partial event")]
    TruncatedEvent,
    #[error("SSE stream ended without [DONE]")]
    MissingDone,
    #[error(
        "inference server returned an SSE error (sha256 {event_sha256}, diagnostic code {diagnostic_code:?})"
    )]
    StreamError {
        event_sha256: Sha256Digest,
        diagnostic_code: Option<String>,
    },
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::{io::BufRead, net::TcpListener, thread};

    #[test]
    fn windows_tcp_stream_waits_across_chunk_gaps_on_the_same_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = io::BufReader::new(&mut socket);
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = [0; 2];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"{}");
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"step\":1}\n\n").unwrap();
            thread::sleep(Duration::from_millis(125));
            socket.write_all(b"data: {\"step\":2}\n").unwrap();
            thread::sleep(Duration::from_millis(125));
            socket.write_all(b"\ndata: [DONE]\n\n").unwrap();
        });
        let client = UnixSseClient::new_connector(ConnectorSseClientConfig {
            address,
            request_timeout: Duration::from_secs(3),
            poll_interval: Duration::from_millis(10),
            limits: UnixSseLimits::default(),
        }).unwrap();
        let response = client.post_json_stream("/chat", &serde_json::json!({}), &mut || false).unwrap();
        assert_eq!(response.data_events, ["{\"step\":1}", "{\"step\":2}"]);
        server.join().unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        SseDecoder, UnixSseClient, UnixSseClientConfig, UnixSseError, UnixSseLimits, parse_headers,
    };
    use local_ai_core::Sha256Digest;
    use proptest::prelude::*;
    use serde_json::json;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    fn client(temp: &TempDir) -> UnixSseClient {
        UnixSseClient::new(UnixSseClientConfig {
            socket_path: temp.path().join("inference.sock"),
            request_timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(10),
            limits: UnixSseLimits::default(),
        })
        .expect("valid client")
    }

    fn serve_once(temp: &TempDir, response: &'static [u8]) -> thread::JoinHandle<Vec<u8>> {
        let path = temp.path().join("inference.sock");
        let listener = UnixListener::bind(path).expect("bind fixture");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept fixture request");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            loop {
                let count = stream.read(&mut buffer).expect("read fixture request");
                assert_ne!(count, 0, "request ended before complete body");
                request.extend_from_slice(&buffer[..count]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let header_end = header_end + 4;
                let headers = std::str::from_utf8(&request[..header_end]).expect("request headers");
                let content_length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .expect("content length")
                    .trim()
                    .parse::<usize>()
                    .expect("numeric content length");
                if request.len() >= header_end + content_length {
                    break;
                }
            }
            for part in response.chunks(3) {
                stream.write_all(part).expect("write fragmented response");
            }
            request
        })
    }

    fn serve_get_once(temp: &TempDir, response: Vec<u8>) -> thread::JoinHandle<Vec<u8>> {
        let path = temp.path().join("inference.sock");
        let listener = UnixListener::bind(path).expect("bind fixture");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept fixture request");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).expect("read fixture request");
                assert_ne!(count, 0, "request ended before headers");
                request.extend_from_slice(&buffer[..count]);
            }
            for part in response.chunks(3) {
                stream.write_all(part).expect("write fragmented response");
            }
            request
        })
    }

    #[test]
    fn chunked_stream_round_trips_fragmented_http_and_sse() {
        let temp = TempDir::new().expect("tempdir");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\nB\r\ndata: {\"a\":\r\nC\r\n1}\n\ndata: [D\r\n6\r\nONE]\n\n\r\n0\r\n\r\n";
        let server = serve_once(&temp, response);
        let result = client(&temp)
            .post_json_stream(
                "/v1/chat/completions",
                &json!({"stream": true}),
                &mut || false,
            )
            .expect("valid fragmented stream");
        assert_eq!(result.status_code, 200);
        assert_eq!(result.data_events, ["{\"a\":1}"]);
        assert!(result.body_bytes > 0);
        let request = server.join().expect("fixture server");
        let request = String::from_utf8(request).expect("UTF-8 request");
        assert!(request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
        assert!(request.ends_with("{\"stream\":true}"));
    }

    #[test]
    fn content_length_stream_is_accepted() {
        let temp = TempDir::new().expect("tempdir");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 30\r\n\r\ndata: {\"ok\":1}\n\ndata: [DONE]\n\n";
        let server = serve_once(&temp, response);
        let result = client(&temp)
            .post_json_stream("/chat", &json!({}), &mut || false)
            .expect("content length stream");
        assert_eq!(result.data_events, ["{\"ok\":1}"]);
        server.join().expect("fixture server");
    }

    #[test]
    fn non_success_stream_retains_only_bounded_safe_diagnostics() {
        let temp = TempDir::new().expect("tempdir");
        let body =
            b"{\"error\":{\"code\":\"context_length_exceeded\",\"message\":\"secret-in-error\"}}";
        let response = b"HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":{\"code\":\"context_length_exceeded\",\"message\":\"secret-in-error\"}}";
        let server = serve_once(&temp, response);
        let error = client(&temp)
            .post_json_stream("/chat", &json!({}), &mut || false)
            .expect_err("non-success stream must fail");
        assert!(matches!(
            &error,
            UnixSseError::HttpStatus {
                status: 400,
                body_bytes,
                body_sha256,
                diagnostic_code: Some(code),
            } if *body_bytes == body.len()
                && *body_sha256 == Sha256Digest::hash(body)
                && code == "context_length_exceeded"
        ));
        let display = error.to_string();
        assert!(!display.contains("secret-in-error"));
        assert!(display.contains("context_length_exceeded"));
        server.join().expect("fixture server");
    }

    #[test]
    fn conversation_header_and_idempotent_delete_are_exact() {
        let temp = TempDir::new().expect("tempdir");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 30\r\n\r\ndata: {\"ok\":1}\n\ndata: [DONE]\n\n";
        let server = serve_once(&temp, response);
        let result = client(&temp)
            .post_json_stream_with_conversation_id(
                "/chat",
                &json!({}),
                "019c-session-1",
                &mut || false,
            )
            .expect("conversation stream");
        assert_eq!(result.data_events, ["{\"ok\":1}"]);
        let request =
            String::from_utf8(server.join().expect("fixture server")).expect("UTF-8 request");
        assert!(request.contains("\r\nX-Conversation-Id: 019c-session-1\r\n"));

        fs::remove_file(temp.path().join("inference.sock")).expect("remove first fixture socket");
        let response = b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n";
        let server = serve_get_once(&temp, response.to_vec());
        let result = client(&temp)
            .delete_empty("/v1/stream?conv_id=019c-session-1", &mut || false)
            .expect("idempotent stream delete");
        assert_eq!(result.status_code, 204);
        assert_eq!(result.body_bytes, 0);
        let request =
            String::from_utf8(server.join().expect("fixture server")).expect("UTF-8 request");
        assert!(request.starts_with("DELETE /v1/stream?conv_id=019c-session-1 HTTP/1.1\r\n"));
    }

    #[test]
    fn identified_stream_observer_receives_each_data_event_before_completion() {
        let temp = TempDir::new().expect("tempdir");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 56\r\n\r\ndata: {\"delta\":\"a\"}\n\ndata: {\"delta\":\"b\"}\n\ndata: [DONE]\n\n";
        let server = serve_once(&temp, response);
        let mut observed = Vec::new();
        let result = client(&temp)
            .post_json_stream_with_conversation_id_observed(
                "/chat",
                &json!({}),
                "019c-observed",
                &mut |event| observed.push(event.to_owned()),
                &mut || false,
            )
            .expect("observed conversation stream");
        assert_eq!(observed, result.data_events);
        assert_eq!(observed, ["{\"delta\":\"a\"}", "{\"delta\":\"b\"}"]);
        server.join().expect("fixture server");
    }

    #[test]
    fn unsafe_conversation_identifier_fails_before_socket_access() {
        let temp = TempDir::new().expect("tempdir");
        let error = client(&temp)
            .post_json_stream_with_conversation_id(
                "/chat",
                &json!({}),
                "bad\r\nInjected: yes",
                &mut || false,
            )
            .expect_err("header injection rejected");
        assert!(matches!(error, UnixSseError::InvalidConversationId));
    }

    #[test]
    fn json_health_returns_loading_and_ready_status_without_retry() {
        for (status, body) in [
            (503, "{\"error\":\"loading\"}"),
            (200, "{\"status\":\"ok\"}"),
        ] {
            let temp = TempDir::new().expect("tempdir");
            let response = format!(
                "HTTP/1.1 {status} State\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let server = serve_get_once(&temp, response.into_bytes());
            let result = client(&temp)
                .get_json("/health", &mut || false)
                .expect("bounded health response");
            assert_eq!(result.status_code, status);
            assert_eq!(result.body_bytes, body.len());
            let request =
                String::from_utf8(server.join().expect("fixture server")).expect("UTF-8 request");
            assert!(request.starts_with("GET /health HTTP/1.1\r\n"));
        }
    }

    #[test]
    fn bounded_json_post_round_trips_exact_body() {
        let temp = TempDir::new().expect("tempdir");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 19\r\n\r\n{\"input_tokens\":11}";
        let server = serve_once(&temp, response);
        let result = client(&temp)
            .post_json(
                "/v1/chat/completions/input_tokens",
                &json!({"messages": [{"role": "user", "content": "hello"}]}),
                &mut || false,
            )
            .expect("bounded JSON POST");
        assert_eq!(result.status_code, 200);
        assert_eq!(result.body, json!({"input_tokens": 11}));
        let request =
            String::from_utf8(server.join().expect("fixture server")).expect("UTF-8 request");
        assert!(request.starts_with("POST /v1/chat/completions/input_tokens HTTP/1.1\r\n"));
        assert!(request.ends_with("{\"messages\":[{\"content\":\"hello\",\"role\":\"user\"}]}"));
    }

    #[test]
    fn chunked_json_health_is_bounded_and_decoded() {
        let temp = TempDir::new().expect("tempdir");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"status\r\n7\r\n\":\"ok\"}\r\n0\r\n\r\n";
        let server = serve_get_once(&temp, response.to_vec());
        let result = client(&temp)
            .get_json("/health", &mut || false)
            .expect("chunked health response");
        assert_eq!(result.status_code, 200);
        assert_eq!(result.body, json!({"status": "ok"}));
        server.join().expect("fixture server");
    }

    #[test]
    fn timeout_poll_can_cancel_silent_server() {
        let temp = TempDir::new().expect("tempdir");
        let path = temp.path().join("inference.sock");
        let listener = UnixListener::bind(path).expect("bind fixture");
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept request");
            thread::sleep(Duration::from_millis(150));
        });
        let mut polls = 0_u8;
        let error = client(&temp)
            .post_json_stream("/chat", &json!({}), &mut || {
                polls = polls.saturating_add(1);
                polls >= 4
            })
            .expect_err("cancelled silent response");
        assert!(matches!(error, UnixSseError::Cancelled));
        server.join().expect("fixture server");
    }

    #[test]
    fn streaming_progress_refreshes_the_inactivity_timeout() {
        let temp = TempDir::new().expect("tempdir");
        let path = temp.path().join("inference.sock");
        let listener = UnixListener::bind(path).expect("bind fixture");
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 30\r\n\r\ndata: {\"ok\":1}\n\ndata: [DONE]\n\n";
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).expect("read request");
            for part in response.chunks(12) {
                thread::sleep(Duration::from_millis(75));
                stream.write_all(part).expect("write progressing response");
            }
        });
        let client = UnixSseClient::new(UnixSseClientConfig {
            socket_path: temp.path().join("inference.sock"),
            request_timeout: Duration::from_millis(250),
            poll_interval: Duration::from_millis(10),
            limits: UnixSseLimits::default(),
        })
        .expect("valid client");
        let result = client
            .post_json_stream("/chat", &json!({}), &mut || false)
            .expect("continuous stream progress must not hit a total wall timeout");
        assert_eq!(result.data_events, ["{\"ok\":1}"]);
        server.join().expect("fixture server");
    }

    #[test]
    fn malformed_and_ambiguous_headers_are_rejected() {
        assert!(matches!(
            parse_headers(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(UnixSseError::AmbiguousBodyFraming)
        ));
        assert!(matches!(
            parse_headers(b"HTTP/2 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"),
            Err(UnixSseError::InvalidHeaders)
        ));
    }

    #[test]
    fn decoder_reports_server_error_without_accepting_partial_tool_calls() {
        let mut decoder = SseDecoder::new(UnixSseLimits::default(), None);
        decoder.feed(b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"{\"}}]}}]}\n\n").unwrap();
        let error = decoder.feed(b"data: {\"error\":{\"code\":500,\"message\":\"The model produced output that does not match the expected peg-native format\",\"type\":\"server_error\"}}\n\n").unwrap_err();
        assert!(
            matches!(error, UnixSseError::StreamError { diagnostic_code: Some(ref code), .. } if code == "peg_native_format")
        );
        let mut decoder = SseDecoder::new(UnixSseLimits::default(), None);
        let error = decoder
            .feed(b"data: {\"error\":{\"code\":\"server_error\",\"message\":\"private text\"}}\n\n")
            .unwrap_err();
        assert!(!error.to_string().contains("private text"));
        assert!(
            matches!(error, UnixSseError::StreamError { diagnostic_code: Some(ref code), .. } if code == "server_error")
        );
    }

    #[test]
    fn decoder_rejects_missing_duplicate_or_late_terminal_data() {
        let mut missing = SseDecoder::new(UnixSseLimits::default(), None);
        missing.feed(b"data: {}\n\n").expect("event");
        assert!(matches!(
            missing.finish(200),
            Err(UnixSseError::MissingDone)
        ));

        let mut late = SseDecoder::new(UnixSseLimits::default(), None);
        assert!(matches!(
            late.feed(b"data: [DONE]\n\ndata: {}\n\n"),
            Err(UnixSseError::DataAfterDone)
        ));
    }

    #[test]
    fn decoder_enforces_event_and_body_limits() {
        let limits = UnixSseLimits {
            max_event_bytes: 4,
            max_body_bytes: 64,
            ..UnixSseLimits::default()
        };
        let mut decoder = SseDecoder::new(limits, None);
        assert!(matches!(
            decoder.feed(b"data: 12345\n\n"),
            Err(UnixSseError::EventTooLarge { limit: 4 })
        ));
    }

    #[test]
    fn route_and_config_must_be_bounded_and_absolute() {
        let temp = TempDir::new().expect("tempdir");
        let client = client(&temp);
        let error = client
            .post_json_stream("/chat\r\nInjected: yes", &json!({}), &mut || false)
            .expect_err("header injection rejected");
        assert!(matches!(error, UnixSseError::InvalidRoute));

        let bad = UnixSseClient::new(UnixSseClientConfig {
            socket_path: "relative.sock".into(),
            request_timeout: Duration::from_secs(1),
            poll_interval: Duration::from_millis(1),
            limits: UnixSseLimits::default(),
        });
        assert!(matches!(bad, Err(UnixSseError::InvalidConfig(_))));
        let _ = fs::remove_file(temp.path().join("inference.sock"));
    }

    proptest! {
        #[test]
        fn arbitrary_sse_fragments_never_panic(
            fragments in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..512),
                0..32,
            )
        ) {
            let limits = UnixSseLimits {
                max_event_bytes: 1024,
                max_body_bytes: 16 * 1024,
                max_events: 128,
                ..UnixSseLimits::default()
            };
            let mut decoder = SseDecoder::new(limits, None);
            for fragment in fragments {
                if decoder.feed(&fragment).is_err() {
                    return Ok(());
                }
            }
            let _ = decoder.finish(200);
        }
    }
    #[test]
    fn bearer_authentication_covers_generation_and_control_and_redacts_debug() {
        const TOKEN: &str = "fixture-secret";
        for method in ["POST_SSE", "POST_JSON", "GET", "DELETE"] {
            let temp = TempDir::new().unwrap();
            let response = if method == "POST_SSE" {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 30\r\n\r\ndata: {\"ok\":1}\n\ndata: [DONE]\n\n".to_vec()
            } else if method == "DELETE" {
                b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                    .to_vec()
            };
            let handle = if method.starts_with("POST") {
                serve_once(&temp, Box::leak(response.into_boxed_slice()))
            } else {
                serve_get_once(&temp, response)
            };
            let mut c = client(&temp);
            c.set_bearer_token(TOKEN.into()).unwrap();
            assert!(!format!("{c:?}").contains(TOKEN));
            match method {
                "POST_SSE" => {
                    c.post_json_stream("/generate", &json!({}), &mut || false)
                        .unwrap();
                }
                "POST_JSON" => {
                    c.post_json("/count", &json!({}), &mut || false).unwrap();
                }
                "GET" => {
                    c.get_json("/slots", &mut || false).unwrap();
                }
                _ => {
                    c.delete_empty("/stream", &mut || false).unwrap();
                }
            }
            let wire = String::from_utf8(handle.join().unwrap()).unwrap();
            assert!(wire.contains("Authorization: Bearer fixture-secret\r\n"));
        }
        let temp = TempDir::new().unwrap();
        for invalid in ["", "x\r\nInjected: yes", "contains space"] {
            assert!(client(&temp).set_bearer_token(invalid.into()).is_err());
        }
    }
}
