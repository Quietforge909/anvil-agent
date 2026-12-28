//! Bounded recovery for read-only native counts, never generation/control.
use crate::{UnixJsonResponse, UnixSseClient, UnixSseError};
use local_ai_core::Sha256Digest;
use serde_json::{Value, json};
use std::io::{ErrorKind, Write as _};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::collections::BTreeMap;

const ROUTE: &str = "/v1/chat/completions/input_tokens";

#[cfg(test)]
pub(super) fn post(
    client: &UnixSseClient,
    body: &Value,
    request_id: &str,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<UnixJsonResponse, UnixSseError> {
    post_journaled(client, body, request_id, cancelled, None)
}

pub(super) fn post_journaled(
    client: &UnixSseClient,
    body: &Value,
    request_id: &str,
    cancelled: &mut dyn FnMut() -> bool,
    stream_journal: Option<&std::path::Path>,
) -> Result<UnixJsonResponse, UnixSseError> {
    // Concurrent large count uploads can saturate a shared SSH connector and
    // cause all callers to retry together. Serialize this read-only endpoint;
    // generation/control requests do not acquire this lane.
    let lane = count_lane(client);
    let waiting = Instant::now();
    let _guard = loop {
        if cancelled() { return Err(UnixSseError::Cancelled); }
        match lane.try_lock() {
            Ok(guard) => break guard,
            Err(std::sync::TryLockError::Poisoned(error)) => break error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    if std::env::var_os("LOCAL_AI_LATENCY_TRACE").is_some() {
        eprintln!("latency_trace count_lane request={} wait_ms={}", request_id, waiting.elapsed().as_millis());
    }
    post_observed(client, body, request_id, cancelled, &mut |mut event| {
        event["observed_at_ms"] = json!(SystemTime::now().duration_since(UNIX_EPOCH).ok()
            .and_then(|d|u64::try_from(d.as_millis()).ok()));
        let _ = writeln!(std::io::stderr().lock(), "{event}");
        // Retain small failure/retry metadata beside this chat's stream.
        // Never store prompt text or turn diagnostics into an execution gate.
        if let Some(path) = stream_journal {
            let path = path.with_file_name("model-count-retries.jsonl");
            if let Ok(mut file) = super::open_private_stream_journal(&path) {
                let _ = writeln!(file, "{event}");
            }
        }
    })
}

fn count_lane(client: &UnixSseClient) -> Arc<Mutex<()>> {
    static LANES: OnceLock<Mutex<BTreeMap<String, Weak<Mutex<()>>>>> = OnceLock::new();
    let mut lanes = LANES.get_or_init(Default::default).lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    lanes.retain(|_, lane| lane.strong_count() > 0);
    let key = format!("{:?}", client.endpoint());
    if let Some(lane) = lanes.get(&key).and_then(Weak::upgrade) { return lane; }
    let lane = Arc::new(Mutex::new(()));
    lanes.insert(key, Arc::downgrade(&lane));
    lane
}

fn post_observed(
    client: &UnixSseClient,
    body: &Value,
    request_id: &str,
    cancelled: &mut dyn FnMut() -> bool,
    observe: &mut dyn FnMut(Value),
) -> Result<UnixJsonResponse, UnixSseError> {
    post_observed_bounded(
        client,
        body,
        request_id,
        cancelled,
        observe,
        Duration::from_secs(40),
    )
}

fn post_observed_bounded(
    client: &UnixSseClient,
    body: &Value,
    request_id: &str,
    cancelled: &mut dyn FnMut() -> bool,
    observe: &mut dyn FnMut(Value),
    loading_wait: Duration,
) -> Result<UnixJsonResponse, UnixSseError> {
    let started = Instant::now();
    let mut response = post_transport_retry(client, body, request_id, cancelled, observe)?;
    if response.status_code != 503 {
        return Ok(response);
    }
    let body_sha =
        Sha256Digest::hash(&serde_json::to_vec(body).map_err(UnixSseError::EncodeRequest)?);
    let mut ordinal = 0;
    loop {
        ordinal += 1;
        let response_sha = Sha256Digest::hash(
            &serde_json::to_vec(&response.body).map_err(UnixSseError::EncodeRequest)?,
        );
        let remaining = loading_wait.saturating_sub(started.elapsed());
        observe(
            json!({"kind":"native_input_count_loading_retry", "request_id":request_id,
            "request_body_sha256":body_sha, "route":ROUTE, "retry_ordinal":ordinal,
            "status_code":503, "decoded_response_body_sha256":response_sha,
            "elapsed_ms":started.elapsed().as_millis(), "maximum_availability_wait_ms":loading_wait.as_millis(),
            "retry_outcome":if remaining.is_zero(){"exhausted"}else{"scheduled"},
            "generation_dispatched":false}),
        );
        if remaining.is_zero() {
            return Ok(response);
        }
        // Only this native tokenize/template endpoint is known side-effect-free.
        // Preserve a terminal 503 after the availability window. Other HTTP
        // errors and failed transport retries retain their existing behavior.
        let delay = Instant::now();
        let interval = Duration::from_millis(100).min(remaining);
        while delay.elapsed() < interval {
            if cancelled() {
                observe(json!({"kind":"native_input_count_loading_retry",
                    "request_id":request_id,"retry_ordinal":ordinal,
                    "retry_outcome":"cancelled","generation_dispatched":false}));
                return Err(UnixSseError::Cancelled);
            }
            std::thread::sleep(
                Duration::from_millis(10).min(interval.saturating_sub(delay.elapsed())),
            );
        }
        if started.elapsed() >= loading_wait {
            observe(json!({"kind":"native_input_count_loading_retry",
                "request_id":request_id,"retry_ordinal":ordinal,
                "retry_outcome":"exhausted","generation_dispatched":false}));
            return Ok(response);
        }
        response = post_transport_retry(client, body, request_id, cancelled, observe)?;
        if response.status_code != 503 {
            observe(json!({"kind":"native_input_count_loading_retry",
                "request_id":request_id,"retry_ordinal":ordinal,
                "status_code":response.status_code,"retry_outcome":"response_received",
                "generation_dispatched":false}));
            return Ok(response);
        }
    }
}

fn post_transport_retry(
    client: &UnixSseClient,
    body: &Value,
    request_id: &str,
    cancelled: &mut dyn FnMut() -> bool,
    observe: &mut dyn FnMut(Value),
) -> Result<UnixJsonResponse, UnixSseError> {
    const MAX_ATTEMPTS: u32 = 3;
    let body_sha =
        Sha256Digest::hash(&serde_json::to_vec(body).map_err(UnixSseError::EncodeRequest)?);
    let mut first_error = None;
    for attempt in 1..=MAX_ATTEMPTS {
        if cancelled() {
            return Err(UnixSseError::Cancelled);
        }
        let started = Instant::now();
        let result = client.post_json(ROUTE, body, cancelled);
        let retryable = result.as_ref().err().is_some_and(transient);
        if first_error.is_some() {
            observe(
                json!({"kind":"native_input_count_retry", "request_id":request_id,
                "request_body_sha256":body_sha,"route":ROUTE,"first_error":first_error,
                "attempt":attempt,"maximum_attempts":MAX_ATTEMPTS,
                "retry_outcome":if result.is_ok(){"response_received"}else{"failed"},
                "retry_error":result.as_ref().err().map(ToString::to_string),
                "generation_dispatched":false}),
            );
        }
        if !retryable || attempt == MAX_ATTEMPTS {
            return result;
        }
        let error = result.as_ref().err().unwrap().to_string();
        first_error.get_or_insert(error.clone());
        // This endpoint only parses/templates/counts. Reuse the exact body and
        // a fresh per-attempt client deadline; never retry generation or tools.
        observe(
            json!({"kind":"native_input_count_retry","request_id":request_id,
            "request_body_sha256":body_sha,"route":ROUTE,"first_error":first_error,
            "retry_ordinal":attempt,"next_attempt":attempt+1,"maximum_attempts":MAX_ATTEMPTS,
            "elapsed_ms":started.elapsed().as_millis(),"retry_error":error,
            "retry_outcome":"scheduled","generation_dispatched":false,
            "observed_at_ms":SystemTime::now().duration_since(UNIX_EPOCH).ok()
                .and_then(|d|u64::try_from(d.as_millis()).ok())}),
        );
        for _ in 0..5 {
            if cancelled() {
                observe(
                    json!({"kind":"native_input_count_retry","request_id":request_id,
                    "request_body_sha256":body_sha,"route":ROUTE,"first_error":first_error,
                    "attempt":attempt,"retry_outcome":"cancelled","generation_dispatched":false}),
                );
                return Err(UnixSseError::Cancelled);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    unreachable!("bounded attempts always return")
}

fn transient(error: &UnixSseError) -> bool {
    // Counts are read-only even after a long upload or response wait. A late
    // network reset is just as safe to retry as an early one; elapsed time
    // must not change that classification. This helper is used only by ROUTE,
    // never by generation or tool dispatch. Attempt/deadline bounds stay above.
    matches!(error, UnixSseError::Timeout | UnixSseError::UnexpectedEof("response headers"))
        || matches!(error, UnixSseError::Read(e) if matches!(e.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectorSseClientConfig, UnixSseLimits};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn read_only_count_network_failures_are_retryable_without_an_elapsed_time_cutoff() {
        // The classifier accepts no elapsed-time argument: the same retained
        // read-only request is safe after an arbitrarily late reset. Keep this
        // regression fast instead of waiting two seconds to cross the old gate.
        for error in [
            UnixSseError::Read(std::io::Error::from(ErrorKind::ConnectionReset)),
            UnixSseError::Read(std::io::Error::from(ErrorKind::ConnectionAborted)),
            UnixSseError::Timeout,
            UnixSseError::UnexpectedEof("response headers"),
        ] {
            assert!(transient(&error), "{error}");
        }
        for error in [
            UnixSseError::Cancelled,
            UnixSseError::Read(std::io::Error::from(ErrorKind::PermissionDenied)),
            UnixSseError::Connect(std::io::Error::from(ErrorKind::PermissionDenied)),
            // Refusals retain the existing settled-boundary recovery policy;
            // retrying them here too would multiply its three total attempts.
            UnixSseError::Connect(std::io::Error::from(ErrorKind::ConnectionRefused)),
            UnixSseError::Connect(std::io::Error::from(ErrorKind::NetworkUnreachable)),
            UnixSseError::Write(std::io::Error::from(ErrorKind::BrokenPipe)),
            UnixSseError::InvalidHeaders,
            UnixSseError::UnexpectedEof("response body"),
        ] {
            assert!(!transient(&error), "{error}");
        }
    }

    #[test]
    fn queued_native_counts_can_cancel_without_sending_and_share_only_their_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = UnixSseClient::new_connector(ConnectorSseClientConfig {
            address: listener.local_addr().unwrap(), request_timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(5), limits: UnixSseLimits::default(),
        }).unwrap();
        let lane = count_lane(&client);
        assert!(Arc::ptr_eq(&lane, &count_lane(&client)));
        let guard = lane.lock().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let worker = std::thread::spawn(move || post(&client, &json!({"messages":[]}), "queued",
            &mut || flag.load(Ordering::SeqCst)));
        std::thread::sleep(Duration::from_millis(30));
        cancelled.store(true, Ordering::SeqCst);
        assert!(matches!(worker.join().unwrap(), Err(UnixSseError::Cancelled)));
        assert!(matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(guard);
    }

    fn exercise(
        replies: Vec<Option<&'static str>>,
        cancel_on_retry: bool,
    ) -> (
        Result<UnixJsonResponse, UnixSseError>,
        Vec<Value>,
        Vec<Vec<u8>>,
    ) {
        exercise_bounded(replies, cancel_on_retry, Duration::from_secs(2))
    }

    fn exercise_bounded(
        replies: Vec<Option<&'static str>>,
        cancel_on_retry: bool,
        loading_wait: Duration,
    ) -> (
        Result<UnixJsonResponse, UnixSseError>,
        Vec<Value>,
        Vec<Vec<u8>>,
    ) {
        exercise_timed(
            replies
                .into_iter()
                .map(|reply| (Duration::ZERO, reply))
                .collect(),
            cancel_on_retry,
            loading_wait,
            Duration::from_secs(2),
        )
    }

    fn exercise_timed(
        replies: Vec<(Duration, Option<&'static str>)>,
        cancel_on_retry: bool,
        loading_wait: Duration,
        request_timeout: Duration,
    ) -> (
        Result<UnixJsonResponse, UnixSseError>,
        Vec<Value>,
        Vec<Vec<u8>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let retained = requests.clone();
        let server = std::thread::spawn(move || {
            let deadline =
                Instant::now() + request_timeout * replies.len() as u32 + Duration::from_secs(5);
            let mut workers = Vec::new();
            for (delay, reply) in replies {
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(stream) => break stream,
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        other => panic!("Expected next count attempt: {other:?}"),
                    }
                };
                let retained = retained.clone();
                workers.push(std::thread::spawn(move || {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut reader = BufReader::new(&mut stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    assert_eq!(line, format!("POST {ROUTE} HTTP/1.1\r\n"));
                    let mut length = None;
                    loop {
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" {
                            break;
                        }
                        if let Some(value) = line.strip_prefix("Content-Length: ") {
                            length = Some(value.trim().parse::<usize>().unwrap());
                        }
                    }
                    let mut body = vec![0; length.unwrap()];
                    reader.read_exact(&mut body).unwrap();
                    retained.lock().unwrap().push(body);
                    std::thread::sleep(delay);
                    if let Some(reply) = reply {
                        let _ = stream.write_all(reply.as_bytes());
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
            assert!(matches!(listener.accept(),Err(e)if e.kind()==ErrorKind::WouldBlock));
        });
        let client = UnixSseClient::new_connector(ConnectorSseClientConfig {
            address,
            request_timeout,
            poll_interval: Duration::from_millis(5),
            limits: UnixSseLimits::default(),
        })
        .unwrap();
        let cancelled = AtomicBool::new(false);
        let mut events = Vec::new();
        let result = post_observed_bounded(
            &client,
            &json!({"messages":[],"max_tokens":128}),
            "request-1",
            &mut || cancelled.load(Ordering::Relaxed),
            &mut |event| {
                if cancel_on_retry {
                    cancelled.store(true, Ordering::Relaxed);
                }
                events.push(event);
            },
            loading_wait,
        );
        server.join().unwrap();
        let requests = Arc::try_unwrap(requests).unwrap().into_inner().unwrap();
        (result, events, requests)
    }

    const COUNT: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 19\r\n\r\n{\"input_tokens\":42}";
    const LOADING: &str = "HTTP/1.1 503 Loading\r\nContent-Type: application/json\r\nContent-Length: 19\r\n\r\n{\"error\":\"loading\"}";

    #[test]
    fn loading_after_transport_recovery_waits_for_the_same_exact_native_count() {
        let (response, events, requests) =
            exercise(vec![None, Some(LOADING), Some(LOADING), Some(COUNT)], false);
        assert_eq!(response.unwrap().body["input_tokens"], 42);
        assert_eq!(requests.len(), 4);
        assert!(requests.iter().all(|body| body == &requests[0]));
        assert!(
            events
                .iter()
                .any(|e| e["kind"] == "native_input_count_retry")
        );
        assert!(events.iter().any(|e| e["kind"] == "native_input_count_loading_retry" && e["status_code"] == 503));
        assert!(events.iter().all(|e| e["generation_dispatched"] == false));
    }

    #[test]
    fn loading_retry_is_cancelled_without_another_request() {
        let (response, events, requests) = exercise(vec![Some(LOADING)], true);
        assert!(matches!(response, Err(UnixSseError::Cancelled)));
        assert_eq!(requests.len(), 1);
        assert_eq!(events.last().unwrap()["retry_outcome"], "cancelled");
    }

    #[test]
    fn loading_budget_exhaustion_preserves_the_actual_503() {
        let started = Instant::now();
        let (response, events, requests) =
            exercise_bounded(vec![Some(LOADING)], false, Duration::from_millis(1));
        assert_eq!(response.unwrap().status_code, 503);
        assert_eq!(requests.len(), 1);
        assert_eq!(events.last().unwrap()["retry_outcome"], "exhausted");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn count_retries_one_early_eof_with_identical_bytes_and_retains_the_failure() {
        let (response, events, requests) = exercise(vec![None, Some(COUNT)], false);
        assert_eq!(response.unwrap().body["input_tokens"], 42);
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["retry_outcome"], "scheduled");
        assert!(events[0]["first_error"].as_str().unwrap().contains("EOF"));
        assert_eq!(events[1]["retry_outcome"], "response_received");
        assert_eq!(events[1]["generation_dispatched"], false);
        assert_eq!(
            events[0]["request_body_sha256"],
            json!(Sha256Digest::hash(&requests[0]))
        );
    }

    #[test]
    fn third_failed_count_is_returned_without_a_fourth_request() {
        let (response, events, requests) = exercise(vec![None, None, None], false);
        assert!(matches!(
            response,
            Err(UnixSseError::UnexpectedEof("response headers"))
        ));
        assert_eq!(requests.len(), 3);
        assert_eq!(events.last().unwrap()["retry_outcome"], "failed");
        assert!(events[1]["retry_error"].is_string());
    }

    #[test]
    fn cancellation_during_retry_delay_sends_no_second_request() {
        let (response, events, requests) = exercise(vec![None], true);
        assert!(matches!(response, Err(UnixSseError::Cancelled)));
        assert_eq!(requests.len(), 1);
        assert_eq!(events[1]["retry_outcome"], "cancelled");
    }

    #[test]
    fn two_timeouts_then_success_keep_identical_request_and_three_attempts() {
        let (response, events, requests) = exercise_timed(
            vec![
                (Duration::from_millis(160), None),
                (Duration::from_millis(160), None),
                (Duration::ZERO, Some(COUNT)),
            ],
            false,
            Duration::from_secs(2),
            Duration::from_millis(80),
        );
        assert_eq!(response.unwrap().body["input_tokens"], 42);
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().all(|r| r == &requests[0]));
        assert_eq!(
            events
                .iter()
                .filter(|e| e["retry_outcome"] == "scheduled")
                .count(),
            2
        );
        assert_eq!(events.last().unwrap()["attempt"], 3);
        assert!(events.iter().all(|e| e["generation_dispatched"] == false));
    }

    #[test]
    fn exhausted_timeouts_stop_after_exactly_three_attempts() {
        let (response, events, requests) = exercise_timed(
            vec![(Duration::from_millis(160), None); 3],
            false,
            Duration::from_secs(2),
            Duration::from_millis(80),
        );
        assert!(matches!(response, Err(UnixSseError::Timeout)));
        assert_eq!(requests.len(), 3);
        assert_eq!(events.last().unwrap()["attempt"], 3);
    }

    #[test]
    fn cancellation_after_timeout_sends_no_retry() {
        let (response, _, requests) = exercise_timed(
            vec![(Duration::from_millis(160), None)],
            true,
            Duration::from_secs(2),
            Duration::from_millis(80),
        );
        assert!(matches!(response, Err(UnixSseError::Cancelled)));
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn real_twenty_second_deadlines_retry_twice_and_succeed_on_third_attempt() {
        let started = Instant::now();
        let (response, _, requests) = exercise_timed(
            vec![
                (Duration::from_millis(20300), None),
                (Duration::from_millis(20300), None),
                (Duration::ZERO, Some(COUNT)),
            ],
            false,
            Duration::from_secs(40),
            Duration::from_secs(20),
        );
        assert_eq!(response.unwrap().body["input_tokens"], 42);
        assert_eq!(requests.len(), 3);
        assert!(started.elapsed() >= Duration::from_secs(40));
        assert!(started.elapsed() < Duration::from_secs(55));
    }

    #[test]
    fn http_errors_and_invalid_json_are_not_retried() {
        let bad =
            "HTTP/1.1 500 Error\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let (response, events, requests) = exercise(vec![Some(bad)], false);
        assert_eq!(response.unwrap().status_code, 500);
        assert!(events.is_empty());
        assert_eq!(requests.len(), 1);
        let bad_json =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n{";
        let (response, events, requests) = exercise(vec![Some(bad_json)], false);
        assert!(matches!(response, Err(UnixSseError::DecodeJson(_))));
        assert!(events.is_empty());
        assert_eq!(requests.len(), 1);
    }
}
