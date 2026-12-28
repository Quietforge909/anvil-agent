//! Enforce a dispatched local turn's durable deadline during inference.

pub(crate) fn run<T>(
    finish_deadline_at_ms: i64,
    now_ms: &mut dyn FnMut() -> i64,
    owner_cancelled: &mut dyn FnMut() -> bool,
    infer: impl FnOnce(&mut dyn FnMut() -> bool) -> T,
) -> T {
    // The transport already polls cancellation and settles its model slot.
    // Checking only after inference records a timeout but wastes the remaining
    // transport budget and prevents the next comparison from starting on time.
    let mut cancelled = || owner_cancelled() || now_ms() > finish_deadline_at_ms;
    infer(&mut cancelled)
}

#[cfg(test)]
mod tests {
    use super::run;
    use std::time::{Duration, Instant};

    #[test]
    fn a_pending_generation_stops_at_the_turn_deadline_without_owner_intervention() {
        let started = Instant::now();
        let mut clock = || i64::try_from(started.elapsed().as_millis()).unwrap();
        let received_reply = run(25, &mut clock, &mut || false, |cancelled| {
            // A transport with a much longer request timeout keeps polling
            // while no response arrives. Removing deadline enforcement makes
            // this control fail instead of waiting for that longer timeout.
            while !cancelled() {
                assert!(started.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        });
        assert!(!received_reply);
        assert!(clock() > 25);
    }

    #[test]
    fn an_expired_turn_cannot_send_a_new_request() {
        let mut requests_sent = 0;
        run(25, &mut || 26, &mut || false, |cancelled| {
            if !cancelled() {
                requests_sent += 1;
            }
        });
        assert_eq!(requests_sent, 0);
    }

    #[test]
    fn owner_cancellation_remains_effective_before_the_deadline() {
        let mut requests_sent = 0;
        run(25, &mut || 0, &mut || true, |cancelled| {
            if !cancelled() {
                requests_sent += 1;
            }
        });
        assert_eq!(requests_sent, 0);
    }

    #[test]
    fn an_ordinary_response_is_returned_unchanged_before_the_deadline() {
        let response = run(25, &mut || 0, &mut || false, |cancelled| {
            assert!(!cancelled());
            "retained response"
        });
        assert_eq!(response, "retained response");
    }
}
