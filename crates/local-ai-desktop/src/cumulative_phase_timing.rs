//! Opt-in elapsed timings for owned-run bottleneck diagnosis.
use std::time::Instant;
pub struct PhaseTimer {
    phase: &'static str,
    identity: String,
    started: Instant,
    enabled: bool,
}
impl PhaseTimer {
    pub fn new(phase: &'static str, identity: impl ToString) -> Self {
        Self {
            phase,
            identity: identity.to_string(),
            started: Instant::now(),
            enabled: std::env::var("LOCAL_AI_AGENT_PHASE_TIMINGS").as_deref() == Ok("1"),
        }
    }
}
impl Drop for PhaseTimer {
    fn drop(&mut self) {
        if self.enabled {
            eprintln!(
                "{}",
                serde_json::json!({"kind":"platform_phase_timing","phase":self.phase,"identity":self.identity,"elapsed_ms":self.started.elapsed().as_millis()})
            );
        }
    }
}

/// Non-authoritative activity hints for the desktop observer.
pub struct DesktopActivity<'a> {
    activity: &'static str,
    tool: Option<&'a str>,
    enabled: bool,
    _native_phase: Option<crate::native_activity::PhaseGuard>,
}

impl<'a> DesktopActivity<'a> {
    pub fn new(activity: &'static str, tool: Option<&'a str>) -> Self {
        let trace = Self {
            activity,
            tool,
            enabled: std::env::var("LOCAL_AI_DESKTOP_ACTIVITY_EVENTS").as_deref() == Ok("1"),
            _native_phase: crate::native_activity::begin_current_phase(activity, tool),
        };
        trace.emit("started");
        trace
    }

    fn emit(&self, state: &str) {
        if self.enabled {
            eprintln!("{}", serde_json::json!({
                "kind": "desktop_activity", "activity": self.activity, "tool": self.tool,
                "state": state,
            }));
        }
    }
}

impl Drop for DesktopActivity<'_> {
    fn drop(&mut self) {
        self.emit("finished");
    }
}
