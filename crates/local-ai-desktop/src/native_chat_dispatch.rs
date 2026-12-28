//! One native worker thread per chat. Core journals remain the work authority;
//! this registry reports thread lifetime and never declares a task successful.
use local_ai_core::ConversationId;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkerBinding {
    pub host_id: String,
    pub agent_id: String,
    pub chat_id: String,
    pub conversation_id: ConversationId,
}
impl WorkerBinding {
    fn validate(&self, host: &str) -> io::Result<()> {
        if self.host_id != host
            || self.chat_id.is_empty()
            || self.chat_id.len() > 128
            || self.agent_id.is_empty()
            || self.agent_id.len() > 8
            || !self.conversation_id.is_v7()
            || [&self.host_id, &self.agent_id, &self.chat_id]
                .iter()
                .any(|s| s.chars().any(char::is_control))
        {
            return Err(io::Error::other("Invalid native chat worker binding"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadState {
    Starting,
    Running,
    Returned,
    ReportedFailure,
    Panicked,
}
impl ThreadState {
    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Returned | Self::ReportedFailure | Self::Panicked
        )
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct WorkerSnapshot {
    pub binding: WorkerBinding,
    pub generation: u64,
    pub thread_state: ThreadState,
    pub stop_requested: bool,
    pub wake_sequence: u64,
}

struct State {
    thread_state: ThreadState,
    wake_sequence: u64,
}
struct Slot {
    binding: WorkerBinding,
    generation: u64,
    stop: Arc<AtomicBool>,
    state: Mutex<State>,
    wake: Condvar,
}
/// The worker uses this signal in the canonical model/tool cancellation path.
/// Requesting stop does not imply that a model or process has already stopped.
#[derive(Clone)]
pub struct WorkerControl(Arc<Slot>);
impl WorkerControl {
    pub fn cancellation(&self) -> Arc<AtomicBool> {
        self.0.stop.clone()
    }
    pub fn cancelled(&self) -> bool {
        self.0.stop.load(Ordering::Acquire)
    }
    pub fn request_stop(&self) {
        self.0.stop.store(true, Ordering::Release);
        self.wake();
    }
    /// A wake carries no prompt content or side-effect authority. The worker
    /// reads durable queued owner/peer messages at the next accepted boundary.
    pub fn wake(&self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.wake_sequence = state.wake_sequence.saturating_add(1);
        self.0.wake.notify_all();
    }
    pub fn snapshot(&self) -> WorkerSnapshot {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        WorkerSnapshot {
            binding: self.0.binding.clone(),
            generation: self.0.generation,
            thread_state: state.thread_state,
            stop_requested: self.cancelled(),
            wake_sequence: state.wake_sequence,
        }
    }
    /// Observation wait only. It imposes no task/tool lifetime limit, and a
    /// timeout never marks the worker stopped or replays queued work.
    pub fn wait_for_wake(&self, after: u64, wait: Duration) -> u64 {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (state, _) = self
            .0
            .wake
            .wait_timeout_while(state, wait, |s| {
                s.wake_sequence == after && !self.cancelled()
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.wake_sequence
    }

    pub(crate) fn wait_for_return(&self, wait: Duration) -> bool {
        let state = self.0.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (state, _) = self.0.wake.wait_timeout_while(state, wait, |state| !state.thread_state.terminal())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.thread_state.terminal()
    }
}

/// Application-owned, shared by all windows on this desktop. It does not own a
/// second tool registry, model, project copy, or global model execution mutex.
pub struct NativeChatDispatcher {
    host_id: String,
    workers: Mutex<BTreeMap<ConversationId, Arc<Slot>>>,
    closing: AtomicBool,
}
pub struct WorkerStart {
    pub control: WorkerControl,
    pub reused: bool,
}
impl NativeChatDispatcher {
    pub fn new(host_id: &str) -> io::Result<Self> {
        if host_id.is_empty() || host_id.len() > 128 || host_id.chars().any(char::is_control) {
            return Err(io::Error::other("Invalid native desktop identity"));
        }
        Ok(Self {
            host_id: host_id.into(),
            workers: Mutex::new(BTreeMap::new()),
            closing: AtomicBool::new(false),
        })
    }
    /// Construct/open the existing cumulative core inside `run`, on its owning
    /// thread. Concurrent requests for this exact active chat reuse one worker.
    /// A returned worker is restarted only by another explicit start request;
    /// its caller must reopen/reconcile retained core work, never mint a task.
    pub fn start<F>(&self, binding: WorkerBinding, run: F) -> io::Result<WorkerStart>
    where
        F: FnOnce(WorkerControl) -> Result<(), ()> + Send + 'static,
    {
        binding.validate(&self.host_id)?;
        let mut workers = self
            .workers
            .lock()
            .map_err(|_| io::Error::other("Native worker registry unavailable"))?;
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::other("Native desktop is exiting"));
        }
        let generation = if let Some(previous) = workers.get(&binding.conversation_id) {
            if previous.binding != binding {
                return Err(io::Error::other("Native chat worker binding changed"));
            }
            let state = previous
                .state
                .lock()
                .map_err(|_| io::Error::other("Native worker unavailable"))?;
            if !state.thread_state.terminal() {
                return Ok(WorkerStart {
                    control: WorkerControl(previous.clone()),
                    reused: true,
                });
            }
            previous
                .generation
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Native worker generation overflow"))?
        } else {
            1
        };
        let slot = Arc::new(Slot {
            binding: binding.clone(),
            generation,
            stop: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(State {
                thread_state: ThreadState::Starting,
                wake_sequence: 0,
            }),
            wake: Condvar::new(),
        });
        let control = WorkerControl(slot.clone());
        let worker = control.clone();
        thread::Builder::new()
            .name(format!("native-chat-{}", binding.agent_id))
            .spawn(move || {
                worker
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .thread_state = ThreadState::Running;
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(worker.clone())));
                let mut state = worker
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.thread_state = match result {
                    Ok(Ok(())) => ThreadState::Returned,
                    Ok(Err(())) => ThreadState::ReportedFailure,
                    Err(_) => ThreadState::Panicked,
                };
                worker.0.wake.notify_all();
            })?;
        workers.insert(binding.conversation_id, slot);
        Ok(WorkerStart {
            control,
            reused: false,
        })
    }
    pub fn worker(&self, conversation: ConversationId) -> Option<WorkerControl> {
        self.workers
            .lock()
            .ok()?
            .get(&conversation)
            .cloned()
            .map(WorkerControl)
    }
    pub fn snapshots(&self) -> Vec<WorkerSnapshot> {
        self.workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|slot| WorkerControl(slot.clone()).snapshot())
            .collect()
    }
    /// Prevent new starts and request cooperative cancellation. Quiescence is
    /// observed separately; this never reports remote cleanup or task success.
    pub fn request_exit(&self) {
        let workers = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.closing.store(true, Ordering::Release);
        for slot in workers.values() {
            WorkerControl(slot.clone()).request_stop();
        }
    }
    pub fn is_quiescent(&self) -> bool {
        self.snapshots()
            .iter()
            .all(|worker| worker.thread_state.terminal())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Barrier, atomic::AtomicUsize};
    fn binding(agent: &str) -> WorkerBinding {
        WorkerBinding {
            host_id: "H1".into(),
            agent_id: agent.into(),
            chat_id: agent.into(),
            conversation_id: ConversationId::new(),
        }
    }
    fn terminal(control: &WorkerControl) {
        let start = std::time::Instant::now();
        while !control.snapshot().thread_state.terminal() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "worker did not return"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
    #[test]
    fn simultaneous_window_requests_start_one_chat_worker_without_replaying_effects() {
        let dispatcher = Arc::new(NativeChatDispatcher::new("H1").unwrap());
        let binding = binding("D1");
        let count = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Barrier::new(8));
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("effect");
        let callers: Vec<_> = (0..8)
            .map(|_| {
                let (dispatcher, binding, count, gate, marker) = (
                    dispatcher.clone(),
                    binding.clone(),
                    count.clone(),
                    gate.clone(),
                    marker.clone(),
                );
                thread::spawn(move || {
                    gate.wait();
                    dispatcher
                        .start(binding, move |control| {
                            count.fetch_add(1, Ordering::SeqCst);
                            std::fs::write(marker, b"one real worker effect").unwrap();
                            while !control.cancelled() {
                                control.wait_for_wake(0, Duration::from_millis(5));
                            }
                            Ok(())
                        })
                        .unwrap()
                        .reused
                })
            })
            .collect();
        assert_eq!(
            callers
                .into_iter()
                .map(|c| c.join().unwrap())
                .filter(|reused| !reused)
                .count(),
            1
        );
        let control = dispatcher.worker(binding.conversation_id).unwrap();
        control.request_stop();
        terminal(&control);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(marker).unwrap(), b"one real worker effect");
        assert_eq!(control.snapshot().thread_state, ThreadState::Returned);
    }
    #[test]
    fn idle_handoff_wait_observes_return_without_cancelling_worker() {
        let dispatcher = NativeChatDispatcher::new("H1").unwrap();
        let (release, finish) = std::sync::mpsc::channel();
        let control = dispatcher.start(binding("D1"), move |control| {
            finish.recv().unwrap();
            assert!(!control.cancelled());
            Ok(())
        }).unwrap().control;

        assert!(!control.wait_for_return(Duration::ZERO));
        release.send(()).unwrap();
        assert!(control.wait_for_return(Duration::from_secs(5)));
        assert_eq!(control.snapshot().thread_state, ThreadState::Returned);
    }
    #[test]
    fn separate_chats_run_concurrently_and_stop_is_not_a_completion_claim() {
        let dispatcher = NativeChatDispatcher::new("H1").unwrap();
        let entered = Arc::new(Barrier::new(3));
        let release = Arc::new(AtomicBool::new(false));
        let starts: Vec<_> = ["D1", "P1"]
            .into_iter()
            .map(|agent| {
                let (entered, release) = (entered.clone(), release.clone());
                dispatcher
                    .start(binding(agent), move |control| {
                        entered.wait();
                        while !release.load(Ordering::Acquire) {
                            control.wait_for_wake(0, Duration::from_millis(5));
                        }
                        Ok(())
                    })
                    .unwrap()
                    .control
            })
            .collect();
        entered.wait();
        dispatcher.request_exit();
        assert!(
            !dispatcher.is_quiescent(),
            "a cancellation request is not a settled thread"
        );
        assert!(dispatcher.start(binding("X1"), |_| Ok(())).is_err());
        release.store(true, Ordering::Release);
        for control in starts {
            control.wake();
            terminal(&control);
        }
        assert!(dispatcher.is_quiescent());
    }
    #[test]
    fn wrong_host_or_changed_binding_never_reuses_an_unrelated_worker() {
        let dispatcher = NativeChatDispatcher::new("H1").unwrap();
        let original = binding("D1");
        let control = dispatcher
            .start(original.clone(), |control| {
                while !control.cancelled() {
                    control.wait_for_wake(0, Duration::from_millis(5));
                }
                Ok(())
            })
            .unwrap()
            .control;
        let mut changed = original.clone();
        changed.agent_id = "P1".into();
        assert!(dispatcher.start(changed, |_| Ok(())).is_err());
        let mut changed = original;
        changed.host_id = "H2".into();
        assert!(dispatcher.start(changed, |_| Ok(())).is_err());
        control.request_stop();
        terminal(&control);
    }
    #[test]
    fn panic_does_not_poison_another_chat_and_restart_is_explicit() {
        let dispatcher = NativeChatDispatcher::new("H1").unwrap();
        let original = binding("D1");
        let first = dispatcher
            .start(original.clone(), |_| panic!("injected worker panic"))
            .unwrap()
            .control;
        terminal(&first);
        assert_eq!(first.snapshot().thread_state, ThreadState::Panicked);
        assert_eq!(dispatcher.snapshots().len(), 1);
        let second = dispatcher.start(original, |_| Ok(())).unwrap();
        assert!(!second.reused);
        terminal(&second.control);
        assert_eq!(second.control.snapshot().generation, 2);
        assert_eq!(
            second.control.snapshot().thread_state,
            ThreadState::Returned
        );
    }
}
