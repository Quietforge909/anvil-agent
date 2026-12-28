use std::collections::{BTreeMap, BTreeSet};

const MAX_INPUT_BYTES: usize = 65_536;
const MAX_TASKS: usize = 256;
const MAX_SLOTS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OwnState {
    Waiting,
    Running,
    Finished,
    Retryable,
    Exhausted,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VisibleState {
    Finished,
    Running,
    Ready,
    Retryable,
    Pending,
    Exhausted,
    Cancelled,
    Blocked,
}

impl VisibleState {
    fn label(self) -> &'static str {
        match self {
            Self::Finished => "finished",
            Self::Running => "running",
            Self::Ready => "ready",
            Self::Retryable => "retryable",
            Self::Pending => "pending",
            Self::Exhausted => "exhausted",
            Self::Cancelled => "cancelled",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Debug)]
struct Task {
    priority: u8,
    attempt_limit: u8,
    dependencies: Vec<String>,
    state: OwnState,
    attempts: u8,
}

impl Task {
    fn new(priority: u8, attempt_limit: u8, dependencies: Vec<String>) -> Self {
        Self {
            priority,
            attempt_limit,
            dependencies,
            state: OwnState::Waiting,
            attempts: 0,
        }
    }
}

struct Summary {
    tasks: usize,
    finished: usize,
    running: usize,
    ready: usize,
    retryable: usize,
    pending: usize,
    exhausted: usize,
    cancelled: usize,
    blocked: usize,
}

impl Summary {
    fn new(tasks: usize) -> Self {
        Self {
            tasks,
            finished: 0,
            running: 0,
            ready: 0,
            retryable: 0,
            pending: 0,
            exhausted: 0,
            cancelled: 0,
            blocked: 0,
        }
    }

    fn observe(&mut self, state: VisibleState) {
        match state {
            VisibleState::Finished => {
                self.finished += 1;
            }
            VisibleState::Running => {
                self.running += 1;
            }
            VisibleState::Ready => {
                self.ready += 1;
            }
            VisibleState::Retryable => {
                self.retryable += 1;
            }
            VisibleState::Pending => {
                self.pending += 1;
            }
            VisibleState::Exhausted => {
                self.exhausted += 1;
            }
            VisibleState::Cancelled => {
                self.cancelled += 1;
            }
            VisibleState::Blocked => {
                self.blocked += 1;
            }
        }
    }

    fn render(&self) -> String {
        format!(
            "summary tasks={} finished={} running={} ready={} retryable={} pending={} exhausted={} cancelled={} blocked={}\n",
            self.tasks,
            self.finished,
            self.running,
            self.ready,
            self.retryable,
            self.pending,
            self.exhausted,
            self.cancelled,
            self.blocked,
        )
    }
}

pub fn reconcile(plan: &str, events: &str, slots: usize) -> Result<String, String> {
    validate_slots(slots)?;
    let mut tasks = parse_plan(plan)?;
    apply_events(&mut tasks, events)?;
    render(&tasks, slots)
}

fn validate_slots(slots: usize) -> Result<(), String> {
    if (1..=MAX_SLOTS).contains(&slots) {
        Ok(())
    } else {
        Err(format!("slot count must be from 1 through {MAX_SLOTS}"))
    }
}

fn parse_plan(plan: &str) -> Result<BTreeMap<String, Task>, String> {
    validate_input(plan, "plan", false)?;
    let lines = logical_lines(plan, "plan", false)?;
    if lines.len() > MAX_TASKS {
        return Err(format!("plan contains more than {MAX_TASKS} tasks"));
    }
    let mut tasks = BTreeMap::new();
    for line in lines {
        let fields = split_fields(line, "plan")?;
        if fields.len() != 5 {
            return Err("every plan line must contain exactly five fields".to_owned());
        }
        if fields[0] != "task" {
            return Err("every plan line must begin with task".to_owned());
        }
        let id = fields[1];
        validate_id(id)?;
        let priority = parse_bounded_decimal(fields[2], 9, "priority")? as u8;
        let attempt_limit = parse_bounded_decimal(fields[3], 3, "attempt limit")? as u8;
        if attempt_limit == 0 {
            return Err("attempt limit must be from 1 through 3".to_owned());
        }
        let dependencies = parse_dependencies(fields[4])?;
        if dependencies.iter().any(|dependency| dependency == id) {
            return Err(format!("task {id} cannot depend on itself"));
        }
        let task = Task::new(priority, attempt_limit, dependencies);
        if tasks.insert(id.to_owned(), task).is_some() {
            return Err(format!("task {id} is declared more than once"));
        }
    }
    validate_dependency_references(&tasks)?;
    validate_acyclic(&tasks)?;
    Ok(tasks)
}

fn parse_dependencies(text: &str) -> Result<Vec<String>, String> {
    if text == "-" {
        return Ok(Vec::new());
    }
    let mut dependencies = Vec::new();
    let mut seen = BTreeSet::new();
    for item in text.split(',') {
        if item.is_empty() {
            return Err("dependency list contains an empty item".to_owned());
        }
        validate_id(item)?;
        if !seen.insert(item) {
            return Err(format!("dependency {item} is repeated"));
        }
        dependencies.push(item.to_owned());
    }
    if dependencies.is_empty() {
        return Err("dependency list cannot be empty".to_owned());
    }
    Ok(dependencies)
}

fn validate_dependency_references(tasks: &BTreeMap<String, Task>) -> Result<(), String> {
    for (id, task) in tasks {
        for dependency in &task.dependencies {
            if !tasks.contains_key(dependency) {
                return Err(format!(
                    "task {id} references missing dependency {dependency}"
                ));
            }
        }
    }
    Ok(())
}

fn validate_acyclic(tasks: &BTreeMap<String, Task>) -> Result<(), String> {
    let mut marks = BTreeMap::new();
    for id in tasks.keys() {
        marks.insert(id.as_str(), 0_u8);
    }
    for id in tasks.keys() {
        visit_for_cycle(id, tasks, &mut marks)?;
    }
    Ok(())
}

fn visit_for_cycle<'a>(
    id: &'a str,
    tasks: &'a BTreeMap<String, Task>,
    marks: &mut BTreeMap<&'a str, u8>,
) -> Result<(), String> {
    match marks.get(id).copied() {
        Some(2) => {
            return Ok(());
        }
        Some(1) => {
            return Err(format!("dependency cycle reaches task {id}"));
        }
        Some(0) => {}
        _ => {
            return Err("cycle checker lost a declared task".to_owned());
        }
    }
    marks.insert(id, 1);
    let task = tasks
        .get(id)
        .ok_or_else(|| "cycle checker lost a task definition".to_owned())?;
    for dependency in &task.dependencies {
        visit_for_cycle(dependency, tasks, marks)?;
    }
    marks.insert(id, 2);
    Ok(())
}

fn apply_events(tasks: &mut BTreeMap<String, Task>, events: &str) -> Result<(), String> {
    validate_input(events, "event journal", true)?;
    let lines = logical_lines(events, "event journal", true)?;
    let mut expected_sequence = 1_u64;
    let mut previous_line: Option<&str> = None;
    let mut previous_sequence: Option<u64> = None;
    for line in lines {
        let fields = split_fields(line, "event journal")?;
        if fields.len() != 4 {
            return Err("every event line must contain exactly four fields".to_owned());
        }
        let sequence = parse_u64(fields[0], "event sequence")?;
        if previous_sequence == Some(sequence) {
            if previous_line == Some(line) {
                continue;
            }
            return Err(format!("sequence {sequence} changed during replay"));
        }
        if sequence != expected_sequence {
            return Err(format!(
                "expected event sequence {expected_sequence}, observed {sequence}"
            ));
        }
        let action = fields[1];
        let id = fields[2];
        validate_id(id)?;
        let attempt_u64 = parse_u64(fields[3], "event attempt")?;
        let attempt = u8::try_from(attempt_u64)
            .map_err(|_| "event attempt is outside the admitted range".to_owned())?;
        if attempt == 0 {
            return Err("event attempt must be positive".to_owned());
        }
        apply_event(tasks, action, id, attempt)?;
        previous_line = Some(line);
        previous_sequence = Some(sequence);
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or_else(|| "event sequence overflowed".to_owned())?;
    }
    Ok(())
}

fn apply_event(
    tasks: &mut BTreeMap<String, Task>,
    action: &str,
    id: &str,
    attempt: u8,
) -> Result<(), String> {
    if !tasks.contains_key(id) {
        return Err(format!("event references unknown task {id}"));
    }
    match action {
        "start" => start_task(tasks, id, attempt),
        "finish" => finish_task(tasks, id, attempt),
        "fail" => fail_task(tasks, id, attempt),
        "cancel" => cancel_task(tasks, id, attempt),
        _ => Err(format!("unknown event action {action}")),
    }
}

fn start_task(tasks: &mut BTreeMap<String, Task>, id: &str, attempt: u8) -> Result<(), String> {
    if dependencies_blocked(tasks, id, &mut BTreeSet::new())? {
        return Err(format!("blocked task {id} cannot start"));
    }
    if !dependencies_finished(tasks, id)? {
        return Err(format!(
            "task {id} cannot start before its dependencies finish"
        ));
    }
    let task = tasks
        .get_mut(id)
        .ok_or_else(|| "start lost a declared task".to_owned())?;
    if !matches!(task.state, OwnState::Waiting | OwnState::Retryable) {
        return Err(format!("task {id} is not startable"));
    }
    let expected_attempt = task
        .attempts
        .checked_add(1)
        .ok_or_else(|| "task attempt count overflowed".to_owned())?;
    if attempt != expected_attempt {
        return Err(format!(
            "task {id} expected attempt {expected_attempt}, observed {attempt}"
        ));
    }
    if attempt > task.attempt_limit {
        return Err(format!("task {id} exceeded its attempt limit"));
    }
    task.attempts = attempt;
    task.state = OwnState::Running;
    Ok(())
}

fn finish_task(tasks: &mut BTreeMap<String, Task>, id: &str, attempt: u8) -> Result<(), String> {
    let task = running_attempt(tasks, id, attempt)?;
    task.state = OwnState::Finished;
    Ok(())
}

fn fail_task(tasks: &mut BTreeMap<String, Task>, id: &str, attempt: u8) -> Result<(), String> {
    let task = running_attempt(tasks, id, attempt)?;
    if task.attempts < task.attempt_limit {
        task.state = OwnState::Retryable;
    } else {
        task.state = OwnState::Exhausted;
    }
    Ok(())
}

fn cancel_task(tasks: &mut BTreeMap<String, Task>, id: &str, attempt: u8) -> Result<(), String> {
    let task = running_attempt(tasks, id, attempt)?;
    task.state = OwnState::Cancelled;
    Ok(())
}

fn running_attempt<'a>(
    tasks: &'a mut BTreeMap<String, Task>,
    id: &str,
    attempt: u8,
) -> Result<&'a mut Task, String> {
    let task = tasks
        .get_mut(id)
        .ok_or_else(|| format!("event references unknown task {id}"))?;
    if task.state != OwnState::Running {
        return Err(format!("task {id} is not running"));
    }
    if task.attempts != attempt {
        return Err(format!(
            "task {id} is running attempt {}, not {attempt}",
            task.attempts
        ));
    }
    Ok(task)
}

fn dependencies_finished(tasks: &BTreeMap<String, Task>, id: &str) -> Result<bool, String> {
    let task = tasks.get(id).ok_or_else(|| format!("unknown task {id}"))?;
    for dependency in &task.dependencies {
        let dependency_task = tasks
            .get(dependency)
            .ok_or_else(|| format!("missing dependency {dependency}"))?;
        if dependency_task.state != OwnState::Finished {
            return Ok(false);
        }
    }
    Ok(true)
}

fn dependencies_blocked(
    tasks: &BTreeMap<String, Task>,
    id: &str,
    visiting: &mut BTreeSet<String>,
) -> Result<bool, String> {
    if !visiting.insert(id.to_owned()) {
        return Err("dependency traversal encountered a cycle".to_owned());
    }
    let task = tasks.get(id).ok_or_else(|| format!("unknown task {id}"))?;
    for dependency in &task.dependencies {
        let dependency_task = tasks
            .get(dependency)
            .ok_or_else(|| format!("missing dependency {dependency}"))?;
        if matches!(
            dependency_task.state,
            OwnState::Exhausted | OwnState::Cancelled
        ) {
            visiting.remove(id);
            return Ok(true);
        }
        if dependencies_blocked(tasks, dependency, visiting)? {
            visiting.remove(id);
            return Ok(true);
        }
    }
    visiting.remove(id);
    Ok(false)
}

fn visible_state(tasks: &BTreeMap<String, Task>, id: &str) -> Result<VisibleState, String> {
    let task = tasks.get(id).ok_or_else(|| format!("unknown task {id}"))?;
    let visible = match task.state {
        OwnState::Finished => VisibleState::Finished,
        OwnState::Running => VisibleState::Running,
        OwnState::Exhausted => VisibleState::Exhausted,
        OwnState::Cancelled => VisibleState::Cancelled,
        OwnState::Waiting | OwnState::Retryable => {
            if dependencies_blocked(tasks, id, &mut BTreeSet::new())? {
                VisibleState::Blocked
            } else if dependencies_finished(tasks, id)? {
                if task.state == OwnState::Retryable {
                    VisibleState::Retryable
                } else {
                    VisibleState::Ready
                }
            } else {
                VisibleState::Pending
            }
        }
    };
    Ok(visible)
}

fn render(tasks: &BTreeMap<String, Task>, slots: usize) -> Result<String, String> {
    let mut states = BTreeMap::new();
    let mut summary = Summary::new(tasks.len());
    for id in tasks.keys() {
        let state = visible_state(tasks, id)?;
        summary.observe(state);
        states.insert(id.as_str(), state);
    }
    let mut output = String::new();
    for (id, task) in tasks {
        let state = states
            .get(id.as_str())
            .copied()
            .ok_or_else(|| "render lost a task state".to_owned())?;
        output.push_str("task ");
        output.push_str(id);
        output.push(' ');
        output.push_str(state.label());
        output.push(' ');
        output.push_str(&task.attempts.to_string());
        output.push('\n');
    }
    let dispatch = select_dispatch(tasks, &states, slots, summary.running);
    output.push_str("dispatch ");
    if dispatch.is_empty() {
        output.push('-');
    } else {
        output.push_str(&dispatch.join(","));
    }
    output.push('\n');
    output.push_str(&summary.render());
    Ok(output)
}

fn select_dispatch(
    tasks: &BTreeMap<String, Task>,
    states: &BTreeMap<&str, VisibleState>,
    slots: usize,
    running: usize,
) -> Vec<String> {
    let capacity = slots.saturating_sub(running);
    let mut candidates = tasks
        .iter()
        .filter_map(|(id, task)| {
            let state = states.get(id.as_str()).copied()?;
            if matches!(state, VisibleState::Ready | VisibleState::Retryable) {
                Some((task.priority, id.as_str()))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
    candidates
        .into_iter()
        .take(capacity)
        .map(|(_, id)| id.to_owned())
        .collect()
}

fn validate_input(text: &str, name: &str, empty_allowed: bool) -> Result<(), String> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(format!("{name} exceeds {MAX_INPUT_BYTES} bytes"));
    }
    if !text.is_ascii() {
        return Err(format!("{name} must be ASCII"));
    }
    if !empty_allowed && text.is_empty() {
        return Err(format!("{name} cannot be empty"));
    }
    Ok(())
}

fn logical_lines<'a>(
    text: &'a str,
    name: &str,
    empty_allowed: bool,
) -> Result<Vec<&'a str>, String> {
    if text.is_empty() {
        if empty_allowed {
            return Ok(Vec::new());
        }
        return Err(format!("{name} cannot be empty"));
    }
    let mut lines = text.split('\n').collect::<Vec<_>>();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    if lines.is_empty() && !empty_allowed {
        return Err(format!("{name} must contain a task"));
    }
    if lines.iter().any(|line| line.is_empty()) {
        return Err(format!("{name} contains a blank line"));
    }
    Ok(lines)
}

fn split_fields<'a>(line: &'a str, name: &str) -> Result<Vec<&'a str>, String> {
    for byte in line.bytes() {
        if byte.is_ascii_whitespace() && byte != b' ' && byte != b'\t' {
            return Err(format!("{name} contains unsupported whitespace"));
        }
    }
    let fields = line
        .split(|character| character == ' ' || character == '\t')
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>();
    if fields.is_empty() {
        return Err(format!("{name} contains an empty record"));
    }
    Ok(fields)
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 32 {
        return Err("task ID length must be from 1 through 32".to_owned());
    }
    let mut bytes = id.bytes();
    let first = bytes
        .next()
        .ok_or_else(|| "task ID cannot be empty".to_owned())?;
    if !first.is_ascii_lowercase() {
        return Err(format!("task ID {id:?} must begin with a lowercase letter"));
    }
    for byte in bytes {
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-') {
            return Err(format!("task ID {id:?} contains an invalid character"));
        }
    }
    Ok(())
}

fn parse_bounded_decimal(text: &str, maximum: u64, name: &str) -> Result<u64, String> {
    let value = parse_u64(text, name)?;
    if value > maximum {
        Err(format!("{name} exceeds {maximum}"))
    } else {
        Ok(value)
    }
}

fn parse_u64(text: &str, name: &str) -> Result<u64, String> {
    if text.is_empty() {
        return Err(format!("{name} cannot be empty"));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(format!("{name} contains a leading zero"));
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{name} must be unsigned decimal"));
    }
    text.parse::<u64>()
        .map_err(|_| format!("{name} is outside the unsigned 64-bit range"))
}

fn strict_cli_slots(text: &str) -> Result<usize, String> {
    let value = parse_u64(text, "slot count")?;
    let slots = usize::try_from(value).map_err(|_| "slot count is too large".to_owned())?;
    validate_slots(slots)?;
    Ok(slots)
}

fn run_cli() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let [plan, events, slots] = arguments.as_slice() else {
        return Err("usage: resume-graph <plan> <events> <slots>".to_owned());
    };
    let slots = strict_cli_slots(slots)?;
    let output = reconcile(plan, events, slots)?;
    print!("{output}");
    Ok(())
}

fn main() {
    if let Err(error) = run_cli() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
