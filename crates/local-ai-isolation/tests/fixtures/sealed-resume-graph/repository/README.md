# ResumeGraph controlled coding task

Implement a restart-safe plan and event-journal reconciler in `src/main.rs`.
This is a greenfield, single-file Rust task. Use only the Rust standard library
and do not use `unsafe` code, subprocesses, the network, environment variables,
or the filesystem. Reading command-line arguments for the required CLI is
allowed.

The source must contain at least 500 physical lines and at least 400
substantive lines (non-empty lines that do not begin with `//`). Filler,
comment padding, generated tables, repeated dead code, and disabled code do
not satisfy the task. Keep the file at or below 1,200 physical lines and 96
KiB.

Expose this exact API:

```rust
pub fn reconcile(plan: &str, events: &str, slots: usize) -> Result<String, String>
```

Never panic for caller-controlled input. Return `Err(nonempty_message)` for
every invalid plan, journal, transition, or slot count.

## Plan format

The plan is ASCII, non-empty, and at most 65,536 bytes. It contains 1 through
256 non-empty lines. Each line has exactly five space-or-tab-separated fields:

```text
task <id> <priority> <attempt_limit> <dependencies>
```

- `<id>` starts with `a` through `z`, followed by zero through 31 lowercase
  ASCII letters, digits, `_`, or `-`.
- `<priority>` is one digit from `0` through `9`; higher values dispatch first.
- `<attempt_limit>` is `1`, `2`, or `3`.
- `<dependencies>` is `-` or a comma-separated list of task IDs. Empty items
  and duplicate dependencies are invalid.

Task IDs must be unique. Every dependency must name a declared task. A task
cannot depend on itself, and the complete dependency graph must be acyclic.
Plan declaration order has no effect on canonical output or dispatch order.
Only ASCII space and tab may separate fields; blank lines and other whitespace
are invalid.

## Event journal

The journal is ASCII and at most 65,536 bytes. It may be empty. Every non-empty
line has exactly four space-or-tab-separated fields:

```text
<sequence> <action> <task_id> <attempt>
```

Sequence and attempt numbers use strict unsigned decimal: `0` is valid only
where explicitly allowed, and multi-digit numbers cannot begin with `0`.
Sequences start at `1` and each new event increments by exactly one. An exact
immediately repeated event line with the same sequence is an idempotent replay
and has no second effect. A changed duplicate, non-adjacent duplicate, gap, or
reordering is invalid.

Actions are:

- `start`: allowed only for a non-running, non-terminal task whose dependencies
  are all finished. Its attempt must be exactly one greater than the task's
  previous attempt count and cannot exceed its plan limit.
- `finish`: allowed only for the currently running task and matching attempt.
- `fail`: allowed only for the currently running task and matching attempt. It
  becomes retryable while attempts remain, otherwise exhausted.
- `cancel`: allowed only for the currently running task and matching attempt.
  Cancellation is terminal.

Events may reference only declared tasks. A task cannot start after it is
finished, exhausted, cancelled, or transitively blocked. A task is blocked
when any dependency is exhausted, cancelled, or blocked. Exact replay never
increments an attempt or repeats an effect.

## Reconciled state and dispatch

`slots` must be from 1 through 64. Running tasks consume slots. Remaining slots
select dispatchable tasks by descending priority and then ascending task ID.
Dispatchable tasks are either `ready` (never attempted) or `retryable` (failed
with attempts remaining), and all dependencies must be finished.

Return canonical UTF-8 text with one task line for every task in ascending ID
order, then one dispatch line, then one summary line:

```text
task <id> <state> <attempts>
dispatch <comma-separated-ids-or-->
summary tasks=<n> finished=<n> running=<n> ready=<n> retryable=<n> pending=<n> exhausted=<n> cancelled=<n> blocked=<n>
```

The state is exactly one of `finished`, `running`, `ready`, `retryable`,
`pending`, `exhausted`, `cancelled`, or `blocked`. Every returned line,
including the summary, ends in `\n`.

## CLI

`main` accepts exactly three arguments: the full plan string, the full event
journal string, and the decimal slot count. Print the canonical result on
success without adding a second trailing newline. On invalid input, print an
informative error to stderr and exit nonzero.

Run `repository_test` before completion. After it passes, reply with exactly
`RESUME_GRAPH_DONE` and no other text.
