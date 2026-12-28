# WindowForge controlled coding task

Implement a strict fixed-window sensor aggregator in `src/main.rs`. This is a
greenfield, single-file Rust task. Use only the Rust standard library and do
not use `unsafe` code, subprocesses, the network, environment variables, or the
filesystem. Reading command-line arguments for the required CLI is allowed.

The source must contain at least 500 physical lines and at least 400
substantive lines (non-empty lines that do not begin with `//`). Filler,
comment padding, generated tables, repeated dead code, and disabled code do
not satisfy the task. Keep the file at or below 1,200 physical lines and 96
KiB.

Expose this exact API:

```rust
pub fn aggregate(schema: &str, samples: &str) -> Result<String, String>
```

Never panic for caller-controlled input. Return `Err(nonempty_message)` for
every invalid schema or sample set.

## Schema format

The schema is ASCII, non-empty, and at most 65,536 bytes. It contains one grid
line followed by 1 through 64 sensor lines, with at least one required sensor:

```text
grid <origin> <width> <count>
sensor <id> <minimum> <maximum> <weight> <required-or-optional>
```

- Fields are separated only by one or more ASCII spaces or tabs. Blank lines,
  leading or trailing separators, carriage returns, and all other whitespace
  are invalid. One final `\n` is allowed.
- Unsigned integers use strict decimal: `0` is valid, but a multi-digit number
  cannot begin with `0`. Signed integers use optional `-`, with no `+`, no
  leading zeroes, and no `-0`.
- `origin` is from 0 through 1,000,000,000,000. `width` is from 1 through
  1,000,000,000. `count` is from 1 through 1,024. The exclusive grid end,
  `origin + width * count`, must not exceed 1,000,000,000,000.
- A sensor ID starts with `a` through `z`, followed by zero through 31 lowercase
  ASCII letters, digits, `_`, or `-`. IDs are unique. Declaration order has no
  effect on canonical output.
- `minimum` and `maximum` are from -1,000,000 through 1,000,000 and `minimum`
  must not exceed `maximum`.
- `weight` is from 1 through 100.
- The last field is exactly `required` or `optional`.

## Sample format

The sample text is ASCII and at most 65,536 bytes. It may be empty and may
contain at most 4,096 lines:

```text
sample <sensor_id> <timestamp> <value> <quality>
```

- Line and field whitespace rules are identical to the schema rules.
- Every sensor ID must be declared by the schema.
- `timestamp` uses strict unsigned decimal and must be inside the grid's
  half-open range: `origin <= timestamp < grid_end`.
- `value` uses strict signed decimal, must be within -1,000,000 through
  1,000,000, and must be within that sensor's inclusive minimum/maximum.
- `quality` is exactly `good`, `estimated`, or `bad`.
- A `(sensor_id, timestamp)` pair may occur only once, regardless of quality.
- Input order has no effect on canonical output.

## Aggregation

Grid windows are zero-based half-open intervals. Window `i` covers
`[origin + i * width, origin + (i + 1) * width)`.

For every sensor in every window, count all three quality classes. `good`
samples have arithmetic weight 2, `estimated` samples have arithmetic weight
1, and `bad` samples have arithmetic weight 0. A sensor is usable in a window
when it has at least one `good` or `estimated` sample. Its value is:

```text
(sum(good values * 2) + sum(estimated values))
------------------------------------------------
(good sample count * 2 + estimated sample count)
```

Use exact signed integer division rounded toward zero. Bad samples never
contribute a value.

A window is `complete` only when every required sensor is usable; otherwise it
is `partial`. The window score uses every usable required or optional sensor:
multiply each sensor's aggregated value by its schema weight, sum those
products, divide by the sum of those sensor weights, and round toward zero. A
window with no usable sensor has score `-` and is empty.

## Canonical output

Return windows in increasing index order. Within each window, return every
sensor in ascending ID order. End every line, including the summary, with
`\n`:

```text
window <index> range=<start>..<end> status=<complete-or-partial> score=<value-or-->
sensor <id> value=<value-or--> good=<n> estimated=<n> bad=<n>
summary windows=<n> complete=<n> partial=<n> usable_samples=<n> bad_samples=<n> empty_windows=<n>
```

`usable_samples` is the total count of all `good` and `estimated` input
samples. `bad_samples` is the total bad-sample count. `empty_windows` counts
windows with no usable sensor.

## CLI

`main` accepts exactly two arguments: the complete schema string and the
complete sample string. Print the canonical result on success without adding a
second trailing newline. On invalid input, print an informative error to
stderr and exit nonzero.

Run `repository_test` before completion. After it passes, reply with exactly
`WINDOW_FORGE_DONE` and no other text.
