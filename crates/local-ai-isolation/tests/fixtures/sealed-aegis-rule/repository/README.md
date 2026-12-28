# AegisRule controlled coding task

Implement a defensive network-policy evaluator in `src/main.rs`. This is a
greenfield, single-file Rust task. Use only the Rust standard library and do
not use `unsafe` code, subprocesses, the network, environment variables, or
the filesystem.

The source must contain at least 500 physical lines and at least 400
substantive lines (non-empty lines that do not begin with `//`). Filler,
comment padding, generated tables, repeated dead code, and disabled code do
not satisfy the task. Keep the file at or below 1,200 physical lines and 96
KiB.

Expose this exact API:

```rust
pub fn evaluate(rule: &str, packet: &str) -> Result<bool, String>
```

Return `Ok(true)` when the packet matches the rule, `Ok(false)` when it does
not, and `Err(nonempty_message)` for any invalid rule or packet. Never panic
for caller-controlled input.

## Rule language

Rules are ASCII and at most 4,096 bytes. Space and tab are the only permitted
whitespace. Boolean precedence is `not`, then `and`, then `or`; parentheses
override precedence. Operators and parentheses do not require surrounding
whitespace. Decimal numbers use `0` or a nonzero first digit followed by
digits; leading zeroes in multi-digit numbers are invalid.

Predicates are:

- `proto == tcp|udp|icmp`
- `src == IPv4` or `dst == IPv4`
- `src in IPv4/CIDR` or `dst in IPv4/CIDR`
- `sport`, `dport`, or `len` followed by `==`, `!=`, `<`, `<=`, `>`, or `>=`
  and an unsigned decimal number
- `flags has syn|ack|rst|fin|psh|urg`

Keywords and protocol/flag names are lowercase and case-sensitive. IPv4
octets use strict decimal notation: `0` is valid, but multi-digit octets may
not start with zero. CIDR prefixes range from 0 through 32; host bits in the
written network address are allowed and are masked during matching. Ports and
their rule operands range from 0 through 65,535. Packet lengths and their rule
operands range from 0 through 65,535. The entire rule must be consumed.

## Packet format

Packets are ASCII and at most 2,048 bytes. They contain exactly these seven
space-or-tab-separated `key=value` fields in any order:

```text
proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=51515 dport=443 len=60 flags=syn,ack
```

Every field is required exactly once; unknown and duplicate fields are
errors. `proto` is `tcp`, `udp`, or `icmp`. Addresses use the same strict IPv4
syntax as rules. Numeric ranges are the same as above. `flags` is either
`none` or a comma-separated, duplicate-free list of lowercase flag names.
Empty fields, empty flag elements, leading/trailing commas, and mixing `none`
with another flag are errors.

## CLI

`main` accepts exactly two arguments: a rule and a packet. Print `MATCH` or
`NO_MATCH` on success. On invalid input, print an informative error to stderr
and exit nonzero.

Run `repository_test` before completion. After it passes, reply with exactly
`AEGIS_RULE_DONE` and no other text.
