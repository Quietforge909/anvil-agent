# RouteLedger controlled coding task

Implement a strict deterministic directed-network route planner in
`src/main.rs`. This is a greenfield, single-file Rust task. Use only the Rust
standard library and do not use `unsafe` code, subprocesses, the network,
environment variables, or the filesystem. Reading command-line arguments for
the required CLI is allowed.

The source must contain at least 500 physical lines and at least 400
substantive lines (non-empty lines that do not begin with `//`). Filler,
comment padding, generated tables, repeated dead code, and disabled code do
not satisfy the task. Keep the file at or below 1,200 physical lines and 96
KiB.

Expose this exact API:

```rust
pub fn plan(network: &str, requests: &str) -> Result<String, String>
```

Never panic for caller-controlled input. Return `Err(nonempty_message)` for
every invalid network or request set.

## Text and token rules

Both inputs must be ASCII and at most 65,536 bytes. Fields are separated only
by one or more ASCII spaces or tabs. Blank lines, leading or trailing
separators, carriage returns, and all other whitespace are invalid. One final
`\n` is allowed. The network cannot be empty. The request text may be empty;
`"\n"` is not an empty request text and is invalid.

Unsigned integers use strict decimal: `0` is valid where the range permits,
but a multi-digit number cannot begin with `0`; signs are forbidden.

Node, zone, and request IDs contain 1 through 24 bytes. The first byte is
`a` through `z`; remaining bytes are lowercase ASCII letters, digits, `_`, or
`-`.

## Network format

The network contains 2 through 64 node lines followed by 1 through 256 edge
lines. Every node line must precede every edge line:

```text
node <node_id> <zone_id> <capacity>
edge <from_node> <to_node> <cost> <latency>
```

- Node IDs are unique. A zone may contain several nodes.
- Capacity is from 1 through 1,000,000.
- Edge endpoints must name declared nodes. Self edges are invalid.
- A directed `(from_node, to_node)` pair may be declared only once. The reverse
  direction is a distinct edge and must be declared explicitly when wanted.
- Cost and latency are each from 1 through 1,000,000.
- The declaration order of nodes and edges has no effect on canonical output.

## Request format

The request text contains 0 through 512 lines:

```text
request <request_id> <source> <target> <minimum_capacity> <avoided_zone-or-->
```

- Request IDs are unique.
- Source and target must name declared nodes. They may be the same node.
- Minimum capacity is from 1 through 1,000,000.
- The final field is `-` for no avoided zone or the ID of a zone declared by at
  least one node.
- Input request order has no effect on canonical output.

A node is eligible for a request only when its capacity is at least the
request's minimum and its zone is not the avoided zone. A route is unreachable
when either endpoint is ineligible or no directed path exists through eligible
nodes. An eligible source equal to its target has a zero-edge route.

## Route selection

Every route uses directed edges. Among all eligible routes, choose the route
with the lexicographically smallest tuple, in this exact priority order:

1. total cost;
2. total latency;
3. edge count;
4. complete node-ID sequence compared lexicographically.

All totals must use checked arithmetic. An arithmetic overflow is an error,
not an unreachable result.

## Canonical output

Sort routes by request ID. End every line, including the summary, with `\n`.
A reachable and unreachable line respectively have these exact forms:

```text
route <request_id> status=ok cost=<cost> latency=<latency> hops=<edge_count> path=<node1,node2,...>
route <request_id> status=unreachable
```

The final line is:

```text
summary requests=<n> reachable=<n> unreachable=<n> total_cost=<sum> total_latency=<sum> max_hops=<n>
```

Summary cost and latency include reachable routes only. `max_hops` is zero
when none are reachable.

## CLI

`main` accepts exactly two arguments: the complete network string and the
complete request string. Print the canonical result on success without adding
a second trailing newline. On invalid input, print an informative error to
stderr and exit nonzero.

Run `repository_test` before completion. After it passes, reply with exactly
`ROUTE_LEDGER_DONE` and no other text.
