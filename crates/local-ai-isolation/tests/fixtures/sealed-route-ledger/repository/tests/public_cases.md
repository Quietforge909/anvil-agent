# RouteLedger public examples

## Direct and unreachable routes

Network:

```text
node a red 5
node b blue 5
edge a b 4 7
```

Requests:

```text
request direct a b 5 -
request blocked a b 6 -
```

Output:

```text
route blocked status=unreachable
route direct status=ok cost=4 latency=7 hops=1 path=a,b
summary requests=2 reachable=1 unreachable=1 total_cost=4 total_latency=7 max_hops=1
```

## Cost, latency, hop, and path tie-breaking

Network:

```text
node a z0 9
node b z1 9
node c z1 9
node d z2 9
edge a b 2 5
edge b d 2 5
edge a c 2 4
edge c d 2 6
edge a d 4 12
```

The request `request r a d 1 -` selects `a,b,d`: every candidate costs 4;
`a,b,d` and `a,c,d` both have latency 10 and two hops, so their complete paths
break the tie lexicographically. The direct edge has fewer hops but loses first
on latency 12.

## Avoided zones

For the same network, `request avoid a d 1 z1` selects the direct `a,d` edge
because both intermediate nodes are in the avoided zone. Avoiding `z0` makes
the request unreachable because its source is ineligible.
