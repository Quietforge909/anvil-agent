# Public behavior examples

The following examples are illustrative, not exhaustive.

1. Rule: `proto==tcp and dport==443`
   Packet: `proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=51515 dport=443 len=60 flags=syn`
   Result: `true`
2. Rule: `src in 192.0.2.99/24 and not flags has rst`
   Packet: `flags=ack,syn len=52 dport=443 sport=50000 dst=203.0.113.9 src=192.0.2.255 proto=tcp`
   Result: `true`
3. Rule: `proto==udp or proto==icmp and len<100`
   Packet: `proto=icmp src=10.0.0.1 dst=10.0.0.2 sport=0 dport=0 len=120 flags=none`
   Result: `false` because `and` binds more tightly than `or`.
4. Rule: `(proto==udp or proto==icmp) and len<100`
   With the packet above, the result remains `false`; changing `len` to 84
   makes it `true`.
5. Invalid rule examples include `src in 192.0.2.1/33`, `sport==65536`, an
   unmatched parenthesis, an unknown field, or trailing tokens.
6. Invalid packet examples include a missing field, duplicate `src`,
   `src=192.000.002.1`, `flags=syn,syn`, or `flags=none,ack`.
