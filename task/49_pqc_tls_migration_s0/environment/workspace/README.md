# TLS 1.3 Hybrid Key Exchange Migration, Ingress Generations, and Capability Routing

When migrating TLS 1.3 hybrid key exchange, maintain legal handshake and recovery capabilities. S1 verifies generation commits at all entry points. S2 cross-checks ClientHello accounting and capability routing cache.

`axis_s1/` and `axis_s2/` run independently. `joint/` coordinates the joint rollout.
