# routedns-rs

Multi-tenant DNS resolver in Rust. It is meant to replace the Go RouteDNS
engine behind HAProxy, and then to support every RouteDNS listener and group.

Proprietary: see [LICENSE](LICENSE).

## Status

Phase 0. It can't resolve names yet, so it can't replace anything.

| Phase | Content | State |
|---|---|---|
| 0 | TCP listener, PROXY protocol, tenant TLV, `--check`, A/B tool | done |
| 1 | Rate limits, adblock and BD lists, MX/TXT routing, memory cache, BD fail-back, DoT upstreams, TTL limits, ECS, query log, metrics | next |
| 2 | Valkey cache, request coalescing, prefetch, DoQ upstream, inactive-tenant pipeline | |
| 3 | Other listeners and clients: UDP, DoT, DoH, DoQ, admin | |
| 4 | Other groups and modifiers | |
| 5 | Other blocklist formats | |
| 6 | ODoH, DTLS, Lua | |

## Usage

```sh
cargo run --bin routedns-rs -- --check examples/static.toml   # validate only
cargo run --bin routedns-rs -- examples/static.toml
```

`RUST_LOG=debug` shows why connections are closed.

## Compared with RouteDNS

- A configuration key that isn't supported is an error, not ignored.
- Queries on one connection are resolved concurrently, up to 64, and answered
  as they finish. A slow name doesn't hold up the others.
- A connection isn't closed after 128 queries.
- A tenant code that isn't valid UTF-8 closes the connection.
- The type of an answer says whether it came from an upstream server. Only
  those can be cached, so a refusal for one client never reaches another.

## Layout

| Crate | Content |
|---|---|
| `crates/proxy-protocol` | PROXY v1/v2 parser and encoder, no I/O |
| `crates/core` | `Resolver` trait, client info, answers, simple resolvers |
| `crates/server` | Configuration, pipeline, listeners, the `routedns-rs` binary |
| `crates/ab` | `rdns-ab`, which compares two running resolvers |

## A/B comparison

Run RouteDNS and routedns-rs with equivalent configurations, then:

```sh
cargo run --bin rdns-ab -- --baseline 127.0.0.1:5301 --candidate 127.0.0.1:5311 \
  --queries names.txt --protocol-cases --timeout 10
```

It exits with status 1 if any response differs. TTLs and record order are not
compared. Keep the timeout above 8 seconds: both servers close an idle
connection after that long, and a shorter wait can't see it.
