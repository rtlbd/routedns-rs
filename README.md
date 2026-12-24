# routedns-rs

Multi-tenant DNS resolver in Rust. It is meant to replace the Go RouteDNS
engine behind HAProxy, and then to support every RouteDNS listener and group.

Proprietary: see [LICENSE](LICENSE).

## Status

Phase 2. It has everything that the production pipeline needs. The image is
tested behind HAProxy and with Valkey, but it hasn't run with the real upstream servers yet. Try it on staging first.

| Phase | Content | State |
|---|---|---|
| 0 | TCP listener, PROXY protocol, tenant TLV, `--check`, A/B tool | done |
| 1 | Rate limits, adblock and BD lists, MX/TXT routing, memory cache, BD fail-back, DoT upstreams, TTL limits, ECS, query log, metrics, expired tenants | done |
| 2 | Valkey cache, request coalescing, prefetch, DoQ upstream | done |
| 3 | Other listeners and clients: UDP, DoT, DoH, DoQ | next |
| 4 | Other groups and modifiers | |
| 5 | Other blocklist formats | |
| 6 | ODoH, DTLS, Lua | |

## Usage

```sh
cargo run --bin routedns-rs -- --check examples/static.toml   # validate only
cargo run --bin routedns-rs -- examples/static.toml           # refuses everything
```

[examples/tenants.toml](examples/tenants.toml) is the production pipeline. It
needs the environment variable `VALKEY_PASSWORD`. `RUST_LOG=debug` shows why connections are closed.

An `admin` listener serves the metrics at `/routedns/vars` under the names that
RouteDNS uses, so the expvar exporter, dashboards and alerts can stay as they
are.

## Docker

```sh
docker build -t routedns-rs .
deploy/test/run.py routedns-rs     # tests it behind HAProxy, with fake upstreams
```

CI does the same and pushes the images of `main` (`latest`) and of version tags
to `ghcr.io/rtlbd/routedns-rs`. Keep that package private.

[deploy/compose.routedns.yml](deploy/compose.routedns.yml) runs the image in
place of RouteDNS in the stack of routedns-core. Before using it, note that:

- The configuration is `examples/tenants.toml`. Changes to
  `routedns/config.toml`, by hand or through routedns-api, have no effect, and
  the API reports that a reload timed out.
- A changed configuration needs a restart of the container.
- It uses the same Valkey server with its own keys, so the cache starts empty.
  While both sets of keys exist they share the memory limit of the server.

## Compared with RouteDNS

- A configuration key that isn't supported is an error, not ignored.
- Queries on one connection are resolved concurrently, up to 64, and answered
  as they finish. A slow name doesn't hold up the others.
- A connection isn't closed after 128 queries.
- A tenant code that isn't valid UTF-8 closes the connection.
- When an upstream server closes the connection, unanswered queries are sent
  again on a new one instead of waiting for the timeout.
- The cache ignores the case of names, and keeps answers with and without
  "checking disabled" apart.
- Equal queries that miss the cache at the same time share one upstream query.
  An answer is also cached when its client has left.
- After a failure of Valkey, the cache does without it for a second at a time.
  In RouteDNS every query waits for the timeout.
- `${NAME}` as `redis-password` is read from the environment. It isn't replaced
  anywhere else.
- `a.example` and `b.a.example` can be on the same list. In RouteDNS, a rule
  for a name stops working if there is also one for a name below it.
- An invalid line in a list is skipped instead of failing the list. An empty
  download is a failure. After a failure the next try is a minute later, not
  after the whole refresh period.
- The `available` metric of a fail-back group is the number of resolvers from
  the active one on. In RouteDNS it drifts, even below zero.
- The query log never delays answers. If it can't be written fast enough, lines
  are dropped and counted in `routedns.router.<id>.lost`.
- The type of an answer says whether it came from an upstream server. Only
  those can be cached, so a refusal for one client never reaches another.

## Layout

| Crate | Content |
|---|---|
| `crates/proxy-protocol` | PROXY v1/v2 parser and encoder, no I/O |
| `crates/core` | `Resolver` trait, client info, answers, simple resolvers |
| `crates/groups` | Rate limits, lists, router, fail-back, TTL and ECS modifiers, query log |
| `crates/cache` | Memory and Valkey cache, shared queries, prefetch |
| `crates/upstream` | Clients for DNS over TCP, TLS and QUIC |
| `crates/server` | Configuration, pipeline, listeners, the `routedns-rs` binary |
| `deploy` | Compose file for routedns-core, image test |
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
