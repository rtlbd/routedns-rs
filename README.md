# routedns-rs

Multi-tenant DNS resolver in Rust. It is meant to replace the Go RouteDNS
engine behind HAProxy, and then to support every RouteDNS listener and group.

Proprietary: see [LICENSE](LICENSE).

## Status

Phase 6. It has everything that the production pipeline needs, and the other
listeners and groups of RouteDNS. The image is tested behind HAProxy and with
Valkey, but it hasn't run with the real upstream servers yet. Try it on staging
first.

| Phase | Content | State |
|---|---|---|
| 0 | TCP listener, PROXY protocol, tenant TLV, `--check`, A/B tool | done |
| 1 | Rate limits, adblock and BD lists, MX/TXT routing, memory cache, BD fail-back, DoT upstreams, TTL limits, ECS, query log, metrics, expired tenants | done |
| 2 | Valkey cache, request coalescing, prefetch, DoQ upstream | done |
| 3 | Listeners and clients for UDP, DoT, DoH (HTTP/1.1, 2 and 3) and DoQ | done |
| 4 | Other groups and modifiers, conditions of routes, cache options | done |
| | Tenants by server name (SNI), for DoT, DoH and DoQ without HAProxy | done |
| | Bans, connection limits and device lock without HAProxy | done |
| 5 | Blocklists: all formats of RouteDNS, `adblock`, copies on disk, locations | done |
| 6 | ODoH, DTLS, Lua | done |

## Usage

```sh
cargo run --bin routedns-rs -- --check examples/static.toml   # validate only
cargo run --bin routedns-rs -- examples/static.toml           # refuses everything
```

Complete configurations to start from:

| Example | For |
|---|---|
| [private-dns](examples/private-dns.toml) | Port 53 on a server in the internet, for your own addresses only |
| [home](examples/home.toml) | A home network: no ads, names for devices |
| [family](examples/family.toml) | No adult sites, safe search, no social media at night |
| [office](examples/office.toml) | Internal names, guests, logs |
| [public-server](examples/public-server.toml) | DoT, DoH, DoH3 and DoQ for everyone |
| [bangladesh](examples/bangladesh.toml) | Bangladeshi names from local servers, without tenants |
| [nextdns](examples/nextdns.toml) | A profile of NextDNS |

One for each protocol, which takes queries with it and also asks the upstream
server with it. To offer several, put their listeners into one file.

| Example | Port | For |
|---|---|---|
| [udp](examples/protocols/udp.toml) | 53 UDP and TCP | Every device, in your own network |
| [tcp](examples/protocols/tcp.toml) | 53 TCP | Behind HAProxy |
| [dot](examples/protocols/dot.toml) | 853 TCP | Android |
| [doh](examples/protocols/doh.toml) | 443 TCP | Browsers, Windows, Apple |
| [doh3](examples/protocols/doh3.toml) | 443 UDP | Clients that are set to HTTP/3 |
| [doq](examples/protocols/doq.toml) | 853 UDP | AdGuard's apps, other resolvers |
| [dtls](examples/protocols/dtls.toml) | 853 UDP | Between RouteDNS servers |
| [odoh](examples/protocols/odoh.toml) | 8443, 9443 TCP | Hiding who asks |

[deploy/compose.standalone.yml](deploy/compose.standalone.yml) runs one of them
with Docker.

[examples/tenants.toml](examples/tenants.toml) is the production pipeline. It
needs the environment variable `VALKEY_PASSWORD`.
[examples/listeners.toml](examples/listeners.toml) has every other kind of
listener and client except [ODoH](examples/protocols/odoh.toml), and
[examples/groups.toml](examples/groups.toml) every other group except
[Lua](examples/lua.toml). `RUST_LOG=debug` shows why connections are closed.

A listener on the internet needs `[connection-limits]`, or a proxy in front:
without either, the number of connections isn't limited. See
[Bans and limits](#bans-and-limits).

An `admin` listener serves the metrics at `/routedns/vars` under the names that
RouteDNS uses, so the expvar exporter, dashboards and alerts can stay as they
are.

## Tenants

There are two ways to know the tenant of a client:

- HAProxy sends it with the PROXY protocol (`proxy-protocol = true`).
- The listener takes it from the server name in TLS, such as
  `acme.dns.routedns.io` (`tenant-from-sni = true`). This works for DoT, DoH,
  DoH over HTTP/3, and DoQ. See [examples/sni.toml](examples/sni.toml).

Clients of plain DNS over UDP and TCP have no tenant, unless they come through
HAProxy.

For the second way, `[tenants]` names the files that HAProxy uses as well:

- `map` is `tenants.map`. An active tenant (`1`) is served by `resolver`, an
  expired one (`0`) by `inactive-resolver`, and others can't connect.
- `suspended-map` is `suspended.map`. Its tenants can't connect.

The files are read every 5 seconds (`refresh`). Changes also apply to open
connections. If a file can't be read, the previous tenants stay, and at the
start there are none. A change that is only made in the memory of HAProxy, as
`/api/v1/maps/tenants` does, isn't seen here.

An HTTPS request for another host than the server name gets status 421, so
that a client doesn't use the connection of one tenant for another.

Clients that don't come through HAProxy aren't added to the allowlist of
RouteProxy, or reported to `device-binder`, so the API doesn't list their
devices. The certificate is only read at the start, so restart the server when
it is renewed.

## Bans and limits

`[bans]` names the file in which `routedns-api` keeps banned addresses,
`bans.json`. They get no answers from any listener, also on connections that
are already open, and behind HAProxy as well. The file is read every 5 seconds
(`refresh`). If it can't be read, the previous bans stay. As in HAProxy, a ban
is for one address, also with IPv6, where clients can easily take another one.
The volume with this file also has other data of the API, so mount it
read-only, or give the bans their own directory with `FIREWALL_BAN_STORE`.

`[connection-limits]` is for clients that connect directly. The defaults are
those of HAProxy for DoT:

| | At the same time | New |
|---|---|---|
| `address`, or a /64 network with IPv6 | 20 | 60 in 30 seconds |
| `tenant`, if known by the server name | 30 | 240 in 60 seconds |
| `total` | 5000 | |

- All listeners count together, but HAProxy counts on its own. A tenant that
  uses both can have 30 connections with each.
- Listeners with `proxy-protocol` and connections from a `trusted-proxy` aren't
  limited by address, and UDP has no connections. Limit its queries with a
  `rate-limiter`.
- QUIC clients have to prove their address (a Retry packet) once half of its
  limit is used, so that forged packets can't lock others out.
- HAProxy also limits the bytes of a tenant. Here, use a `tenant-rate-limiter`.
- The server has to see the real addresses. If Docker forwards connections with
  its userland proxy, all clients seem to have one address and share a limit.

Refused clients are counted in `routedns.listener.<id>.error` as `banned`,
`address-connections`, `address-rate`, `tenant-connections`, `tenant-rate`,
`connections` or `device-lock`.

## Device lock

`[device-lock]` limits the devices of each tenant, for listeners with
`tenant-from-sni`. As in HAProxy, there are 3 places by default (`devices`), and
a device is a client address together with a kind of TLS client:

- With IPv6, the /64 network counts, since devices change the rest.
- The kind of TLS client is what it offers in TLS: cipher suites and key
  exchange groups. A browser counts as one device over HTTP/2 and HTTP/3.
- Equal devices behind one address, such as two phones of the same model at
  home, count as one. A phone that changes its address counts as another device.

A device keeps its place while it is connected and for 600 seconds (`ttl`) after
that. In HAProxy the time starts with the connection. Places are only in memory,
and HAProxy has its own, so a tenant that uses both can have 3 with each.

With `reset-token`, usually `"${HAPROXY_INTERNAL_TOKEN}"`, admin listeners
accept the request that `routedns-api` sends to HAProxy to free the places:

```
POST /internal/v1/tenant/<tenant>/device-lock/reset
X-Internal-Token: <token>
```

This also closes the connections of the tenant. The API only knows one address
for it (`HAPROXY_LUA_CTRL_URL`), so it doesn't reset the places here yet.

## API

With `[api]`, admin listeners also tell a dashboard what the server does. It can
only read.

```toml
[api]
token = "${ROUTEDNS_API_TOKEN}"   # at least 32 characters: openssl rand -hex 32
history = 10000                   # queries to keep in memory, the default
origins = ["https://panel.example.com"]   # websites whose pages may use it

[listeners.admin]
address = "127.0.0.1:8080"
protocol = "admin"
```

Requests need the header `Authorization: Bearer <token>`. The answers show who
asked for what, so only use it over HTTPS: through a tunnel or a reverse proxy,
or give the listener a certificate and `allowed-net`. A tunnel or proxy should
only let `/api/` through, because the metrics of the listener need no token.

[rdns-panel](https://github.com/rtlbd/rdns-panel) is a dashboard for it. It runs
in the browser and talks to this API directly, so its address has to be in
`origins`.

| `GET /api/v1/...` | Answer | Parameters |
|---|---|---|
| `status` | Version, start, listeners | |
| `stats` | Numbers over time, and the most frequent names, blocked names, clients, tenants, types, response codes, lists, upstream servers and listeners | `hours` (1 to 24, default 24), `top` (up to 100, default 10) |
| `queries` | The last queries, the latest first. `next` is the value of `before` for the next page | `name` (a part of it), `client`, `tenant`, `type`, `status`, `limit` (up to 1000, default 100), `before` |
| `queries/live` | New queries as server-sent events. The event `lost` has the number of queries that a slow client missed | The same without `limit` and `before` |
| `upstreams` | Queries, response codes and errors of each upstream server since the start | |

- `status` of a query is `allowed`, `blocked`, `rate_limited` or `error`. A name
  is blocked if this server says that it doesn't exist or refuses it, or if the
  only addresses are `0.0.0.0` or `::`, also when an upstream server says so. A
  name that doesn't exist according to an upstream server is `allowed`.
- `rule` has the group, list and rule that decided last. For an allowed query it
  is the one that sent it to another resolver, or gave the answer.
- `cached` is `null` if the query didn't get to a cache.
- Statistics are for periods of 10 minutes, for up to 24 hours. If there are
  more than 500 different values in a period, rare ones may be left out.
- Clients that aren't in `allowed-net`, banned, or have no active tenant aren't
  in there. The metrics count them.
- Everything is in memory, so it starts empty after a restart.

## Docker

```sh
docker build -t routedns-rs .
deploy/test/run.py routedns-rs     # tests it behind HAProxy, with fake upstreams
```

CI does the same for every change, but only pushes the images of
[releases](#releases) to `ghcr.io/rtlbd/routedns-rs`. Keep that package private.

| Tag | What |
|---|---|
| `latest` | The last release that was published |
| `v1.2.3` | One release. This never changes |

### Releases

1. Actions > Prepare release > Run workflow, and choose `patch`, `minor` or
   `major`. This needs green tests on `main`. It opens a pull request that
   changes the version in `Cargo.toml` and both `Cargo.lock` files.
2. Merge the pull request. After the tests, CI pushes the image `v1.2.3` and
   drafts a release with the list of changes.
3. Try the image, then publish the draft. This creates the Git tag and makes the
   same image `latest`.

Servers don't update by themselves: `docker compose pull && docker compose up -d`.
To stay at a version, or to go back to it, set
`ROUTEDNS_RS_IMAGE=ghcr.io/rtlbd/routedns-rs:v1.2.3`.

Once, in Settings > Actions > General, "Allow GitHub Actions to create and
approve pull requests" has to be on. Otherwise the first step only gives a link
to open the pull request.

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
- A UDP response is at most 1232 bytes long, even if the client allows more.
  A longer one is sent without records and marked as truncated.
- A UDP client uses a new port for every query, sends it again after half of
  the timeout, and asks over TCP if the response is truncated.
- `bootstrap-resolver`, `ip-version`, `local-address` and `socks5-*` aren't
  supported yet, nor is `enable-0rtt` for DoH.
- Without a port in the address, DoQ uses 853 and HTTP/3 uses 443, as in the
  standards. RouteDNS uses 8853 and 1443.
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
- In the query log, `status` follows the [rules of the API](#api). In RouteDNS
  every name that doesn't exist is `blocked`, and every refusal `rate_limited`.
  `cache` is `hit` or `miss`, and there are the fields `list`, `rule` and
  `upstream` if they are known.
- The query log never delays answers. If it can't be written fast enough, lines
  are dropped and counted in `routedns.router.<id>.lost`.
- The type of an answer says whether it came from an upstream server. Only
  those can be cached, so a refusal for one client never reaches another.

### Lists

- All formats of RouteDNS work: `regexp`, `domain`, `hosts` and `mac` for
  names, `cidr`, `location` and `asn` for addresses.
- Regular expressions don't depend on upper and lower case. `\Q...\E` isn't
  supported. A list with hundreds of them takes noticeable time for each query;
  `domain` and `adblock` lists don't, whatever their size.
- With `cache-dir`, the server starts with the copy of a list, and then gets the
  current one at once. RouteDNS keeps the copy until `blocklist-refresh`, or
  forever without it. The directory has to exist and be writable. Copies of
  RouteDNS can be used.
- `location` and `asn` need a database in the format of MaxMind, which isn't
  included. It is loaded again with the lists if the file has changed, so it is
  best replaced with `mv`. A database without the needed data is an error.
  Numbers of autonomous systems can start with `AS`.
- `mac` looks for the address in EDNS option 65001, as sent by dnsmasq with
  `add-mac`. Clients can put any address there.
- A rule in the configuration itself that makes no sense is an error when the
  server starts. In lists it is left out and counted as `invalid` in the log.
- In the format `domain`, `name` only matches that name and `.name` also all
  below it. With `include-subdomains = true` in an entry of `blocklist-source`
  or `allowlist-source`, `name` does too, unless it has no dot. Many lists on
  the web need this, such as `*-onlydomains.txt` of HaGeZi.
- The format `adblock` is new. It takes the lists of AdGuard, HaGeZi, OISD and
  others: `||name^`, `|name^`, parts of names, `*`, `/regular expressions/`,
  lines of hosts files, exceptions with `@@`, and the modifiers `$important`
  and `$badfilter`. Rules with other modifiers and rules for web pages are left
  out and counted as `invalid` in the log.
- Exceptions of an `adblock` list count for all lists of the group, except for
  `$important` rules. Rules in `blocklist` itself come before those of lists,
  and `allowlist` before everything. In an `allowlist-source`, `@@||name^` and
  `||name^` mean the same.
- `allowlist-format` is respected. RouteDNS uses `blocklist-format` for both,
  which is only the default here.
- `response-blocklist-name` also checks the target of SVCB and HTTPS records.
- With `filter`, `response-blocklist-ip` leaves an answer alone that had no
  records in the first place. RouteDNS turns it into NXDOMAIN.
- `edns0-ede` also works in `response-blocklist-name`. A client only gets it if
  its query had EDNS.

### DTLS

DTLS works in both directions with RouteDNS, also with client certificates. See
[examples/listeners.toml](examples/listeners.toml). The differences:

- The key of a certificate has to be one for ECDSA with P-256, or for Ed25519.
  RSA doesn't work, and is an error at the start.
- An answer is as long as the client allows, up to 8000 bytes. A longer one is
  sent without records and marked as truncated. A client asks for 8000 bytes,
  unless `edns0-udp-size` says otherwise. It has no other way to get the rest of
  a truncated answer.
- Answers above about 1400 bytes need several IP packets. If a firewall on the
  way drops those, set `edns0-udp-size = 1232`.
- If the server was restarted, a client notices after one lost query.
- There are no tenants: the server name isn't known, so `tenant-from-sni`
  doesn't exist, and HAProxy doesn't forward DTLS.
- On a machine with several addresses, listen on the one that clients use
  instead of `0.0.0.0`. Otherwise answers may come from another address.

### Oblivious DNS

ODoH works in both directions with RouteDNS, and the same `key-seed` results in
the same key. See [examples/protocols/odoh.toml](examples/protocols/odoh.toml). The differences:

- A proxy only forwards to public addresses, so that clients can't reach servers
  in its own network. With `odoh-targets`, which is new, it only forwards to
  those hosts, whatever their address is. They can have a port, as in
  `dns.example:8443`.
- If the target has a new key, it answers with status 401 and the client gets
  that key at once. In RouteDNS, queries fail for up to 24 hours. This doesn't
  help if the key is fixed with `target-config`.
- Answers are always padded, so that their length says less.
- `key-seed` can be `"${NAME}"`, which is read from the environment, and has to
  have at least 16 bytes.
- The target sees the address of the proxy as that of the client. This matters
  for rate limits and routes that depend on addresses.

### Groups

- Names in routes and in `replace` don't depend on upper and lower case.
- Templates are a subset of those in Go: fields, `if`/`else`, pipelines, and
  the functions `replaceAll`, `trimPrefix`, `trimSuffix`, `split`, `join`,
  `index`, `len`, `eq`, `ne`, `and`, `or` and `not`. There are no loops and
  variables. Mistakes in templates and records are found by `--check`.
- `random` tries a failed resolver again if all have failed, instead of giving
  up until `reset-after`.
- `fastest-tcp` ignores addresses that refuse the connection. In RouteDNS, one
  of them can leave the answer as it was.
- `ttl-select = "first"` takes the TTL of the first record. In RouteDNS it is
  the one of the last.
- `syslog` never delays answers. Lost lines are counted, as for the query log.
- `prefetch` and `request-dedup` only act on answers from upstream servers.
  When `prefetch-max-items` is reached, no more names are added.

### Lua

`lua` runs scripts for RouteDNS as they are. See
[examples/lua.toml](examples/lua.toml). The differences:

- `--check` loads the script, so it finds mistakes in the syntax and a missing
  `Resolve`.
- A script has 1 second for a query, without the time that it waits for
  resolvers, and 64 MB of memory in each of the `lua-concurrency` instances.
  RouteDNS has no limits. If 1000 queries wait for a script, others fail.
- An answer that a script returns unchanged can be cached. Others are taken as
  made for this client: a `cache` in front of the group doesn't keep them.
- `(nil, nil)` drops the query, as `drop` does.
- `ci.tenant` is new.
- Numbers that don't fit are errors, where RouteDNS cuts them off. So are both
  `lua-script` and `lua-script-source` in one group.
- Types without fields of their own have `rdata`, in hexadecimal: `HIP`,
  `IPSECKEY`, `AMTRELAY`, `APL`, `TKEY` and unknown ones. `SVCB` and `HTTPS`
  have their parameters in `value`, in the binary form.
- A message only has one OPT record, which is always the last one in `extra`.
- `lua-no-sandbox` allows files and programs, but not the `debug` library.

### Cache

- `cache-flush-query` also works with Valkey, where RouteDNS deletes nothing.
  It only deletes keys with the prefix of the group.
- An answer that comes from `cache-harden-below-nxdomain` has the SOA record,
  so clients can cache it. An alias to a missing name doesn't count.
- The file of a cache in memory has its own format, is replaced as a whole, and
  can only be read by the user of the server.
- `gc-period`, `redis-max-retries` and `redis-*-backoff` aren't supported.

## Layout

| Crate | Content |
|---|---|
| `crates/proxy-protocol` | PROXY v1/v2 parser and encoder, no I/O |
| `crates/core` | `Resolver` and `Service` traits, client info, answers, metrics |
| `crates/groups` | Rate limits, lists, router, choice of resolvers, modifiers, static answers, logs |
| `crates/lua` | The `lua` group: runs scripts, DNS messages in Lua |
| `crates/cache` | Memory and Valkey cache, cache file, shared queries, prefetch |
| `crates/dtls` | DNS messages over DTLS, for the server and the client |
| `crates/upstream` | Clients for DNS over UDP, TCP, TLS, DTLS, HTTPS and QUIC, and for ODoH |
| `crates/server` | Configuration, pipeline, listeners, API, the `routedns-rs` binary |
| `deploy` | Compose files, image test, `release.py` for the version |
| `crates/ab` | `rdns-ab`, which compares two running resolvers |
| `tests` | Tests with other programs, a bad network, load and public servers |
| `fuzz` | Random data for the parsers |
| `third-party` | Changed copies of other projects |

## Tests

| Test | When | What |
|---|---|---|
| `cargo test --workspace` | every push | Our client and server with every protocol, and each part on its own |
| `deploy/test/run.py IMAGE` | every push | The image behind HAProxy and with Valkey, on x86-64 and ARM64 |
| `tests/examples.py` | every push | All examples are valid, and the complete ones do what they say |
| `tests/interop.py` | pull requests | kdig, curl, dnsproxy and RouteDNS with our server, and our client with theirs |
| `tests/network.py` | pull requests | Lost, late and reordered packets, a small MTU, an interruption. Needs root |
| `tests/fuzz.sh SECONDS` | pull requests, longer every night | Random queries, answers, PROXY headers and lists |
| `tests/load.py` | every night | Speed compared with RouteDNS, lost queries, memory. Needs a release build: `ROUTEDNS_RS=target/release/routedns-rs` |
| `tests/upstreams.py` | every night | Google, Cloudflare, Quad9 and AdGuard with every protocol except DTLS |

The nightly run also looks for new vulnerabilities in the crates. Coverage is in
the summary of the "Checks" workflow. The scripts say which programs they need.

## A/B comparison

Run RouteDNS and routedns-rs with equivalent configurations, then:

```sh
cargo run --bin rdns-ab -- --baseline 127.0.0.1:5301 --candidate 127.0.0.1:5311 \
  --queries names.txt --protocol-cases --timeout 10
```

It exits with status 1 if any response differs. TTLs and record order are not
compared. Keep the timeout above 8 seconds: both servers close an idle
connection after that long, and a shorter wait can't see it.
