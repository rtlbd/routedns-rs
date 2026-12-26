# routedns-rs

Multi-tenant DNS resolver in Rust. It is meant to replace the Go RouteDNS
engine behind HAProxy, and then to support every RouteDNS listener and group.

Proprietary: see [LICENSE](LICENSE).

## Start

A DNS server on port 53, UDP and TCP, for everyone:

```sh
docker run -d --name dns --restart unless-stopped \
  -p 0.0.0.0:53:53/udp -p 0.0.0.0:53:53/tcp \
  ghcr.io/rtlbd/routedns-rs:latest
dig @127.0.0.1 example.com
```

It has a cache and asks Cloudflare over DoT, or Google if that doesn't work. The
image is private, so run `docker login ghcr.io` before.

- **Only for some clients:** add `-e ALLOWED_NET="192.0.2.10,198.51.100.0/24"`
  before the name of the image. Do this if you can. Attackers search servers for
  everyone, to flood others with their answers. The limits in
  [public-dns.toml](examples/public-dns.toml), which is the configuration here,
  only keep that small, and some providers don't allow such servers.
- **Port 53 is in use:** on Ubuntu this is `systemd-resolved`. Replace `0.0.0.0`
  by the address of the server.
- **Keep the `0.0.0.0`** otherwise. Without it, Docker can give all IPv6 clients
  the same address, which is one of its own. They would share the limits, and
  the networks in `ALLOWED_NET` couldn't tell them apart.
- **Everything else:** write a `config.toml`, starting from an
  [example](#usage), and add `-v "$PWD/config.toml:/etc/routedns-rs/config.toml:ro"`
  and its ports. If it has no TCP port 53, also add
  `--health-cmd "/routedns-rs --probe 127.0.0.1:853"` with one that it has. Or use
  [compose.standalone.yml](deploy/compose.standalone.yml).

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
| [public-dns](examples/public-dns.toml) | Port 53 for everyone. The image uses this by itself |
| [home](examples/home.toml) | A home network: no ads, names for devices |
| [family](examples/family.toml) | No adult sites, safe search, no social media at night |
| [office](examples/office.toml) | Internal names, guests, logs |
| [public-server](examples/public-server.toml) | DoT, DoH, DoH3 and DoQ for everyone |
| [bangladesh](examples/bangladesh.toml) | Bangladeshi names from local servers, without tenants |
| [tenant-server](examples/tenant-server.toml) | Customers with their own names, from the API of your database, without HAProxy |
| [all-in-one](examples/all-in-one.toml) | The same, and the traffic for Bangladeshi names, only for customers with a subscription |
| [nextdns](examples/nextdns.toml) | A profile of NextDNS |
| [sni-proxy](examples/sni-proxy.toml) | Carries the traffic for some names itself, next to DoT, DoH and DoQ |
| [two-servers](examples/two-servers) | DNS for customers on one server, and on another one the traffic for Bangladeshi names, only for customers with a subscription |
| [bd-proxy](examples/bd-proxy.toml) | Carries the traffic for Bangladeshi names, through SOCKS5 and HTTP proxies |
| [proxies](examples/proxies.toml) | HTTP and SOCKS5 proxies for browsers and apps |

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
are. It can also have an [API](#admin-api).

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

With `[tenants.source]`, the server writes `map` itself, with the tenants from
the API of the customer database. This replaces the `tenant-updater` of
routedns-core, and asks the same API. See
[examples/tenant-server.toml](examples/tenant-server.toml).

- `url` and `key` are its `MAP_BASE_URL` and `API_KEY`, and can be `${NAME}`.
- `interval`: how often to ask, 60 seconds by default. The new list is used at
  once, and written to `map`. A tenant whose `expires_at` is over becomes
  inactive in time, even if the API doesn't work.
- If the API doesn't work, the previous list stays, also after a restart. Keep
  `map` on a volume for that. In the image, `/data` is meant for it.
- `max-shrink`: an empty list, or one with more than 50% fewer tenants, is
  refused. 100 allows everything.
- `time-zone`, for times without one, is `Asia/Dhaka` by default.
- Metrics: `routedns.tenants.status` has the number of tenants,
  `routedns.tenants.source.updated` the time when the list was last
  up to date, and `routedns.tenants.source.failure` counts failures. Set an alert
  for an old `updated`.
- Don't use it for a file that `tenant-updater` writes as well. With HAProxy, use
  that: it also changes the map in the memory of HAProxy, and removes the
  addresses of expired tenants from RouteProxy. This server does neither.

The files are read every 5 seconds (`refresh`). Changes also apply to open
connections, and those of suspended and removed tenants are closed. If a file
can't be read, the previous tenants stay, and at the
start there are none. A change that is only made in the memory of HAProxy, as
`/api/v1/maps/tenants` does, isn't seen here.

An HTTPS request for another host than the server name gets status 421, so
that a client doesn't use the connection of one tenant for another.

Clients that don't come through HAProxy aren't added to the allowlist of
RouteProxy. The API only lists their devices with
[`[device-lock.report]`](#device-lock).

## Certificates

The files in `server-crt` and `server-key` are read again every 5 seconds. A new
certificate is used for new connections, without a restart, and open ones go on.
If the files don't fit together, or the new certificate has expired, the
previous one stays. There is a warning each day when it ends in less than 14
days, and `routedns.certificate.days` says how many are left. `ca`, for
certificates of clients, is only read at the start.

If the server runs from this folder, put `fullchain.pem` and `privkey.pem` into
`certs/`, whose content Git ignores, and mount it with `./certs:/certs:ro`. Mount
the folder, not the files, or the container doesn't see new ones. They have to
be readable for the user 1000. [deploy/copy-certs.sh](deploy/copy-certs.sh) does
this for certbot.

## Bans and limits

`[bans]` names the file in which `routedns-api` keeps banned addresses,
`bans.json`. They get no answers from any listener, also behind HAProxy, and
their open connections are closed. The file is read every 5 seconds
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
for it (`HAPROXY_LUA_CTRL_URL`), so it doesn't reset the places here yet. The
[admin API](#admin-api) can do that.

`[device-lock.report]` tells the API which devices have a place, so that it can
list them. This replaces the `device-binder` of routedns-core and `bind.lua`:

- `url` and `key` are its `BIND_BASE_URL` and `API_KEY`, and can be `${NAME}`.
- A device is reported when it connects, and again every 240 seconds
  (`interval`) while it is connected, since the API forgets it after 10 minutes.
- `ja3` has the form of JA3, but only contains the cipher suites and groups.
  HAProxy sends something else, so a device that uses both servers counts twice
  in the API.
- Clients never wait for the API, and its answer doesn't change who may connect.
  `routedns.device-lock.report.sent`, `.denied`, `.failure` and `.lost` count
  what happened. `lost` means that too many were waiting.

## Admin API

An admin panel can see and change things while the server runs, with `api` in an
`admin` listener:

```toml
[listeners.admin]
address = ":8443"
protocol = "admin"
allowed-net = ["203.0.113.7/32"]
server-crt = "/certs/fullchain.pem"
server-key = "/certs/privkey.pem"
api = { key = "${ADMIN_KEY}", read-key = "${READ_KEY}" }
```

Requests need a key as `X-API-Key`. `read-key` is optional and can't change
anything. Keys have at least 32 characters, such as from `openssl rand -hex 32`.
Whoever has the key can lock out all customers, so it doesn't belong in a
browser. People use the [panel](#panel) instead. Set `allowed-net`, which is also
for the metrics.

| Request to `/api/v1/` | |
|---|---|
| `GET status` | Version, start, listeners, connections, number of tenants and bans, days until certificates expire |
| `GET metrics` | The same as `/routedns/vars` |
| `GET tenants` | All tenants with status, connections and devices |
| `GET tenants/<code>` | One, with the address of each connection and device |
| `POST tenants/<code>/suspend`, `.../unsuspend` | Changes `suspended-map` |
| `POST tenants/refresh` | Asks `[tenants.source]` for the list now |
| `DELETE tenants/<code>/devices`, `.../devices/<id>` | Frees the places of all devices, or of one |
| `GET bans` | Banned addresses |
| `PUT bans/<ip>` | Bans an address. The body can be `{"reason": "...", "seconds": 3600}`. Without `seconds`, the ban doesn't end. |
| `DELETE bans/<ip>` | Ends a ban |
| `GET tenants/<code>/diagnose` | Why something [doesn't work](#why-it-doesnt-work) for a customer. `?ip=<ip>` says where the customer is now. |
| `GET passes` | For [subscribers](#subscribers): the mode, the addresses that have a pass, and those that were turned away or would be |
| `PATCH passes` | Changes the mode: `{"mode": "enforce"}`. It can also be `log` or `off`. |
| `PUT passes/<ip>` | Lets an address through for a while, whoever is there. The body can be `{"note": "...", "seconds": 86400}`. Without `seconds`, it is an hour, and at most 30 days. |
| `DELETE passes/<ip>` | Ends that before |
| `GET links` | For [DNS on another server](#dns-on-another-server): the servers that this one asks, and whether they work, and those that ask this one |
| `PATCH links/<resolver>` | Changes the encryption: `{"encrypted": false}` |
| `GET alerts` | The [alerts](#alerts) that there are, up to 100 of the past, and whether they can be sent: `telegram` is `ok`, `failing`, `unused` or `off` |
| `POST alerts/test` | Sends a test message now, with status 502 and the reason if that doesn't work, or 409 without Telegram |
| `GET lists` | Blocklists and allowlists, with the number of rules, when they were loaded, and the last error |
| `POST lists` | Adds a list from the web: `{"kind": "block", "source": "https://...", "name": "...", "format": "adblock"}`. `kind` can also be `allow`, and `format` also `hosts` or `domain`. |
| `PATCH lists/<id>` | Changes `{"enabled": false}` or `{"name": "..."}` |
| `POST lists/<id>/refresh` | Loads the list now |
| `DELETE lists/<id>` | Removes the list |
| `GET names` | Names that are blocked or allowed by hand |
| `POST names` | Blocks or allows a name: `{"name": "*.example.com", "kind": "block", "note": "..."}`. `kind` can also be `allow`. |
| `DELETE names/<name>` | Removes the name |
| `GET check?name=<name>` | Whether a name is blocked, and the list and rule that say so. `bd` is `null`, or why it is a Bangladeshi name, and its route. `site_route` is `null`, or the name whose servers count instead. |
| `GET bd` | The routes for [Bangladeshi names](#bangladeshi-names), and whether `fallback-names` are used now |
| `GET bd/lists` | The lists of those names |
| `POST bd/lists` | Adds one: `{"source": "https://...", "name": "...", "route": "..."}`. Only `source` is needed. |
| `PATCH bd/lists/<id>` | Changes `{"enabled": false}`, `{"name": "..."}` or `{"route": "..."}` |
| `POST bd/lists/<id>/refresh`, `DELETE bd/lists/<id>` | Loads the list now, or removes it |
| `GET bd/names` | Single names that were added |
| `POST bd/names` | Adds a name, or changes it: `{"name": "*.example.com", "route": "...", "note": "..."}` |
| `DELETE bd/names/<name>` | Removes the name |
| `GET site-routes` | The [servers of single names](#servers-from-the-api), which of them work, and which is used now |
| `POST site-routes` | Adds a name, or changes it: `{"name": "*.example.com", "servers": ["192.0.2.1:443", "direct"], "note": "..."}` |
| `POST site-routes/check` | Checks all servers now |
| `DELETE site-routes/<name>` | Removes the name, so that the routes of the configuration count again |

```sh
curl -H "X-API-Key: $ADMIN_KEY" -X POST https://dns.example.com:8443/api/v1/tenants/acme/suspend
```

- Changes apply at once, close the connections in question, and stay after a
  restart. For that, the server has to be able to write to the directories of
  `suspended-map` and the file of `[bans]`. The image has `/data` for it.
- Don't change files here that `routedns-api` writes as well. Changes that both
  make at the same time could get lost.
- `expires_in` of a device are the seconds until its place is free. It is `null`
  while the device is connected.
- Lists are for the group of type `blocklist-v2` with a `lists-file`, such as
  `/data/lists.json`, where they are kept, together with the names. Copies are in
  `/data/lists.copies`, so a restart doesn't need the web. Only one group can
  have it, and it has to be before the cache for changes to apply at once.
- A list is only added if it can be loaded, with status 502 and the reason if
  not. It is loaded again after `blocklist-refresh` seconds, or after a day
  without it. If that fails, the previous one stays, and it is tried again after
  5 minutes. The source has to be `https://`, except on the same machine.
- With the format `domain`, a name also stands for all below it. Lists in the
  configuration are shown with the `id` `null` and can't be changed.
- `*.example.com` in `names` stands for `example.com` and everything below it, at
  any depth. `example.com` and `https://example.com/page` mean the same there.
  Names count more than all lists and the rules in the configuration of the
  group. If two of them fit, the one further up counts: with `*.example.com`
  blocked, allowing `*.a.example.com` has no effect. `covered_by` shows that.
- Other groups that come before this one still decide first, and `check` doesn't
  know them. An alias of a blocked name in another
  domain isn't blocked.
- Errors are `{"error": "..."}`, with status 404 also for parts that aren't
  configured. Changes are in the log with the address of the panel.
  `routedns.listener.<id>.denied` counts requests with a wrong key.

### Why it doesn't work

`GET tenants/<code>/diagnose` has a list of `problems`, each with an `id` and a
`text`. If it is empty, this server would serve the customer. With DNS on another
server, ask both, since each only knows its own part.

| `id` | |
|---|---|
| `unknown` | There is no such tenant |
| `suspended` | |
| `expired`, `switched-off` | The subscription has ended, or `is_active` isn't 1 |
| `no-date` | `is_active` is 1, but `expires_at` is empty or can't be read. That doesn't count as active. |
| `banned` | The address is banned |
| `devices`, `connections` | A device was turned away in the last hour, because of `[device-lock]` or `[connection-limits]` |
| `not-seen` | No device has connected for DNS since the start |
| `no-pass` | The SNI proxy doesn't know the address |

`last_seen` and `last_refused` say when and from where, since the start.

## Alerts

The server can tell you about trouble before your customers do, with Telegram,
in the [admin API](#admin-api) and in the [panel](#panel):

```toml
[alerts]
name = "Proxy"                 # which server it is, for the messages
file = "/data/alerts.json"     # so that a restart doesn't repeat them

[alerts.telegram]
token = "${TELEGRAM_TOKEN}"
chat = "${TELEGRAM_CHAT}"
```

For the token, write `/newbot` to [@BotFather](https://t.me/BotFather). Then write
something to the new bot, and look for `"chat":{"id":...}` in
`https://api.telegram.org/bot<token>/getUpdates`. Groups have a negative number.
Try it with `POST alerts/test`. If both variables are there but empty, nothing is
sent.

| Alert | When |
|---|---|
| A certificate expires | Within 14 days, or already |
| New files of a certificate can't be used | After a minute |
| The list of tenants can't be updated | For 10 minutes |
| A list can't be loaded: blocklists, allowlists, Bangladeshi names | For an hour |
| [DNS on another server](#dns-on-another-server): the other one doesn't answer, or doesn't ask any more | After 2 minutes, or 5 |
| A server of a route of the [SNI proxy](#sni-proxy) can't be reached, or refuses the login | 3 times in a row, and for 2 minutes |
| Most sites can't be reached through a route | 5 sites or more, for 3 clients or more, within 10 minutes |
| Most questions to a DNS server fail, or to a group such as `fail-back` | 5 names or more, for 3 clients or more, within 10 minutes |
| The disk is 90% full: that with the file of the [panel](#panel), or else that with the file of the alerts | After a minute |
| 90% of the memory is in use | For 5 minutes |
| UDP packets are lost, since they come faster than the server can read them | 100 or more, and 1% of all, within 10 minutes |

- There is one message when it starts, one when it is over, and one each day in
  between. It is over after 5 minutes without the problem. That takes longer
  each time if it comes back within 2 hours, up to an hour.
- Only the last attempt of each name counts, so an app that repeats the same
  question doesn't cause an alert. With few clients, some trouble stays unseen.
- Clients without a subscription don't count for the sites of a route.
- A DNS server that you have removed is forgotten after a week.
- Without any traffic, an alert about it goes on, since nobody knows.
- In a container, the memory is that of the whole machine. A limit of the
  container isn't watched.
- If packets are lost without an attack, more of them have to wait for the
  server: raise `net.core.rmem_default` on the machine, and restart the server.
- If Telegram can't be reached, messages are sent later, with a pause of up to 10
  minutes between attempts.
- Messages don't say who uses the server or which sites. They do have the
  addresses of your own servers and the names of your lists.

## Panel

[rdns-panel](https://github.com/rtlbd/rdns-panel) is a website for the
administrator. It has no server of its own: the browser uses the
[admin API](#admin-api) directly, after signing in here.

```toml
[panel]
file = "/data/panel.db"                   # the account, queries and statistics
origins = ["https://panel.example.com"]   # where the panel is, or "${PANEL_ORIGIN}"
queries = 1000000                         # how many to keep, the default

[listeners.admin]
address = ":8443"
protocol = "admin"
server-crt = "/certs/fullchain.pem"
server-key = "/certs/privkey.pem"
panel = true
```

- `origins` can be a variable in the environment, with commas between several. If
  it is empty, there is no panel, and no queries are kept.
- The first time, the log has a setup code. The panel asks for it to create the
  account. There is only one, and it can do everything.
- To get in without the password, passkey or app, get a new code. It works for an
  hour, and creating the account again with it ends all sessions:

  ```sh
  docker exec routedns /routedns-rs --reset-panel /etc/routedns-rs/config.toml
  ```

- People sign in with the name and password, and also a code of an app
  (TOTP) if they turn that on, or with a passkey. Passkeys always need a PIN, a
  fingerprint or such, so they need no code. They belong to the address of the
  panel, and don't work any more if it changes.
- After 10 wrong passwords from an address, or 10 wrong codes, it takes 15 minutes
  until the next attempt. Behind a tunnel or a reverse proxy everybody has the
  same address, so others can cause this. Passkeys still work then.
- A session ends after 12 hours without use, or 30 days if someone chose to stay
  signed in. The file only has hashes of the password, sessions and setup codes.
- Without a certificate, others can see the password. A tunnel or a reverse proxy
  on the same machine can do this instead. It should only let `/api/` through,
  because the [metrics](#usage) need no password.
- The file has all queries with addresses and names. Only the user of the
  server can read it. A million queries take about 200 MB.

These are for the panel, but also work with a key of the admin API:

| `GET /api/v1/...` | Answer | Parameters |
|---|---|---|
| `stats` | Numbers over time, and the most frequent names, blocked names, clients, tenants, types, response codes, lists, upstream servers and listeners | `hours` (1 to 720, default 24), `top` (up to 100, default 10) |
| `queries` | The last queries, the latest first. `next` is the value of `before` for the next page | `name` (a part of it), `client`, `tenant`, `type`, `status`, `limit` (up to 1000, default 100), `before` |
| `queries/live` | New queries as server-sent events. At most 100 of them ten times a second. The event `lost` has the number of others | The same without `limit` and `before` |
| `system` | The machine: processor, memory, load, disk, network and system, what this server uses of it, and all that over time | `hours` (1 to 720, default 24) |
| `upstreams` | Queries, response codes and errors of each upstream server since the start | |

- `status` of a query is `allowed`, `blocked`, `rate_limited` or `error`. A name
  is blocked if this server says that it doesn't exist or refuses it, or if the
  only addresses are `0.0.0.0` or `::`, also when an upstream server says so. A
  name that doesn't exist according to an upstream server is `allowed`.
- `rule` has the group, list and rule that decided last. For an allowed query it
  is the one that sent it to another resolver, or gave the answer.
- `cached` is `null` if the query didn't get to a cache.
- Queries and statistics are kept for 30 days. If there were more `queries` than
  that number, the oldest are gone earlier, but the statistics still count them.
- Statistics start with a whole period of 10 minutes, an hour or 6 hours,
  depending on `hours`. If there were more than 500 different values in 10
  minutes, rare ones may be missing or counted too low.
- Statistics get into the file every 10 minutes and at the end. If the server is
  killed, the last ones are lost.
- If more than 50,000 queries come in a second, some of them are only in the
  statistics. `routedns.panel.queries.lost` counts these, and those that couldn't
  be written, such as with a full disk.
- Clients that aren't in `allowed-net`, banned, or have no active tenant aren't
  in there. The metrics count them.
- `system` is measured every 5 seconds, and kept as an average of each minute for
  30 days. Times without numbers are those when the server was off. `lost` counts
  UDP packets in the last hour that came faster than they could be read.
- In a container, `system` is about the whole machine, but the traffic is that of
  the container. For the name of the system, the container needs
  `/etc/os-release:/host/os-release:ro` as a volume.

## Bangladeshi names

A group of type `bd-domain-list` has the names that only tenants with a
subscription get. All other names work for everyone.

```toml
# For listeners: resolver = "bd", inactive-resolver = "bd-expired"
[groups.bd]
type = "bd-domain-list"
resolvers = ["lists"]                 # all other names
routes = ["bd-cache", "google"]       # names on the list, the first by default
lists = [{ source = "https://lists.example.com/bd.txt", route = "bd-cache" }]
list-refresh = 3600
fallback-names = [".bd"]
lists-file = "/data/bd.json"

[groups.bd-expired]
type = "bd-domain-list"
same-list-as = "bd"
resolvers = ["lists"]
```

- A group with `same-list-as` answers that the names don't exist, for queries of
  every type. There is only one list, so both groups always agree.
- `example.com`, `.example.com` and `*.example.com` all mean the name and
  everything below it. A whole top-level domain needs the dot, as in `.bd`, and is
  only possible in lists and in the configuration.
- `routes` are resolvers, groups or routers. The API can choose one of them for
  each list and name, but not add new ones. A single name counts more than lists,
  and among lists the first one with the name. Of two single names that fit, the
  one further up counts.
- `names` in the configuration are always on the list. `fallback-names` only are
  while a list that is enabled was never loaded and has no copy, so that expired
  tenants don't get the names just because the web doesn't work.
- `lists-file` keeps what the API changes. Copies of the lists are next to it, in
  `/data/bd.copies`. Without it, the API can only show the list. Lists in the
  configuration can be disabled with the API, but not removed.
- A list that can't be loaded stays as it was, and is tried again after a minute.
  At the start, the server waits up to 10 seconds for lists without a copy.
- Blocklists of the group with the other `lists-file` don't block these names.
  Names that someone has blocked by hand (`POST names`) are blocked for everyone.
- `routedns.router.<id>.listed` and `.others` count the queries.
- The [SNI proxy](#sni-proxy) can follow the list with `bd-route`.

## SNI proxy

A listener with `protocol = "sni-proxy"` forwards TLS connections to the site
that the client asks for, or to another proxy. Sites see the address of this
server, so clients elsewhere can use those that only allow some countries. It
isn't in RouteDNS. Nothing is decrypted, so it needs no certificate, and clients
see that of the real site. Let the names point to this server. See
[examples/sni-proxy.toml](examples/sni-proxy.toml).

The first of the `routes` that matches is used:

- `names`: `a.example` is only this name, `.a.example` also all below it, and
  `*.a.example` only those below it. A route without `names` is for all others,
  also for clients that don't send a name. Without one, they are turned away.
- `bd-route`, instead of `names`: one of the `routes` of the
  [bd-domain-list](#bangladeshi-names). It gets the names that the list sends to
  that route at the moment, so changes on the web and with the API work without a
  restart. Names that someone has blocked by hand aren't forwarded. DNS has to
  answer with the address of this server, as in
  [examples/bd-proxy.toml](examples/bd-proxy.toml).
- `resolver`: connect to the site itself, at the address that this resolver
  finds. It must be public, and not that of this server. Only for given `names`,
  or anyone could use this server for any site. That can be with `bd-route`, too.
- `servers`, instead of `resolver`: `ip:port` or `ip` gets the connection as it
  is, such as another SNI proxy. `http://ip:port` is an HTTP proxy, which is
  asked with `CONNECT <name>:<port>`, also only for given `names`.
  `socks5://ip:port` is a SOCKS5 proxy, which also gets the name and looks it up
  itself. Both can have a login: `socks5://user:password@ip:port`.
  `servers = ["direct"]` is the same as only `resolver`, which has to be there as
  well. With `servers = ["${PROXY}"]`, the environment can then choose.
- `balance`: `fail-back` uses the first server that works, `round-robin` all in
  turns. A server that can't be reached within 3 seconds, or a proxy that
  refuses the login, is only used for lack of others for 30 seconds.
- `log = false` keeps its connections out of the [log](#log-of-the-proxies).
- `proxy-protocol = true` tells the servers the address of the client. This lets
  a `doh` listener share port 443. It should listen on `127.0.0.1`, since others
  could claim any address.

`additional-ports` are served in the same way as that of `address`. Sites, other
proxies and an `ip` without a port are asked on the port that the client uses.

`[bans]`, `[connection-limits]` and `allowed-net` work as for DNS. Connections are
closed after 5 minutes without data. HTTP/3
isn't forwarded, browsers use HTTP/2 instead. The metrics are
`routedns.listener.<id>.session`, `.forward` and `.failure` for each server or
`direct`, and `.error`.

### Servers from the API

With `[site-routes]`, the [API](#admin-api) can give names their own servers while
the proxy runs. These come before the `routes` of all SNI proxies.

```toml
[site-routes]
file = "/data/routes.json"
resolver = "cache"
```

```sh
curl -H "X-API-Key: $ADMIN_KEY" http://127.0.0.1:8443/api/v1/site-routes \
  -d '{"name": "*.example.com", "servers": ["192.0.2.1:443", "socks5://user:password@192.0.2.2:1080", "direct"]}'
```

- `servers` are the same as in a route: `ip:port`, `ip`, `http://` or `socks5://`.
  `direct` is the site itself, at the address that `resolver` finds. New
  connections use the first one that works. `POST` replaces all of them, so it is
  also for another order.
- They only say **where** a name goes. **Whether** it is forwarded is up to the
  [bd-domain-list](#bangladeshi-names), which has to be there. Without a name on it,
  `listed` is `false`, and the route has no effect. It is the same with names that
  someone has blocked by hand. Clients need a subscription as for all other names.
- `*.example.com` stands for `example.com` and everything below it. Unlike in
  lists, the closest one counts, so `*.api.example.com` can have other servers.
- Every `check-interval` seconds, or 30, the server connects to all of them. One
  that can't be reached isn't used until it works again. This only shows that the
  port is open. If a proxy refuses the login, that is known after the first client.
- `up` is `null` for `direct`, and while nobody knows. `current` is the one that new
  connections use, `ms` how long it took to connect, and `error` what went wrong.
- Open connections stay where they are after a change.
- The API shows `socks5://***@192.0.2.2:1080` for a server with a login, and takes
  the same for one that it knows. The password is in `file`, which only the user of
  this program can read.
- [Alerts](#alerts) say when one of the servers doesn't work.

### Subscribers

The SNI proxy doesn't see which tenant a client belongs to, so whoever knows the
address of the server could use it without DNS. With `subscribers`, only those
get through that also use DNS here, with a subscription:

```toml
[passes]
ttl = 3600
file = "/data/passes.json"

[listeners.https]
protocol = "sni-proxy"
subscribers = "log"
```

- A connection to a listener with `tenant-from-sni` gives the address of the
  client a pass, before the first answer. It lasts as long as the connection, and
  `ttl` seconds after it. Tenants that don't exist, are suspended, or have too
  many devices don't get one.
- With DNS on [another server](#dns-on-another-server), each of its questions for
  a client gives a pass.
- The subscription is checked for each connection through the proxy, so a pass is
  worth nothing without one. When it ends, or the tenant is suspended, open
  connections through the proxy are closed as well.
- `log` lets everyone through, and the [API](#admin-api) lists who has no
  subscription. `enforce` turns them away. `off` does nothing. Begin with `log`.
- If all routes have `names` or `bd-route`, `enforce` closes connections without a
  pass before they have said anything. Then the site isn't known.
- With `file`, passes are still there after a restart, and the API can change the
  mode. That counts until `subscribers` in the configuration is changed.
- This is only for routes with `names` or `bd-route`, and not for names of the
  `zone` of the tenants, since clients need DNS over HTTPS to get a pass.
- **An address can belong to many**, such as all customers of a mobile operator,
  or a home. If one of them has a subscription, the proxy serves the others, too.
  With IPv6, the /64 network counts.
- Clients that use IPv6 for DNS and IPv4 for sites have no pass. So the server
  should only have an IPv4 address in DNS.
- `routedns.listener.<id>.pass` counts `ok`, `inactive`, `suspended` and
  `no-pass`. The [log](#log-of-the-proxies) has the same in `pass`, and `tenant`.

### DNS on another server

The DNS server that the clients use can tell the server with the SNI proxy who
asks. Both have to be this program. [examples/two-servers](examples/two-servers) has
a folder for each, with a compose file, and only `.env` to fill in.

```toml
# On the DNS server
[resolvers.proxy-server]
address = "198.51.100.1:53"
protocol = "tcp"
proxy-protocol = true
shared-secret = "${LINK_SECRET}"

[links]
file = "/data/links.json"

# On the server with the SNI proxy
[listeners.dns]
protocol = "tcp"
resolver = "bd"
proxy-protocol = true
trusted-proxy = ["198.51.100.5"]
shared-secret = "${LINK_SECRET}"
```

- `proxy-protocol` in a resolver, for `tcp` and `dot`, sends the address and the
  tenant of the client at the start of each connection. So each client has its own
  connection, which is closed after 10 seconds without a response.
- **There must not be a cache between**, on the DNS server, or the other one
  doesn't hear of most clients.
- `trusted-proxy` are the only ones that may connect. Only with it, clients with a
  tenant get a pass. `allowed-net` is about the addresses of the clients.
- The answer doesn't depend on the tenant, since the DNS server has already
  decided. The SNI proxy checks the subscription, so it needs the same `[tenants]`.
- `shared-secret` encrypts these connections, with the address and the tenant of the
  client. Both servers need the same one, with at least 32 characters, such as from
  `openssl rand -hex 32`. It is TLS 1.3, and the keys of both sides are made from the
  secret, so there are no certificates. If the variable is empty, there is no
  encryption.
- The server with the SNI proxy takes both, encrypted or not, on the same port. The
  DNS server decides, with `PATCH links/proxy-server` in the [admin API](#admin-api)
  while it runs. That is kept in `file`, and refused if the other server doesn't
  answer that way.
- Without `shared-secret`, others on the way can read the header, also with `dot`.
- `[links]` checks every `interval` seconds, or 60, and at most 120, whether the
  other server answers.
- Several DNS servers can use one proxy server. With several proxy servers, the
  one that answers is the one that gets the pass and the traffic.

## HTTP and SOCKS5 proxies

Listeners with `protocol = "http-proxy"` (port 3128) and `protocol = "socks5"`
(port 1080) are for clients that are set to use a proxy, for any site. They
aren't in RouteDNS. See [examples/proxies.toml](examples/proxies.toml).

- `users`: `["name:password", "${NAME}"]`, where the second one is an environment
  variable with both. The metrics count the connections of each user. A wrong
  password is only answered after a second.
- `allowed-net`: the addresses that may connect. Without `users`, these are all
  that is needed to use the proxy, so one of the two has to be there. With both,
  clients need both.
- `resolver` finds the addresses of the sites, with its blocklists. Local
  networks can't be reached.
- `names` and `ports` are the only ones that clients can use. `names` are like
  those of the SNI proxy, and then sites can't be asked for by address. Without
  `ports`, it is all but 25, which spammers would use.

The HTTP proxy takes `CONNECT` and requests for `http://` sites. SOCKS5 only has
TCP, neither UDP nor `BIND`. The login isn't encrypted on the way to the proxy,
which is how clients do it, so use passwords that are for nothing else. Limits,
bans, idle connections and metrics are as for the SNI proxy, but `.forward`
counts by user.

## Log of the proxies

`[proxy-log]` writes a line for each connection through the SNI, HTTP and SOCKS5
proxies when it ends, with `output-format` and `output-file` as for `query-log`:

```json
{"time":"2026-01-01T10:00:00.000000Z","event":"proxy","listener":"http","protocol":"http-proxy","client_ip":"203.0.113.9","client_port":51234,"user":"rahim","tenant":"","pass":"","site":"www.shop.example","port":443,"server":"192.0.2.10:443","status":"ok","sent":1840,"received":52311,"duration_ms":4210}
```

`time` is when it started. If the client didn't get to the site, `status` is the
reason, such as `login`, `forbidden` or `unavailable`. `tenant` and `pass` are only
for SNI proxies with [subscribers](#subscribers). With `client_port`, a
mobile operator can tell customers apart that share an address. Paths, contents
and passwords aren't in it. Clients that are banned or over a limit are only
counted, and so are those that never asked for a site, unless their tenant is
known.

## Docker

```sh
docker build -t routedns-rs .
deploy/test/default.py routedns-rs # tests it without a configuration
deploy/test/run.py routedns-rs     # tests it behind HAProxy, with fake upstreams
sudo deploy/test/two_servers.py routedns-rs # tests examples/two-servers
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
- `${NAME}` is read from the environment where a value can be secret, or belongs
  to the machine: `redis-password`, `reset-token`, `key-seed`, the `servers` of an
  SNI proxy, networks, the `zone` of `[tenants]`, the `address` of a resolver, and
  each word of an `answer`, such as `IN 60 A ${PUBLIC_IP}`. Otherwise, it has to be
  the whole value, and isn't replaced anywhere else.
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
| `tests/proxies.py` | pull requests | The SNI, HTTP and SOCKS5 proxies with curl, through to sites. Needs root |
| `tests/network.py` | pull requests | Lost, late and reordered packets, a small MTU, an interruption. Needs root |
| `tests/fuzz.sh SECONDS` | pull requests, longer every night | Random queries, answers, PROXY headers and lists |
| `tests/load.py` | every night | Speed compared with RouteDNS, lost queries, memory. Needs a release build: `ROUTEDNS_RS=target/release/routedns-rs` |
| `tests/panel.py` | every night | What the panel costs: speed, processor, memory and disk without it, with it, and while someone looks at it. Needs a release build as well |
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
