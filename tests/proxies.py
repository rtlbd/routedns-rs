#!/usr/bin/env python3
"""Tests the proxies with curl as the client, through to the sites.

Sites need public addresses, so this runs in a network namespace of its own,
where the internet is only this machine. Needs root, Linux, and Python 3.12.
"""

import http.client
import json
import os
import resource
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.request
from base64 import b64encode

from common import A, ROOT, Lab, Report, make_query, tool

SITE = "8.8.4.4"
PORTS = (443, 20002)
LOGIN = "rahim:p:ss"
BIG = 20_000_000
MANY = 1500


def certificate(lab):
    """For the sites, from the authority of the lab."""
    names = "DNS:bank.example,DNS:*.bank.example,DNS:news.example"
    (lab.path / "site.ext").write_text(f"subjectAltName={names}\nbasicConstraints=CA:FALSE\n")
    for command in (
        ["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "site.key",
         "-out", "site.csr", "-subj", "/CN=site"],
        ["x509", "-req", "-in", "site.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
         "-extfile", "site.ext", "-out", "site.pem"],
    ):
        subprocess.run(["openssl", *command], cwd=lab.path, check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(lab.path / "site.pem", lab.path / "site.key")
    return context


def serve(port, context=None):
    """A web server that sends its port and what it was asked for, or much."""

    def answer(stream):
        try:
            with context.wrap_socket(stream, server_side=True) if context else stream as stream:
                request = b""
                while b"\r\n\r\n" not in request:
                    chunk = stream.recv(4096)
                    if not chunk:
                        return
                    request += chunk
                path = request.split()[1].decode()
                body = b"x" * BIG if path == "/big" else f"{port} {path}".encode()
                stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        except OSError:
            pass

    def accept():
        while True:
            threading.Thread(target=answer, args=(server.accept()[0],), daemon=True).start()

    server = socket.create_server((SITE, port))
    threading.Thread(target=accept, daemon=True).start()


def addresses(host, name, kind=A):
    """The addresses that DNS over TCP gives."""
    query = make_query(name, kind=kind)
    with socket.create_connection((host, 53), 5) as stream:
        stream.sendall(struct.pack("!H", len(query)) + query)
        file = stream.makefile("rb")
        return answers(file.read(struct.unpack("!H", file.read(2))[0]), name)


def answers(response, name):
    """The addresses in a response."""
    count, position, found = struct.unpack("!H", response[6:8])[0], 12 + len(name) + 2 + 4, []
    for _ in range(count):
        # The name is a reference to that of the question.
        kind, _, _, size = struct.unpack("!2HIH", response[position + 2 : position + 12])
        position += 12 + size
        if kind == A:
            found.append(socket.inet_ntoa(response[position - size : position]))
    return found


def bd_proxy(lab, report, ask):
    """The example with the names from the web, which DNS and the traffic follow."""
    here, key = "127.0.0.3", "k" * 32
    names = lab.path / "names"
    names.mkdir()
    (names / "bd.txt").write_text("# comment\n.bank.example\n")
    lab.start("names", "python3", "-m", "http.server", "8000", "--bind", "127.0.0.1", "--directory", str(names))
    lab.wait_for(8000)
    config = (ROOT / "examples/bd-proxy.toml").read_text()
    start, end = config.index("[groups.cache]"), config.index("# --- Traffic ---")
    config = config[:start] + f'[groups.cache]\ntype = "static-responder"\nanswer = ["IN A {SITE}"]\n' + config[end:]
    for old, new in (
        ("https://raw.githubusercontent.com/routedns/bd-domains/main/domains.txt", "http://127.0.0.1:8000/bd.txt"),
        ("/data/", f"{lab.path}/"),
        ('resolvers = ["cache"]\n# How', 'resolvers = ["lists"]\n# How'),
        ("198.51.100.1", here),
        ('":53"', f'"{here}:53"'),
        ('":443"', f'"{here}:443"'),
        ("http://127.0.0.1:1088", f"http://{LOGIN}@127.0.0.1:3128"),
    ):
        assert old in config, old
        config = config.replace(old, new)
    config += f'\n[groups.lists]\ntype = "blocklist-v2"\nresolvers = ["cache"]\nlists-file = "{lab.path}/lists.json"\n'
    config += f'\n[listeners.admin]\nprotocol = "admin"\naddress = "{here}:8080"\napi = {{ key = "{key}" }}\n'
    lab.resolver("bd-proxy", config)
    lab.wait_for(53, 443, 20002, 8080, host=here)

    def call(method, path, **body):
        data = json.dumps(body).encode() if body else None
        request = urllib.request.Request(f"http://{here}:8080/api/v1/{path}", data, {"X-API-Key": key}, method=method)
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as response:
            return json.load(response)

    def path_of(name, port=443):
        """The address from DNS, what the site sends, and which server the proxy has used."""
        address = addresses(here, name)
        log = lab.path / "bd-proxy.log"
        before = log.stat().st_size
        there = address[0] if address else here
        answer = ask(f"https://{name}:{port}/x", "--connect-to", f"::{there}:")
        for _ in range(100):
            lines = [json.loads(line) for line in log.read_text()[before:].splitlines() if line.startswith("{")]
            if lines:
                return address, answer, lines[0]["server"] or lines[0]["status"]
            time.sleep(0.02)
        return address, answer, None

    def check(what, name, expected, port=443):
        report.check(f"BD list: {what}", lambda: path_of(name, port), expected)

    def through(server, port=443):
        return [here], f"{port} /x", server

    # 35 is how curl fails if the connection is closed.
    away = (35, "000"), "no-route"
    socks, http = "127.0.0.1:1080", "127.0.0.1:3128"
    check("a name on it, through SOCKS5", "app.bank.example", through(socks))
    check("another port", "app.bank.example", through(socks, 20002), 20002)
    report.check("BD list: others get their real address", lambda: addresses(here, "news.example"), [SITE])
    report.check("BD list: others aren't forwarded", lambda: ask("https://news.example/x", "--connect-to", f"::{here}:")[0], 35)
    report.check("BD list: no IPv6 address", lambda: addresses(here, "app.bank.example", 28), [])
    call("POST", "bd/names", name="*.news.example", route="through-http")
    check("a new name, through the HTTP proxy", "news.example", through(http))
    call("POST", "bd/names", name="*.app.bank.example", route="direct")
    check("one name of a list, directly", "app.bank.example", through(f"{SITE}:443"))
    check("the rest of it stays", "bank.example", through(socks))
    call("PATCH", f"bd/lists/{call('GET', 'bd/lists')['lists'][0]['id']}", route="through-http")
    check("another route for the list", "bank.example", through(http))
    call("POST", "names", name="news.example", kind="block")
    check("a name blocked by hand isn't forwarded", "news.example", ([], *away))

    def servers(answer):
        return [(server["server"], server["up"], server["current"]) for server in answer["servers"]]

    # The first one doesn't run yet.
    first, direct = "127.0.0.1:4443", f"{SITE}:443"
    route = call("POST", "site-routes", name="*.bank.example", servers=[first, SITE, f"socks5://a:secret@{socks}"])
    report.check("site routes: shows what works", lambda: (servers(route), route["listed"]),
                 ([(first, False, False), (SITE, True, True), (f"socks5://***@{socks}", True, False)], True))
    check("site routes: past one that doesn't work", "bank.example", through(direct))
    check("site routes: the port of the client", "bank.example", through(f"{SITE}:20002", 20002), 20002)
    relay = lab.start("relay", "python3", str(ROOT / "tests/relay.py"), first, direct)
    lab.wait_for(4443)
    again = call("POST", "site-routes/check")["routes"][0]
    report.check("site routes: back to the first one", lambda: servers(again)[0], (first, True, True))
    check("site routes: which clients use at once", "app.bank.example", through(first))
    relay.kill()
    relay.wait()
    del lab.processes["relay"]
    check("site routes: clients notice nothing when it stops", "bank.example", through(direct))
    call("POST", "site-routes", name="*.app.bank.example", servers=[f"http://{LOGIN}@{http}"])
    check("site routes: the closest name counts", "app.bank.example", through(http))
    report.check("site routes: the check knows it", lambda: call("GET", "check?name=app.bank.example")["site_route"], "*.app.bank.example")
    call("DELETE", "site-routes/*.app.bank.example")
    call("DELETE", "site-routes/*.bank.example")
    check("site routes: without them, as in the configuration", "bank.example", through(http))
    call("POST", "site-routes", name="*.shop.example", servers=["direct"])
    refused = lambda: ask("https://shop.example/x", "--connect-to", f"::{here}:")[0]
    report.check("site routes: they don't open the proxy for a name", refused, 35)


def subscribers(lab, report, ask):
    """Only addresses from which a tenant with a subscription uses DNS get through the SNI proxy."""
    here, key = "127.0.0.4", "k" * 32
    paid, expired, other, home = "127.0.1.1", "127.0.1.2", "127.0.1.3", "127.0.1.4"
    tenants = lab.path / "tenants"
    context = ssl.create_default_context(cafile=lab.ca)
    names = f'tenant-from-sni = true\nresolver = "bd"\ninactive-resolver = "bd-expired"\n{lab.tls}'
    config = f"""
[tenants]
zone = "dns.test"
map = "{tenants}"
suspended-map = "{lab.path}/suspended"
refresh = 1
[passes]
file = "{lab.path}/passes.json"
[bans]
file = "{lab.path}/bans.json"
[proxy-log]
output-format = "json"
[listeners.admin]
protocol = "admin"
address = "{here}:8080"
api = {{ key = "{key}" }}
[listeners.dot]
protocol = "dot"
address = "{here}:853"
{names}
[listeners.doh]
protocol = "doh"
address = "{here}:8443"
proxy-protocol = true
{names}
[listeners.https]
protocol = "sni-proxy"
address = "{here}:443"
subscribers = "log"
routes = [
  {{ bd-route = "here", resolver = "site" }},
  {{ servers = ["{here}:8443"], proxy-protocol = true, log = false }},
]
[groups.bd]
type = "bd-domain-list"
resolvers = ["site"]
routes = ["here"]
names = [".bank.example"]
[groups.bd-expired]
type = "bd-domain-list"
resolvers = ["site"]
same-list-as = "bd"
[groups.here]
type = "static-responder"
answer = ["IN 60 A {here}"]
[groups.site]
type = "static-responder"
answer = ["IN A {SITE}"]
"""

    def start():
        lab.resolver("subscribers", config).poll()
        lab.wait_for(853, 443, 8443, 8080, host=here)

    def call(method, path, **body):
        data = json.dumps(body).encode() if body else None
        request = urllib.request.Request(f"http://{here}:8080/api/v1/{path}", data, {"X-API-Key": key}, method=method)
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as response:
            return json.load(response)

    def connect(client, port, name, trust=context):
        plain = socket.create_connection((here, port), 5, (client, 0))
        return trust.wrap_socket(plain, server_hostname=name)

    def dot(client, tenant):
        """The code of the answer for a name on the list."""
        query = make_query("app.bank.example")
        try:
            with connect(client, 853, f"{tenant}.dns.test") as stream:
                stream.sendall(struct.pack("!H", len(query)) + query)
                return stream.recv(4096)[2 + 3] & 15
        except (OSError, IndexError):
            return "refused"

    def doh(client, tenant):
        """DNS over HTTPS on the port of the proxy."""
        query = make_query("app.bank.example")
        head = f"POST /dns-query HTTP/1.1\r\nHost: {tenant}.dns.test\r\nContent-Type: application/dns-message\r\n"
        with connect(client, 443, f"{tenant}.dns.test") as stream:
            stream.sendall(f"{head}Content-Length: {len(query)}\r\n\r\n".encode() + query)
            return int(stream.recv(4096).split()[1])

    def site(client):
        there = ("--interface", client, "--connect-to", f"::{here}:")
        return ask("https://app.bank.example/x", *there) == "443 /x"

    def soon(action, expected):
        """Files are read every second."""
        for _ in range(60):
            if (actual := action()) == expected:
                break
            time.sleep(0.1)
        return actual

    def check(what, action, expected):
        report.check(f"subscribers: {what}", action, expected)

    def stays_open(stream):
        stream.settimeout(0.3)
        try:
            return stream.recv(1) != b""
        except TimeoutError:
            return True
        except OSError:
            return False

    tenants.write_text("482913 1\n117755 1\n900001 0\n")
    start()
    check("with DNS and a subscription", lambda: (dot(paid, "482913"), dot(expired, "900001")), (0, 3))
    check("the mode log lets everyone through", lambda: [site(ip) for ip in (paid, expired, other)], [True] * 3)
    refused = [[expired, "inactive", "900001"], [other, "no-pass", None]]
    check("and lists those without", lambda: sorted([r["ip"], r["reason"], r["tenant"]] for r in call("GET", "passes")["refused"]), refused)

    check("change the mode", lambda: call("PATCH", "passes", mode="enforce"), {"mode": "enforce"})
    check("only the one with a subscription", lambda: [site(ip) for ip in (paid, expired, other)], [True, False, False])
    check("DNS over HTTPS on this port is for everyone", lambda: doh(home, "117755"), 200)
    check("and gives a pass as well", lambda: site(home), True)
    check("an unknown tenant gets none", lambda: (dot(other, "555555"), site(other)), ("refused", False))

    sites = ssl.create_default_context(cafile=lab.ca)
    with connect(paid, 443, "app.bank.example", sites) as first, connect(home, 443, "app.bank.example", sites) as second:
        check("open connections", lambda: (stays_open(first), stays_open(second)), (True, True))
        tenants.write_text("482913 0\n117755 1\n900001 1\n")
        check("one that has paid now", lambda: soon(lambda: site(expired), True), True)
        check("one whose subscription has ended", lambda: site(paid), False)
        check("only its connection was closed", lambda: (stays_open(first), stays_open(second)), (False, True))
        call("POST", "tenants/117755/suspend")
        check("a suspended one", lambda: (soon(lambda: stays_open(second), False), site(home)), (False, False))
        call("POST", "tenants/117755/unsuspend")
        check("works again without DNS", lambda: site(home), True)

    guest, stranger = "127.0.1.5", "127.0.1.6"
    given = lambda: [[g["ip"], g["note"]] for g in call("GET", "passes")["guests"]]
    problems = lambda *args: [p["id"] for p in call("GET", "tenants/{}/diagnose?ip={}".format(*args))["problems"]]
    check("why it doesn't work", lambda: [problems(*who) for who in (("117755", home), ("117755", guest), ("482913", paid), ("1", paid))],
          [[], ["no-pass"], ["expired"], ["unknown"]])
    check("a pass for an address", lambda: (site(guest), call("PUT", f"passes/{guest}", note="monitor", seconds=600)["note"], site(guest), site(stranger)),
          (False, "monitor", True, False))
    check("is in the list", given, [[guest, "monitor"]])

    lab.processes["subscribers"].terminate()
    lab.processes["subscribers"].wait(10)
    start()
    check("the same after a restart", lambda: ([site(ip) for ip in (paid, expired, other, home)], call("GET", "status")["subscribers"]),
          ([False, True, False, True], "enforce"))
    check("also a pass for an address", lambda: (site(guest), given()), (True, [[guest, "monitor"]]))
    check("until someone ends it", lambda: (call("DELETE", f"passes/{guest}"), site(guest)), ({"removed": 1}, False))

    log = [json.loads(line) for line in (lab.path / "subscribers.log").read_text().splitlines() if line.startswith("{")]
    seen = {(line["client_ip"], line["tenant"], line["pass"], line["status"]) for line in log}
    for line in ((paid, "482913", "ok", "ok"), (expired, "900001", "inactive", "ok"), (paid, "482913", "inactive", "inactive"), (other, "", "no-pass", "no-pass"), (guest, "", "guest", "ok")):
        check(f"logs {' '.join(line)}", lambda: line in seen, True)
    check("logs nothing else", lambda: {line["site"] for line in log}, {"app.bank.example"})


def two_servers(lab, report, ask):
    """The examples for DNS and the traffic on two servers, and a second DNS server."""
    here, dns, second, key = "127.0.0.7", "127.0.0.5", "127.0.0.6", "k" * 32
    paid, expired, other = "127.0.2.1", "127.0.2.2", "127.0.2.3"
    tenants = lab.path / "two-tenants"
    names = "https://raw.githubusercontent.com/routedns/bd-domains/main/domains.txt"

    certificate_files = (("/certs/fullchain.pem", f"{lab.path}/cert.pem"), ("/certs/privkey.pem", f"{lab.path}/key.pem"))

    def example(name, address):
        text = (ROOT / f"examples/two-servers/{name}/config.toml").read_text()
        # Files instead of the API of the customers.
        start, end = text.index("[tenants.source]"), text.index("[connection-limits]")
        text = text[:start] + "[connection-limits]" + text[end + len("[connection-limits]") :]
        for old, new in (
            ('zone = "${ZONE}"', 'zone = "${ZONE}"\nrefresh = 1'),
            ("/data/tenants.map", str(tenants)),
            ("/data/", f"{lab.path}/two-{address}-"),
            *(certificate_files if name == "dns" else ()),
            ('address = ":', f'address = "{address}:'),
            ("${ADMIN_KEY}", key),
            (names, "http://127.0.0.1:8000/bd.txt"),
        ):
            assert old in text, old
            text = text.replace(old, new)
        return text

    def static(text, end):
        """The site instead of the internet."""
        start = text.index("[groups.cache]")
        end = text.index(end) if end else len(text)
        return text[:start] + f'[groups.cache]\ntype = "static-responder"\nanswer = ["IN A {SITE}"]\n' + text[end:]

    def dns_server(address):
        text = static(example("dns", address), None)
        start, end = text.index("# So that the API can list the devices"), text.index("# Changed with the API")
        return text[:start] + text[end:]

    # On this machine, connections to others come from 127.0.0.1.
    proxy = static(example("proxy", here), "# --- Traffic ---")
    env = {
        "ZONE": "dns.test",
        "PROXY_SERVER_IP": here,
        "DNS_SERVER_IP": "127.0.0.1",
        "PUBLIC_IP": here,
        "LINK_SECRET": "s" * 32,
        "TELEGRAM_TOKEN": "",
        "TELEGRAM_CHAT": "",
        "PANEL_ORIGIN": "",
        "BD_SOCKS5": "socks5://127.0.0.1:1080",
        "BD_HTTP": f"http://{LOGIN}@127.0.0.1:3128",
    }
    trust = ssl.create_default_context(cafile=lab.ca)

    def start():
        lab.resolver("two-proxy", proxy, env=env)
        lab.wait_for(53, 443, 20002, 8443, host=here)

    def call(method, path, **body):
        data = json.dumps(body).encode() if body else None
        connection = http.client.HTTPConnection(here, 8443, timeout=5)
        connection.request(method, f"/api/v1/{path}", data, {"X-API-Key": key})
        return json.load(connection.getresponse())

    def dot(client, tenant, name="app.bank.example", server=dns):
        """The code and the addresses of the answer."""
        query = make_query(name)
        plain = socket.create_connection((server, 853), 5, (client, 0))
        with trust.wrap_socket(plain, server_hostname=f"{tenant}.dns.test") as stream:
            stream.sendall(struct.pack("!H", len(query)) + query)
            response = stream.recv(4096)[2:]
        return response[3] & 15, answers(response, name)

    def site(client, port=443):
        there = ("--interface", client, "--connect-to", f"::{here}:")
        return ask(f"https://app.bank.example:{port}/x", *there) == f"{port} /x"

    def raw(source, data):
        """What the proxy server says on port 53 to someone who isn't a DNS server."""
        try:
            with socket.create_connection((here, 53), 2, (source, 0)) as stream:
                stream.settimeout(2)
                stream.sendall(data)
                return stream.recv(100)
        except ConnectionError:
            return b""

    def soon(action, expected):
        """Files are read every second."""
        for _ in range(60):
            if (actual := action()) == expected:
                break
            time.sleep(0.1)
        return actual

    def check(what, action, expected):
        report.check(f"two servers: {what}", action, expected)

    tenants.write_text("482913 1\n117755 1\n900001 0\n")
    start()
    for address in (dns, second):
        lab.resolver(f"two-dns-{address}", dns_server(address), env=env)
    for address in (dns, second):
        lab.wait_for(853, 443, 8443, host=address)

    check("the address of the proxy server", lambda: dot(paid, "482913"), (0, [here]))
    check("not without a subscription", lambda: dot(expired, "900001"), (3, []))
    check("others get their real address", lambda: dot(expired, "900001", "news.example"), (0, [SITE]))
    passes = lambda: [[p["ip"], p["tenant"], p["verdict"]] for p in call("GET", "passes")["passes"]]
    links = lambda: [[link["ip"], link["encrypted"]] for link in call("GET", "links")["incoming"]]
    check("the DNS server hides on the way who asks", links, [["127.0.0.1", True]])
    check("only the first one has a pass", passes, [[paid, "482913", "ok"]])
    check("the mode log lets everyone through", lambda: [site(ip) for ip in (paid, expired, other)], [True] * 3)
    check("and lists those without", lambda: sorted([r["ip"], r["site"]] for r in call("GET", "passes")["refused"]),
          [[expired, "app.bank.example"], [other, "app.bank.example"]])
    check("change the mode", lambda: call("PATCH", "passes", mode="enforce"), {"mode": "enforce"})
    check("only the one with a pass", lambda: [site(ip) for ip in (paid, expired, other)], [True, False, False])
    check("another port", lambda: [site(ip, 20002) for ip in (paid, other)], [True, False])
    check("a second customer of the same DNS server", lambda: (dot(other, "117755"), site(other)), ((0, [here]), True))

    header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11" + struct.pack("!H", 12 + 3 + 6) + socket.inet_aton(expired) + bytes(8)
    forged = header + b"\xe1\0\x06117755" + struct.pack("!H", len(make_query("a.bank.example"))) + make_query("a.bank.example")
    check("others can't say that they are customers", lambda: (raw("127.0.2.9", forged), site(expired)), (b"", False))
    check("but the DNS server can", lambda: (raw("127.0.0.1", forged) != b"", site(expired)), (True, True))

    with trust.wrap_socket(socket.create_connection((here, 443), 5, (paid, 0)), server_hostname="app.bank.example") as stream:
        tenants.write_text("482913 0\n117755 1\n900001 1\n")
        stream.settimeout(8)
        check("the end of the subscription closes connections", lambda: closed(stream), True)
    check("and nothing works any more", lambda: (site(paid), soon(lambda: dot(paid, "482913"), (3, []))), (False, (3, [])))
    tenants.write_text("482913 1\n117755 1\n900001 1\n")
    check("a renewal", lambda: soon(lambda: site(paid), True), True)
    # Each server reads the file at another moment.
    check("on every server", lambda: [soon(lambda: dot(paid, "482913", server=ip), (0, [here])) for ip in (dns, second)], [(0, [here])] * 2)
    call("POST", "tenants/482913/suspend")
    check("suspended on the proxy server", lambda: site(paid), False)
    call("POST", "tenants/482913/unsuspend")

    moved = "127.0.2.4"
    check("a new address, through the second DNS server", lambda: (site(moved), dot(moved, "482913", server=second), site(moved)),
          (False, (0, [here]), True))
    lab.processes["two-proxy"].terminate()
    lab.processes["two-proxy"].wait(10)
    start()
    check("the same after a restart", lambda: [site(ip) for ip in (paid, moved, "127.0.2.5")], [True, True, False])
    check("DNS works again after it", lambda: dot(paid, "482913"), (0, [here]))
    log = [json.loads(line) for line in (lab.path / "two-proxy.log").read_text().splitlines() if line.startswith("{")]
    refused = {(line["client_ip"], line["tenant"], line["status"]) for line in log if line["status"] != "ok"}
    check("logs customers that were turned away", lambda: refused, {(paid, "482913", "inactive"), (paid, "482913", "suspended")})


def closed(stream):
    try:
        return stream.recv(1) == b""
    except TimeoutError:
        return False
    except OSError:
        return True


def tunnels(count):
    """How many connections through the HTTP proxy work at the same time."""
    request = f"CONNECT bank.example:80 HTTP/1.1\r\nProxy-Authorization: Basic {b64encode(LOGIN.encode()).decode()}\r\n\r\n"
    clients = []
    try:
        for _ in range(count):
            clients.append(socket.create_connection(("127.0.0.1", 3129), 5))
            clients[-1].send(request.encode())
        return sum(client.recv(100).startswith(b"HTTP/1.1 200") for client in clients)
    finally:
        for client in clients:
            client.close()


def main():
    curl = tool("curl")
    report = Report()
    os.unshare(os.CLONE_NEWNET)
    subprocess.run("ip link set lo up && ip addr add 8.8.4.4/32 dev lo", shell=True, check=True)
    with Lab() as lab:
        context = certificate(lab)
        for port in PORTS:
            serve(port, context)
        serve(80)

        upstream = f"""
[groups.cache]
type = "static-responder"
answer = ["IN A {SITE}"]
"""
        example = (ROOT / "examples/proxies.toml").read_text()
        start = example.index("[groups.cache]")
        lab.resolver("proxies", example[:start] + upstream, env={"PROXY_LOGIN": LOGIN})
        # The names lead to this one, which connects to the sites itself, or
        # through the other one.
        lab.resolver("sni", f"""
[listeners.sni]
protocol = "sni-proxy"
address = "127.0.0.2:443"
additional-ports = [20002]
routes = [
  {{ names = [".bank.example"], resolver = "cache" }},
  {{ names = ["news.example"], servers = ["http://{LOGIN}@127.0.0.1:3128"] }},
]
{upstream}""")
        lab.wait_for(3128, 1080)
        lab.wait_for(443, host="127.0.0.2")

        def ask(url, *options):
            """What the site sends, or else the error of curl and the status of the proxy."""
            command = [curl, "-sS", "-m", "10", "--cacert", lab.ca, "-w", "%{stderr}%{http_connect}", *options, url]
            # Without the proxies of this machine
            result = subprocess.run(command, capture_output=True, text=True, env={})
            if result.returncode:
                return result.returncode, result.stderr[-3:]
            return result.stdout

        def http(login=LOGIN):
            return "-x", f"http://{login}@127.0.0.1:3128" if login else "http://127.0.0.1:3128"

        def check(what, expected, url, *options):
            report.check(what, lambda: ask(url, *options), expected)

        socks, socks_address = ("-x", "socks5h://127.0.0.1:1080"), ("-x", "socks5://127.0.0.1:1080")
        for port in PORTS:
            url = f"https://app.bank.example:{port}/a?b"
            check(f"HTTP proxy, port {port}", f"{port} /a?b", url, *http())
            check(f"SOCKS5, port {port}", f"{port} /a?b", url, *socks)
            for name in ("app.bank.example", "news.example"):
                there = ("--connect-to", "::127.0.0.2:")
                check(f"SNI proxy, {name}, port {port}", f"{port} /a?b", f"https://{name}:{port}/a?b", *there)
        check("HTTP proxy, without TLS", "80 /a?b", "http://news.example/a?b", *http())
        for name, options in (("HTTP proxy", http()), ("SOCKS5", socks)):
            url = "https://bank.example/big"
            report.check(f"{name}, 20 MB", lambda: len(ask(url, *options)), BIG)

        url = "https://bank.example/"
        # 56 is how curl fails if the proxy refuses, and 97 for SOCKS5.
        check("HTTP proxy, no login", (56, "407"), url, *http(None))
        check("HTTP proxy, wrong login", (56, "407"), url, *http("rahim:p"))
        check("HTTP proxy, a local address", (56, "403"), "https://127.0.0.1:3128/", *http())
        check("HTTP proxy, the port for mail", (56, "403"), "https://bank.example:25/", *http())
        check("HTTP proxy, a closed port", (56, "502"), "https://bank.example:444/", *http())
        check("SOCKS5, another site", (97, "000"), "https://news.example/", *socks)
        check("SOCKS5, another port", (97, "000"), "http://bank.example/", *socks)
        check("SOCKS5, an address instead of a name", (97, "000"), f"https://{SITE}/", *socks_address)

        log = [json.loads(line) for line in (lab.path / "proxies.log").read_text().splitlines() if line.startswith("{")]
        seen = {(line["listener"], line["user"], line["site"], line["port"], line["status"]) for line in log}
        for line in (
            ("http", "rahim", "app.bank.example", 20002, "ok"),
            ("http", "rahim", "bank.example", 25, "forbidden"),
            ("http", "", "", 0, "login"),
            ("socks", "", "app.bank.example", 443, "ok"),
            ("socks", "", SITE, 443, "forbidden"),
        ):
            report.check(f"logs {' '.join(map(str, line))}", lambda: line in seen, True)
        report.check("logs the size", lambda: max(line["received"] for line in log) > BIG, True)

        bd_proxy(lab, report, ask)
        subscribers(lab, report, ask)
        two_servers(lab, report, ask)

        # This program needs two files for each as well.
        _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
        many = example[:start].replace(":3128", ":3129").replace(":1080", ":1081").replace("open = 500, new = 1000", "open = 5000, new = 5000")
        low = ("prlimit", f"--nofile=1024:{min(most, 20000)}")
        lab.resolver("many", many + upstream, prefix=low, env={"PROXY_LOGIN": LOGIN})
        lab.wait_for(3129)
        report.check(f"raises the limit of open files for {MANY} tunnels", lambda: tunnels(MANY), MANY)
        report.finish()


if __name__ == "__main__":
    main()
