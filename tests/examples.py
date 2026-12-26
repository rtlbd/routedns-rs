#!/usr/bin/env python3
"""Validates all examples, and runs those that are complete configurations.

Instead of the real upstream servers there is one that answers with the name of
the server that was asked, and the client networks are parts of 127.0.0.0/8.
"""

import json
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import tomllib
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import LONG, NOERROR, NXDOMAIN, ROOT, SEED, Lab, Report, ask_tcp, ask_udp, binary, clients, front_ports
from common import make_query, ports, servers

REFUSED = 5
NETWORKS = {"10.0.50.0/24": "127.50.0.0/24", "192.168.1.128/26": "127.0.1.128/26"}
#: What the lists from the web contain here
LISTS = {"adblock": "||ads.test^\n", "hosts": "0.0.0.0 ads.test\n", "domain": "list.test\n"}


class Upstream:
    """Answers every A query with the address of the server, and remembers which
    name it was asked for. Servers in `down` don't answer."""

    def __init__(self, names):
        self.asked = []
        self.down = set()
        self.ports = {}
        self.names = {}
        for number, name in enumerate(names, 1):
            server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            server.bind(("127.0.0.1", 0))
            self.ports[name] = server.getsockname()[1]
            self.names[f"203.0.113.{number}"] = name
            threading.Thread(target=self.serve, args=(server, name, number), daemon=True).start()

    def serve(self, server, name, number):
        while True:
            query, client = server.recvfrom(4096)
            if name in self.down:
                continue
            question = read_name(query, 12)
            self.asked.append(question)
            end = 12 + len(question) + 2 + 4
            address = 1 if question.startswith("inside.") else None
            data = bytes([10, 0, 0, address]) if address else bytes([203, 0, 113, number])
            record = b"\xc0\x0c" + struct.pack("!2HIH", 1, 1, 300, 4) + data
            server.sendto(query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:end] + record, client)


def read_name(message, position):
    labels = []
    while message[position]:
        length = message[position]
        labels.append(message[position + 1 : position + 1 + length].decode())
        position += 1 + length
    return ".".join(labels)


def toml(value):
    if isinstance(value, dict):
        return "{ " + ", ".join(f'"{k}" = {toml(v)}' for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(map(toml, value)) + "]"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, str):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return str(value)


def dump(config):
    """The configuration as a file."""
    text = ""
    for kind, entries in config.items():
        if kind in ("connection-limits", "proxy-log"):
            entries = {None: entries}
        for key, entry in entries.items():
            text += f"[{kind}]\n" if key is None else f'[{kind}."{key}"]\n'
            text += "".join(f'"{k}" = {toml(v)}\n' for k, v in entry.items())
    return text


class Example:
    """An example with other addresses, certificates and lists."""

    def __init__(self, lab, name, port, zone=None):
        self.port = port
        config = tomllib.loads((ROOT / "examples" / f"{name}.toml").read_text())
        self.upstream = Upstream(config["resolvers"])
        for resolver, at in self.upstream.ports.items():
            config["resolvers"][resolver] = {"protocol": "udp", "address": f"127.0.0.1:{at}", "query-timeout": 1}
        for number, listener in enumerate(config["listeners"].values()):
            if listener["protocol"] in ("udp", "tcp"):
                listener["address"] = f"0.0.0.0:{port}"
            else:
                listener["address"] = f"127.0.0.1:{port + number}"
            if "allowed-net" in listener:
                listener["allowed-net"] = ["127.0.0.0/8"] if name != "private-dns" else ["127.0.0.1/32"]
            if "server-crt" in listener:
                listener |= {"server-crt": f"{lab.path}/cert.pem", "server-key": f"{lab.path}/key.pem"}
        for group in config["groups"].values():
            for source in group.get("blocklist-source", []):
                path = lab.path / f"{source['format']}.txt"
                path.write_text(LISTS[source["format"]])
                source["source"] = str(path)
            if group["type"] == "bd-domain-list" and "lists" in group:
                group["lists"] = [{"source": Pages(list=LISTS["domain"]).url + "/list"}]
        config.pop("connection-limits", None)  # all clients have the same address
        text = dump(config)
        for real, local in NETWORKS.items():
            text = text.replace(real, local)
        lab.resolver(f"{name}-{port}", text, env={"TZ": zone} if zone else None)
        lab.wait_for(port)

    def ask(self, name, source="127.0.0.1"):
        """The name of the server that answered, an address, or the response
        code if there are no records."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(10)
            client.bind((source, 0))
            client.connect(("127.0.0.1", self.port))
            client.send(make_query(name))
            response = client.recv(4096)
        _, flags, _, answers = struct.unpack("!4H", response[:8])
        if not answers:
            return flags & 15
        # The address is behind the question and the start of the only record.
        start = 12 + len(name) + 2 + 4
        while response[start]:
            if response[start] >= 0xC0:
                start += 1
                break
            start += 1 + response[start]
        address = socket.inet_ntoa(response[start + 11 : start + 15])
        return self.upstream.names.get(address, address)


def zone_for(hour):
    """A time zone in which it is that hour now."""
    behind = (time.gmtime().tm_hour - hour) % 24
    behind = behind - 24 if behind > 12 else behind
    return f"XXX{behind}"


def private_dns(lab, check):
    it = Example(lab, "private-dns", 5400)
    check("answers", lambda: it.ask("a.test"), "cloudflare")
    check("refuses others", lambda: it.ask("a.test", "127.0.0.2"), REFUSED)
    it.upstream.down.add("cloudflare")
    check("uses the second server", lambda: [it.ask("b.test"), it.ask("c.test")][1], "google")
    check("still knows the first answer", lambda: it.ask("a.test"), "cloudflare")


def home(lab, check):
    it = Example(lab, "home", 5410)
    check("knows a device", lambda: it.ask("nas.home.arpa"), "192.168.1.10")
    check("keeps unknown devices to itself", lambda: it.ask("tv.home.arpa"), NXDOMAIN)
    check("keeps private addresses to itself", lambda: it.ask("9.1.168.192.in-addr.arpa"), NXDOMAIN)
    check("has asked nobody about these", lambda: it.upstream.asked, [])
    check("blocks ads", lambda: it.ask("ads.test"), NXDOMAIN)
    check("answers others", lambda: it.ask("a.test"), "quad9")


def family(lab, check):
    night = Example(lab, "family", 5420, zone_for(23))
    morning = Example(lab, "family", 5421, zone_for(3))
    day = Example(lab, "family", 5422, zone_for(12))
    child, parent = "127.0.1.130", "127.0.1.10"
    for what, it in (("at night", night), ("in the early morning", morning)):
        check(f"{what}, blocks it for children", lambda: it.ask("www.tiktok.com", child), NXDOMAIN)
        check(f"{what}, not for parents", lambda: it.ask("www.tiktok.com", parent), "cloudflare-family")
        check(f"{what}, children can use others", lambda: it.ask("a.test", child), "cloudflare-family")
    check("by day, children can use it", lambda: day.ask("www.tiktok.com", child), "cloudflare-family")
    check("tells browsers to use this server", lambda: day.ask("use-application-dns.net"), NXDOMAIN)
    check("blocks other DNS servers", lambda: day.ask("chrome.cloudflare-dns.com"), NXDOMAIN)
    for name, safe in {
        "www.google.com": "forcesafesearch.google.com",
        "m.youtube.com": "restrict.youtube.com",
        "www.bing.com": "strict.bing.com",
        "duckduckgo.com": "safe.duckduckgo.com",
    }.items():
        day.upstream.asked.clear()
        check(f"{name} has an answer", lambda: day.ask(name), "cloudflare-family")
        check(f"it is that of {safe}", lambda: day.upstream.asked, [safe])
    day.upstream.asked.clear()
    check("www.google.com.bd has an answer", lambda: day.ask("www.google.com.bd"), "cloudflare-family")
    check("it is the same, from the cache", lambda: day.upstream.asked, [])


def office(lab, check):
    it = Example(lab, "office", 5430)
    guest = "127.50.0.7"
    check("asks the internal server", lambda: it.ask("wiki.corp.example"), "internal-1")
    check("and for internal addresses", lambda: it.ask("5.0.0.10.in-addr.arpa"), "internal-1")
    check("guests don't see internal names", lambda: it.ask("wiki.corp.example", guest), NXDOMAIN)
    check("guests see others", lambda: it.ask("a.test", guest), "cloudflare")
    check("blocks malware", lambda: it.ask("ads.test"), NXDOMAIN)
    check("blocks internal addresses from outside", lambda: it.ask("inside.test"), NXDOMAIN)
    log = lab.path / "office-5430.log"

    def is_logged():
        # It is written in the background.
        for _ in range(50):
            if "wiki.corp.example" in log.read_text():
                return True
            time.sleep(0.1)
        return False

    check("logs queries", is_logged, True)


def public_server(lab, check):
    it = Example(lab, "public-server", 5440)
    for number, (name, options) in enumerate(
        {
            "dot": 'protocol = "dot"\naddress = "localhost:{}"',
            "doq": 'protocol = "doq"\naddress = "localhost:{}"',
            "doh": 'protocol = "doh"\naddress = "https://localhost:{}/dns-query"',
            "doh3": 'protocol = "doh"\ntransport = "quic"\naddress = "https://localhost:{}/dns-query"',
        }.items()
    ):
        client = Example.__new__(Example)
        client.port, client.upstream = 5450 + number, it.upstream
        lab.resolver(
            f"client-{name}",
            f'[listeners.l]\nprotocol = "udp"\naddress = "127.0.0.1:{client.port}"\nresolver = "r"\n'
            f'[listeners.ready]\nprotocol = "tcp"\naddress = "127.0.0.1:{client.port}"\nresolver = "r"\n'
            f'[resolvers.r]\n{options.format(it.port + number)}\nca = "{lab.ca}"\nbootstrap-address = "127.0.0.1"\n',
        )
        lab.wait_for(client.port)
        check(f"answers over {name}", lambda: client.ask(f"{name}.test"), "quad9")


def bangladesh(lab, check):
    it = Example(lab, "bangladesh", 5460)
    check("names with .bd are local", lambda: it.ask("www.gov.bd"), "isp-1")
    check("and those on the list", lambda: it.ask("list.test"), "isp-1")
    check("others are global", lambda: it.ask("a.test"), "cloudflare")
    it.upstream.down |= {"isp-1", "isp-2"}
    check("works without local servers", lambda: [it.ask(f"{n}.bd") for n in "abc"][2], "google")


def nextdns(lab, check):
    it = Example(lab, "nextdns", 5470)
    check("answers", lambda: it.ask("a.test"), "nextdns-doq")
    it.upstream.down.add("nextdns-doq")
    check("has another way", lambda: [it.ask("b.test"), it.ask("c.test")][1], "nextdns-doh")


def sni_proxy(lab, check):
    """DNS over HTTPS comes through the proxy, next to the other names."""
    config = tomllib.loads((ROOT / "examples/sni-proxy.toml").read_text())
    upstream = Upstream(["cloudflare"])
    config["resolvers"]["cloudflare"] = {"protocol": "udp", "address": f"127.0.0.1:{upstream.ports['cloudflare']}"}
    site = socket.create_server(("127.0.0.1", 0))
    listeners = config["listeners"]
    for number, listener in enumerate(listeners.values()):
        listener["address"] = f"127.0.0.1:{5480 + number}"
        listener.pop("additional-ports", None)
        if "server-crt" in listener:
            listener |= {"server-crt": f"{lab.path}/cert.pem", "server-key": f"{lab.path}/key.pem"}
    _, shop, _, doh = listeners["https"]["routes"]
    shop["servers"] = [f"127.0.0.1:{site.getsockname()[1]}"]
    doh["servers"] = [listeners["doh"]["address"]]
    lab.resolver("sni-proxy", dump(config))
    client = Example.__new__(Example)
    client.port, client.upstream = 5485, upstream
    lab.resolver(
        "client-sni-proxy",
        f'[listeners.l]\nprotocol = "udp"\naddress = "127.0.0.1:{client.port}"\nresolver = "r"\n'
        f'[listeners.ready]\nprotocol = "tcp"\naddress = "127.0.0.1:{client.port}"\nresolver = "r"\n'
        f'[resolvers.r]\nprotocol = "doh"\naddress = "https://localhost:5480/dns-query"\n'
        f'ca = "{lab.ca}"\nbootstrap-address = "127.0.0.1"\n',
    )
    lab.wait_for(5480, client.port)
    check("others have their own address", lambda: client.ask("a.test"), "cloudflare")
    for name in ("bank.example", "www.shop.example", "WWW.news.example"):
        check(f"{name} is this server", lambda: client.ask(name), "198.51.100.1")
    check("not similar names", lambda: client.ask("mybank.example"), "cloudflare")
    check("has no IPv6 address", lambda: ask_tcp(client.port, "bank.example", kind=28), (NOERROR, 0))
    hello = ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), hello, server_hostname="www.shop.example")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        hello = hello.read()
    with socket.create_connection(("127.0.0.1", 5480)) as connection:
        connection.send(hello)
        site.settimeout(5)
        check("forwards connections as they are", lambda: site.accept()[0].recv(len(hello), socket.MSG_WAITALL), hello)


def renewal(lab, check):
    """Not an example: a certificate that is renewed while the server runs."""
    files = [lab.path / name for name in ("cert.pem", "key.pem")]
    own = [lab.path / f"renewed-{file.name}" for file in files]
    first = [file.read_bytes() for file in files]
    for file, content in zip(own, first):
        file.write_bytes(content)
    lab.resolver(
        "renewal",
        f'[listeners.dot]\nprotocol = "dot"\naddress = "127.0.0.1:5490"\nresolver = "a"\n'
        f'server-crt = "{own[0]}"\nserver-key = "{own[1]}"\n[groups.a]\ntype = "drop"\n',
    )
    lab.wait_for(5490)

    def served():
        return ssl.get_server_certificate(("127.0.0.1", 5490), timeout=5).strip()

    def renewed(expected):
        deadline = time.monotonic() + 15
        while served() != expected.decode().strip() and time.monotonic() < deadline:
            time.sleep(0.2)
        return served()

    check("has the first certificate", served, first[0].decode().strip())
    lab.make_certificates()
    second = [file.read_bytes() for file in files]
    own[0].write_bytes(second[0])
    time.sleep(6)
    check("keeps it while the key is missing", served, first[0].decode().strip())
    own[1].write_bytes(second[1])
    check("has the new one without a restart", lambda: renewed(second[0]), second[0].decode().strip())


class Customers:
    """The API of the customer database."""

    def __init__(self):
        self.answer = None
        self.requests = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                api.requests.append((self.path, self.headers["X-API-Key"]))
                status, body = api.answer
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{server.server_port}/api.php"
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def set(self, success=True, **tenants):
        """Until when they are active, in seconds from now, or `None`."""

        def tenant(code, seconds):
            # In Bangladesh
            time_there = time.gmtime(time.time() + 6 * 3600 + (seconds or 0))
            expires = time.strftime("%Y-%m-%d %H:%M:%S", time_there)
            return {"code": code, "is_active": int(seconds is not None), "expires_at": expires}

        entries = [tenant(code, seconds) for code, seconds in tenants.items()]
        self.answer = 200, json.dumps({"success": success, "tenants": entries})


def tenant_source(lab, check):
    """Not an example: tenants from an API."""
    api = Customers()
    config = (
        f'[tenants]\nzone = "dns.test"\nmap = "{lab.path}/api.map"\nsuspended-map = "{lab.path}/suspended.map"\n'
        '[tenants.source]\nurl = "${MAP_BASE_URL}"\nkey = "${API_KEY}"\ninterval = 1\n'
        '[listeners.dot]\nprotocol = "dot"\naddress = "127.0.0.1:5495"\nresolver = "active"\n'
        f'tenant-from-sni = true\ninactive-resolver = "expired"\n{lab.tls}'
        '[listeners.admin]\nprotocol = "admin"\naddress = "127.0.0.1:5496"\n'
        '[groups.active]\ntype = "static-responder"\n[groups.expired]\ntype = "static-responder"\nrcode = 3\n'
    )
    context = ssl.create_default_context(cafile=lab.ca)
    names = {NOERROR: "active", NXDOMAIN: "expired"}

    def start():
        server = lab.resolver("tenant-source", config, env={"MAP_BASE_URL": api.url, "API_KEY": "s3cret-key"})
        lab.wait_for(5495)
        return server

    def state(tenant):
        query = make_query("a.test")
        try:
            with socket.create_connection(("127.0.0.1", 5495), 5) as plain:
                with context.wrap_socket(plain, server_hostname=f"{tenant}.dns.test") as stream:
                    stream.sendall(struct.pack("!H", len(query)) + query)
                    return names[stream.recv(4096)[2 + 3] & 15]
        except (OSError, IndexError):
            return "refused"

    def soon(tenant, expected, seconds=12):
        deadline = time.monotonic() + seconds
        while (now := state(tenant)) != expected and time.monotonic() < deadline:
            time.sleep(0.1)
        return now

    def metrics():
        with urllib.request.urlopen("http://127.0.0.1:5496/routedns/vars", timeout=5) as response:
            return json.load(response)

    others = {"a": 9999, "b": 9999}
    api.set(acme=9999, old=None, past=-60, **others)
    server = start()
    check("active", lambda: state("acme"), "active")
    check("disabled", lambda: state("old"), "expired")
    check("expired", lambda: state("past"), "expired")
    check("unknown", lambda: state("nobody"), "refused")
    check("request", lambda: api.requests[0], ("/api.php?action=get_all_tenants", "s3cret-key"))
    api.set(acme=9999, new=9999, past=9999, **others)
    check("a new one", lambda: soon("new", "active"), "active")
    check("one that has paid", lambda: state("past"), "active")
    check("one that was removed", lambda: state("old"), "refused")
    (lab.path / "suspended.map").write_text("new 1\n")
    check("suspended", lambda: soon("new", "refused"), "refused")

    end = time.time() + 6
    api.set(acme=9999, past=6, new=9999, **others)
    time.sleep(2.5)
    for answer in ((500, "oops"), (200, "<html>"), (200, '{"success": false, "tenants": []}')):
        api.answer = answer
        asked = len(api.requests)
        while len(api.requests) < asked + 2:
            time.sleep(0.05)
        check(f"stays with {answer}", lambda: state("acme"), "active")
    check("ends in time without the API", lambda: (soon("past", "expired"), time.time() - end < 7), ("expired", True))
    api.set()
    time.sleep(1.5)
    check("stays with an empty list", lambda: state("acme"), "active")
    api.set(new=9999, other=9999)
    time.sleep(1.5)
    check("stays with a short list", lambda: (state("acme"), state("other")), ("active", "refused"))
    check("counts", lambda: metrics()["routedns.tenants.status"], {"active": 3, "inactive": 1, "suspended": 1})
    check("counts failures", lambda: metrics()["routedns.tenants.source.failure"] >= 5, True)
    check("knows when it worked", lambda: 3 < time.time() - metrics()["routedns.tenants.source.updated"] < 60, True)

    api.answer = (500, "oops")
    server.terminate()
    server.wait(10)
    start()
    check("starts without the API", lambda: (state("acme"), state("past")), ("active", "expired"))
    api.set(acme=None, back=9999, past=9999, **others)
    check("continues with the API", lambda: (soon("back", "active"), soon("acme", "expired")), ("active", "expired"))
    log = (lab.path / "tenant-source.log").read_text()
    check("says each problem once", lambda: log.count("can't update the list of tenants"), 2)
    check("doesn't log the key or the URL", lambda: "s3cret" in log or "api.php" in log, False)


class Binder:
    """The API that lists devices. `mode` is how it behaves."""

    def __init__(self):
        self.mode = "ok"
        self.requests = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                api.requests.append((self.path, self.headers["X-API-Key"], self.headers["X-Real-IP"], body))
                if api.mode == "slow":
                    time.sleep(3)
                status, answer = {
                    "broken": (500, "oops"),
                    "wrong key": (403, '{"error": "forbidden"}'),
                    "full": (403, '{"allowed": false}'),
                }.get(api.mode, (200, '{"allowed": true}'))
                self.send_response(status)
                self.end_headers()
                self.wfile.write(answer.encode())

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{server.server_port}/api/v2/bind"
        threading.Thread(target=server.serve_forever, daemon=True).start()


def device_report(lab, check):
    """Not an example: devices that are reported to an API."""
    api = Binder()
    codes = [f"t{number}" for number in range(8)]
    (lab.path / "devices.map").write_text("".join(f"{code} 1\n" for code in codes))
    lab.resolver(
        "device-report",
        f'[tenants]\nzone = "dns.test"\nmap = "{lab.path}/devices.map"\nsuspended-map = "{lab.path}/none.map"\n'
        "[device-lock]\ndevices = 1\nttl = 600\n"
        '[device-lock.report]\nurl = "${BIND_BASE_URL}"\nkey = "${API_KEY}"\n'
        '[listeners.dot]\nprotocol = "dot"\naddress = "127.0.0.1:5497"\nresolver = "active"\n'
        f'tenant-from-sni = true\ninactive-resolver = "active"\n{lab.tls}'
        '[listeners.admin]\nprotocol = "admin"\naddress = "127.0.0.1:5498"\n'
        '[groups.active]\ntype = "static-responder"\n',
        env={"BIND_BASE_URL": api.url, "API_KEY": "s3cret-key"},
    )
    lab.wait_for(5497)

    def ask(tenant, old=False):
        """How long it takes, or `None` if it is refused."""
        context = ssl.create_default_context(cafile=lab.ca)
        if old:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        query = make_query("a.test")
        started = time.monotonic()
        try:
            with socket.create_connection(("127.0.0.1", 5497), 5) as plain:
                with context.wrap_socket(plain, server_hostname=f"{tenant}.dns.test") as stream:
                    stream.sendall(struct.pack("!H", len(query)) + query)
                    return time.monotonic() - started if stream.recv(4096) else None
        except OSError:
            return None

    def metrics(name, expected=0):
        """The value, as soon as it is as large as expected."""
        deadline = time.monotonic() + 8
        while True:
            with urllib.request.urlopen("http://127.0.0.1:5498/routedns/vars", timeout=5) as response:
                value = json.load(response)[f"routedns.device-lock.report.{name}"]
            if value >= expected or time.monotonic() > deadline:
                return value
            time.sleep(0.05)

    for _ in range(3):
        ask("t0")
    check("another device is refused", lambda: ask("t0", old=True), None)
    check("one report for one device", lambda: (metrics("sent", 1), len(api.requests)), (1, 1))
    path, key, address, body = api.requests[0]
    check("request", lambda: (path, key, address), ("/api/v2/bind", "s3cret-key", "127.0.0.1"))
    check("body", lambda: (body["code"], body["ip"], body["ja3"].count(",")), ("t0", "127.0.0.1", 4))
    for number, mode in enumerate(("broken", "wrong key"), 1):
        api.mode = mode
        check(f"answers with a {mode} API", lambda: ask(f"t{number}") is not None, True)
        check(f"counts a {mode} API", lambda: metrics("failure", number), number)
    api.mode = "full"
    check("answers when the API is full", lambda: ask("t3") is not None, True)
    check("counts it", lambda: metrics("denied", 1), 1)
    api.mode = "slow"
    check("doesn't wait for a slow API", lambda: max(ask(code) or 9 for code in codes[4:]) < 1, True)
    check("reports it later", lambda: metrics("sent", 6), 6)
    check("loses nothing", lambda: metrics("lost"), 0)
    log = (lab.path / "device-report.log").read_text()
    check("says it once", lambda: log.count("can't report devices"), 1)
    check("doesn't log the key or the URL", lambda: "s3cret" in log or "v2/bind" in log, False)


def admin_api(lab, check):
    """Not an example: what the admin panel uses."""
    api = Customers()
    api.set(acme=9999, late=-60, other=9999)
    keys = {"ADMIN_KEY": "k" * 32, "READ_KEY": "r" * 32}
    dot = 'protocol = "dot"\nresolver = "active"\n' + lab.tls + 'tenant-from-sni = true\ninactive-resolver = "active"\n'
    config = (
        f'[tenants]\nzone = "dns.test"\nmap = "{lab.path}/panel.map"\nsuspended-map = "{lab.path}/panel-suspended.map"\n'
        f'[tenants.source]\nurl = "{api.url}"\nkey = "x"\ninterval = 3600\n'
        f'[bans]\nfile = "{lab.path}/panel-bans.json"\n[device-lock]\n'
        f'[listeners.dot]\naddress = "127.0.0.1:5561"\n{dot}'
        '[listeners.sni]\nprotocol = "sni-proxy"\naddress = "127.0.0.1:5563"\nroutes = [{ servers = ["127.0.0.1:5564"] }]\n'
        f'[listeners.admin]\nprotocol = "admin"\naddress = "127.0.0.1:5562"\n{lab.tls}'
        'api = { key = "${ADMIN_KEY}", read-key = "${READ_KEY}" }\n'
        '[groups.active]\ntype = "static-responder"\n'
    )
    lab.resolver("admin-api", config, env=keys)
    lab.wait_for(5561, 5562, 5563)
    trust = ssl.create_default_context(cafile=lab.ca)

    def call(method, path, body=None, key=keys["ADMIN_KEY"]):
        """The status and the answer."""
        data = body.encode() if body is not None else None
        url = f"https://127.0.0.1:5562/api/v1/{path}"
        request = urllib.request.Request(url, data, {"X-API-Key": key} if key else {}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5, context=trust) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, json.load(error)

    def connect(tenant="acme"):
        stream = trust.wrap_socket(socket.create_connection(("127.0.0.1", 5561), 3), server_hostname=f"{tenant}.dns.test")
        query = make_query("a.test")
        stream.sendall(struct.pack("!H", len(query)) + query)
        if not stream.recv(4096):
            raise ConnectionError("no answer")
        return stream

    def is_closed(stream):
        """Long before the server closes it for being idle."""
        try:
            stream.settimeout(3)
            return stream.recv(1) == b""
        except TimeoutError:
            return False
        except OSError:
            return True

    def is_refused(tenant="acme"):
        try:
            connect(tenant).close()
            return False
        except OSError:
            return True

    for key, expected in ((None, 401), ("wrong", 401), (keys["READ_KEY"], 200)):
        check(f"status with key {str(key)[:5]}", lambda: call("GET", "status", key=key)[0], expected)
    changes = [("POST", "tenants/acme/suspend"), ("PUT", "bans/192.0.2.1"), ("DELETE", "tenants/acme/devices"), ("POST", "tenants/refresh")]
    check("counts wrong keys", lambda: call("GET", "metrics")[1]["routedns.listener.admin.denied"], 2)
    check("the other key changes nothing", lambda: {call(*c, key=keys["READ_KEY"])[0] for c in changes}, {403})
    check("wrong requests", lambda: [
        call("GET", "nothing")[0], call("POST", "status")[0], call("GET", "tenants/nobody")[0], call("POST", "tenants/nobody/suspend")[0],
        call("POST", "tenants/a%0Ab/unsuspend")[0], call("PUT", "bans/nonsense")[0], call("PUT", "bans/192.0.2.1", '{"second": 1}')[0],
        call("PUT", "bans/192.0.2.1", '{"seconds": 0}')[0], call("DELETE", "tenants/acme/devices/0")[0],
    ], [404, 405, 404, 404, 404, 400, 400, 400, 404])
    check("no files yet", lambda: [f.name for f in lab.path.glob("panel-*")], [])

    stream = connect()
    status = call("GET", "status")[1]
    check("status", lambda: (status["tenants"], status["connections"], status["bans"], status["device_lock"]),
          ({"active": 2, "inactive": 1, "suspended": 0}, 1, 0, {"devices": 3, "ttl": 600}))
    check("time of the list", lambda: status["tenants_updated_at"][:4], time.strftime("%Y", time.gmtime()))
    check("tenants", lambda: call("GET", "tenants")[1]["tenants"], [
        {"code": "acme", "status": "active", "connections": 1, "devices": 1},
        {"code": "late", "status": "inactive", "connections": 0, "devices": 0},
        {"code": "other", "status": "active", "connections": 0, "devices": 0},
    ])
    tenant = call("GET", "tenants/ACME")[1]
    check("a tenant", lambda: [(c["ip"], c["listener"]) for c in tenant["connections"]], [("127.0.0.1", "dot")])
    check("a device", lambda: [(d["ip"], d["connections"], d["expires_in"]) for d in tenant["devices"]], [("127.0.0.1", 1, None)])
    check("remove the device", lambda: (call("DELETE", f"tenants/acme/devices/{tenant['devices'][0]['id']}"), is_closed(stream)), ((200, {"removed": 1}), True))

    stream, other = connect(), connect("other")
    check("suspend", lambda: call("POST", "tenants/acme/suspend"), (200, {"code": "acme", "status": "suspended"}))
    check("closes the connection", lambda: (is_closed(stream), is_refused(), is_refused("other")), (True, True, False))
    other.close()
    check("unsuspend", lambda: (call("POST", "tenants/acme/unsuspend")[1]["status"], is_refused()), ("active", False))

    api.set(acme=9999, new=9999)
    check("a new tenant", lambda: (is_refused("new"), call("POST", "tenants/refresh")[0], is_refused("new")), (True, 200, False))
    check("is asked for once", lambda: len(api.requests), 2)
    api.answer = 500, "oops"
    check("refresh without the other API", lambda: call("POST", "tenants/refresh")[0], 502)

    site = socket.create_server(("127.0.0.1", 5564))
    tunnel, hello = socket.create_connection(("127.0.0.1", 5563), 3), ssl.MemoryBIO()
    try:
        trust.wrap_bio(ssl.MemoryBIO(), hello, server_hostname="a.test").do_handshake()
    except ssl.SSLWantReadError:
        tunnel.sendall(hello.read())
    held = site.accept()[0]
    stream = connect()
    check("ban", lambda: call("PUT", "bans/127.0.0.1", '{"reason": "test", "seconds": 3600}')[0], 200)
    check("closes connections and tunnels", lambda: (is_closed(stream), is_closed(tunnel), is_refused()), (True, True, True))
    held.close()
    site.close()
    check("ban with IPv6", lambda: call("PUT", "bans/2001%3Adb8%3A%3A1")[0], 200)
    check("bans", lambda: [(b["ip"], b["reason"], b["expires_at"] is None) for b in call("GET", "bans")[1]["bans"]],
          [("127.0.0.1", "test", False), ("2001:db8::1", "", True)])
    call("POST", "tenants/new/suspend")

    server = lab.processes.pop("admin-api")
    server.terminate()
    server.wait(10)
    lab.resolver("admin-api", config, env=keys)
    lab.wait_for(5562)
    check("keeps the changes after a restart", lambda: (len(call("GET", "bans")[1]["bans"]), call("GET", "tenants/new")[1]["status"]), (2, "suspended"))
    check("unban", lambda: (call("DELETE", "bans/127.0.0.1")[0], is_refused()), (200, False))
    log = (lab.path / "admin-api.log").read_text()
    check("logs changes", lambda: "suspend tenant acme" in log and "unban 127.0.0.1" in log, True)
    check("doesn't log the keys", lambda: any(key in log for key in keys.values()), False)


class Pages:
    """A site with lists. Those that are missing are an error."""

    def __init__(self, **pages):
        self.pages = pages
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                page = site.pages.get(self.path[1:])
                self.send_response(200 if page else 404)
                self.end_headers()
                self.wfile.write((page or "").encode())

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()


def admin_lists(lab, check):
    """Not an example: lists that the admin panel adds, while others ask."""
    site = Pages(ads="||ads.test^\n||shop.test^\n", hosts="0.0.0.0 bad.test\n", good="shop.test\nfixed.test\n", page="<!DOCTYPE html>\n<p>\nads.test\n")
    key = "k" * 32
    config = (
        '[listeners.udp]\nprotocol = "udp"\naddress = "127.0.0.1:5565"\nresolver = "lists"\n'
        f'[listeners.admin]\nprotocol = "admin"\naddress = "127.0.0.1:5566"\napi = {{ key = "{key}", read-key = "{"r" * 32}" }}\n'
        f'[groups.lists]\ntype = "blocklist-v2"\nresolvers = ["cache"]\nlists-file = "{lab.path}/panel-lists.json"\n'
        'blocklist-format = "domain"\nblocklist = ["fixed.test"]\n'
        '[groups.cache]\ntype = "cache"\nresolvers = ["answer"]\nbackend = { type = "memory", size = 100 }\n'
        '[groups.answer]\ntype = "static-responder"\nanswer = ["IN A 192.0.2.1"]\n'
    )
    lab.resolver("admin-lists", config)
    lab.wait_for(5566)

    def call(method, path="lists", key=key, **body):
        data = json.dumps(body).encode() if body else None
        request = urllib.request.Request(f"http://127.0.0.1:5566/api/v1/{path}", data, {"X-API-Key": key}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, json.load(error)

    def blocked(*names):
        """Which of these are blocked."""
        return [name for name in names if ask_udp(5565, f"{name}.test")[0] == NXDOMAIN]

    def add(kind, page, format):
        return call("POST", kind=kind, source=f"{site.url}/{page}", name=page, format=format)

    names = ("ads", "bad", "shop", "fixed", "other")
    check("only the configuration", lambda: (blocked(*names), [(s["id"], s["name"], s["rules"]) for s in call("GET")[1]["lists"]]), (["fixed"], [(None, "lists", 1)]))
    check("wrong requests", lambda: [
        call("POST")[0], call("POST", kind="block", source="http://a.test/x")[0], call("POST", kind="x", source=f"{site.url}/ads")[0],
        add("block", "missing", "adblock")[0], add("block", "page", "adblock")[0], add("block", "ads", "hosts")[0],
        call("PATCH", "lists/0", enabled=False)[0], call("DELETE", "lists/0")[0], call("POST", "lists/0/refresh")[0], call("PUT")[0],
        call("POST", key="r" * 32, kind="block", source=f"{site.url}/ads")[0], call("GET", key="r" * 32)[0],
    ], [400, 400, 400, 502, 502, 502, 404, 404, 404, 405, 403, 200])
    check("the reason", lambda: ("404" in add("block", "missing", "adblock")[1]["error"], "web page" in add("block", "page", "adblock")[1]["error"]), (True, True))
    check("nothing was added", lambda: (blocked(*names), (lab.path / "panel-lists.json").exists()), (["fixed"], False))

    check("names count more than the configuration", lambda: (
        call("POST", "names", name="fixed.test", kind="allow")[0], blocked(*names), call("DELETE", "names/fixed.test")[0], blocked(*names),
    ), (200, [], 200, ["fixed"]))

    status, ads = add("block", "ads", "adblock")
    check("add a list", lambda: (status, ads["rules"], ads["enabled"], ads["error"]), (200, 2, True, None))
    # The answers were in the cache.
    check("applies at once", lambda: blocked(*names), ["ads", "shop", "fixed"])
    check("not twice", lambda: add("block", "ads", "adblock")[0], 409)
    hosts = add("block", "hosts", "hosts")[1]
    good = add("allow", "good", "domain")[1]
    check("with an allowlist", lambda: blocked(*names), ["ads", "bad"])
    check("disable and enable", lambda: (
        call("PATCH", f"lists/{good['id']}", enabled=False)[1]["enabled"], blocked(*names),
        call("PATCH", f"lists/{good['id']}", enabled=True)[1]["enabled"], blocked(*names),
    ), (False, ["ads", "bad", "shop", "fixed"], True, ["ads", "bad"]))
    check("rename", lambda: call("PATCH", f"lists/{ads['id']}", name="বিজ্ঞাপন")[1]["name"], "বিজ্ঞাপন")

    site.pages["ads"] = "||other.test^\n"
    check("refresh", lambda: (call("POST", f"lists/{ads['id']}/refresh")[1]["rules"], blocked(*names)), (1, ["bad", "other"]))
    site.pages.clear()
    check("refresh without the site", lambda: (call("POST", f"lists/{ads['id']}/refresh")[0], blocked(*names)), (502, ["bad", "other"]))
    check("shows the problem", lambda: [(s["name"], bool(s["error"])) for s in call("GET")[1]["lists"]][1:], [("বিজ্ঞাপন", True), ("hosts", False), ("good", False)])
    call("PATCH", f"lists/{hosts['id']}", enabled=False)

    def name(name, kind, **more):
        return call("POST", "names", name=name, kind=kind, **more)[1]

    def reason(name):
        found = call("GET", f"check?name={urllib.parse.quote(name)}")[1]
        return found["blocked"], found["by"], found["list"], found["rule"]

    forms = ("example", "a.b.hell.example", "HELL.Example", "xexample")
    check("block a name", lambda: (name("https://www.Example.TEST/x", "block")["name"], name("*.example.test", "block")["name"], blocked(*forms)),
          ("*.www.example.test", "*.example.test", list(forms[:3])))
    check("no exception below it", lambda: (name("*.hell.example.test", "allow")["covered_by"], blocked(*forms)), ("*.example.test", list(forms[:3])))
    check("also for other types", lambda: ask_udp(5565, "x.hell.example.test", kind=65)[0], NXDOMAIN)
    check("names count more than lists", lambda: (
        name("fixed.test", "allow")["kind"], name("bad.test", "allow", note="x")["note"], name("shop.test", "block")["kind"], blocked(*names),
    ), ("allow", "x", "block", ["shop", "other"]))
    check("why", lambda: [reason(n) for n in ("a.shop.test", "*.fixed.test", "nothing.test")],
          [(True, "names", None, "*.shop.test"), (False, "names", None, "*.fixed.test"), (False, None, None, None)])
    call("DELETE", "names/shop.test")
    call("DELETE", "names/%2A.fixed.test")
    check("why, from the lists", lambda: [reason(n) for n in ("shop.test", "fixed.test", "other.test")],
          [(False, "allowlist", "good", ".shop.test"), (False, "allowlist", "good", ".fixed.test"), (True, "blocklist", "বিজ্ঞাপন", "||other.test^")])
    check("wrong names", lambda: [
        call("POST", "names", name=n, kind="block")[0] for n in ("test", "*", "a*.b.test", "192.0.2.1", "")
    ] + [call("DELETE", "names/none.test")[0], call("GET", "check")[0], call("POST", "names", key="r" * 32, name="a.test", kind="block")[0], call("PUT", "names")[0]],
          [400] * 5 + [404, 400, 403, 405])

    server = lab.processes.pop("admin-lists")
    server.terminate()
    server.wait(10)
    lab.resolver("admin-lists", config)
    lab.wait_for(5566)
    check("the same after a restart without the site", lambda: (blocked(*names), [s["enabled"] for s in call("GET")[1]["lists"]], blocked(*forms), [n["name"] for n in call("GET", "names")[1]["names"]]),
          (["other"], [True, True, False, True], list(forms[:3]), ["*.bad.test", "*.example.test", "*.hell.example.test", "*.www.example.test"]))
    check("remove", lambda: ([call("DELETE", f"lists/{s['id']}")[0] for s in (ads, hosts, good)], blocked(*names)), ([200] * 3, ["fixed"]))
    check("leaves no copies", lambda: list((lab.path / "panel-lists.copies").iterdir()), [])


def bd_domains(lab, check):
    """Not an example: the names that only tenants with a subscription get."""
    site = Pages(bd=".bank.test\n*.pay.test\n", more="tv.test\n", ads="||bank.test^\n||ads.test^\n")
    answers = {"first": "192.0.2.1", "second": "192.0.2.2", "other": "192.0.2.3"}
    config = (
        f'[listeners.admin]\nprotocol = "admin"\naddress = "127.0.0.1:5569"\napi = {{ key = "{"k" * 32}", read-key = "{"r" * 32}" }}\n'
        '[listeners.valid]\nprotocol = "udp"\naddress = "127.0.0.1:5567"\nresolver = "bd"\n'
        '[listeners.expired]\nprotocol = "udp"\naddress = "127.0.0.1:5568"\nresolver = "bd-expired"\n'
        '[groups.bd]\ntype = "bd-domain-list"\nresolvers = ["lists"]\nroutes = ["first", "second"]\nfallback-names = ["fallback.test"]\n'
        f'lists = [{{ name = "main", source = "{site.url}/bd" }}]\nlists-file = "{lab.path}/bd.json"\n'
        '[groups.bd-expired]\ntype = "bd-domain-list"\nresolvers = ["lists"]\nsame-list-as = "bd"\n'
        f'[groups.lists]\ntype = "blocklist-v2"\nresolvers = ["other"]\nlists-file = "{lab.path}/bd-ads.json"\n'
    ) + "".join(f'[groups.{name}]\ntype = "static-responder"\nanswer = ["IN A {ip}"]\n' for name, ip in answers.items())

    def call(method, path, key="k" * 32, **body):
        data = json.dumps(body).encode() if body else None
        request = urllib.request.Request(f"http://127.0.0.1:5569/api/v1/{path}", data, {"X-API-Key": key}, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            return error.code, json.load(error)

    client = Example.__new__(Example)
    client.upstream = type("Names", (), {"names": {ip: name for name, ip in answers.items()}})

    def ask(name):
        """What a tenant gets with a subscription, and without one."""
        result = []
        for client.port in (5567, 5568):
            result.append(client.ask(name + ".test"))
        return tuple(result)

    def restart():
        server = lab.processes.pop("bd-domains")
        server.terminate()
        server.wait(10)
        lab.resolver("bd-domains", config)
        lab.wait_for(5569)

    ok, other, no = ("first", NXDOMAIN), ("other", "other"), (NXDOMAIN, NXDOMAIN)
    pages, site.pages = site.pages, {}
    lab.resolver("bd-domains", config)
    lab.wait_for(5569)
    check("before the list was ever loaded", lambda: ([ask(n) for n in ("fallback", "x")], call("GET", "bd")[1]),
          ([ok, other], {"routes": ["first", "second"], "configured_names": 0, "fallback_names": 1, "fallback": True}))
    site.pages = pages
    main = call("GET", "bd/lists")[1]["lists"][0]
    check("load the list", lambda: call("POST", f"bd/lists/{main['id']}/refresh")[1]["names"], 2)
    check("only with a subscription", lambda: [ask(n) for n in ("bank", "a.b.bank", "WWW.Pay", "xbank", "tv", "fallback")], [ok, ok, ok, other, other, other])
    check("other types as well", lambda: [ask_udp(5568, "bank.test", kind=kind)[0] for kind in (15, 16, 28, 65)], [NXDOMAIN] * 4)

    call("POST", "lists", kind="block", source=f"{site.url}/ads", format="adblock")
    check("no blocklist blocks them", lambda: [ask(n) for n in ("bank", "ads")], [ok, no])
    more = call("POST", "bd/lists", source=f"{site.url}/more", name="more", route="second")[1]
    check("add a list with a route", lambda: (more["route"], ask("www.tv")), ("second", ("second", NXDOMAIN)))
    check("change the route", lambda: (call("PATCH", f"bd/lists/{more['id']}", route="first")[1]["route"], ask("tv")), ("first", ok))
    check("disable and enable", lambda: [(call("PATCH", f"bd/lists/{more['id']}", enabled=on)[0], ask("tv")) for on in (False, True)], [(200, other), (200, ok)])
    check("add a name", lambda: (call("POST", "bd/names", name="*.shop.test")[1]["route"], ask("a.b.shop")), ("first", ok))
    check("with a route", lambda: (call("POST", "bd/names", name="https://App.Bank.test/x", route="second", note="x")[1]["name"], ask("x.app.bank"), ask("bank")),
          ("*.app.bank.test", ("second", NXDOMAIN), ok))

    def why(name):
        found = call("GET", f"check?name={name}.test")[1]
        return found["blocked"], found["by"], found["bd"] and tuple(found["bd"][key] for key in ("by", "list", "rule", "route"))

    check("why", lambda: [why(n) for n in ("x.app.bank", "bank", "ads", "x")], [
        (False, "bd", ("names", None, "*.app.bank.test", "second")), (False, "bd", ("list", "main", "*.bank.test", "first")),
        (True, "blocklist", None), (False, None, None),
    ])
    call("POST", "names", name="pay.test", kind="block")
    call("POST", "names", name="bank.test", kind="allow")
    check("names that are blocked by hand", lambda: (ask("x.pay"), ask("bank"), why("pay")), (no, ok, (True, "names", ("list", "main", "*.pay.test", "first"))))
    call("DELETE", "names/pay.test")

    check("wrong requests", lambda: [
        call("POST", "bd/lists", source=f"{site.url}/none")[0], call("POST", "bd/lists", source=f"{site.url}/more")[0],
        call("POST", "bd/lists", source="http://a.test/")[0], call("POST", "bd/names", name="a.test", route="other")[0],
        call("POST", "bd/names", name="bd")[0], call("DELETE", "bd/names/none.test")[0], call("DELETE", f"bd/lists/{main['id']}")[0],
        call("POST", "bd/names", key="r" * 32, name="a.test")[0], call("GET", "bd/lists", key="r" * 32)[0], call("PUT", "bd")[0], call("GET", "bd/x")[0],
    ], [502, 409, 400, 400, 400, 404, 409, 403, 200, 405, 404])

    site.pages = {}
    restart()
    check("the same after a restart without the site", lambda: [ask(n) for n in ("bank", "tv", "shop", "app.bank", "x", "fallback")],
          [ok, ok, ok, ("second", NXDOMAIN), other, other])
    check("remove", lambda: (call("DELETE", f"bd/lists/{more['id']}")[0], call("DELETE", "bd/names/*.shop.test")[0], ask("tv"), ask("shop"), ask("bank")),
          (200, 200, other, other, ok))


def protocols(lab, check):
    """Asks each example with its own protocol, and lets it ask a server with
    the protocol that it uses for that."""
    behind = ports(5500)
    lab.resolver("behind", servers(lab, behind))
    at, fronts = ports(5510) | {"udp": 5510}, front_ports(5520)
    # The other side, in the same file
    local = {("dtls", "local"): 5530, ("dtls", "local-tcp"): 5530, ("odoh", "local"): 5531, ("odoh", "proxy"): 5532}
    files = {path.stem: path for path in (ROOT / "examples/protocols").glob("*.toml")}
    check("has one for each", lambda: sorted(files), sorted(at))
    for name, path in files.items():
        config = tomllib.loads(path.read_text())
        for key, listener in config["listeners"].items():
            listener["address"] = f"127.0.0.1:{local.get((name, key), at[name])}"
            if "server-crt" in listener:
                listener |= {"server-crt": f"{lab.path}/cert.pem", "server-key": f"{lab.path}/key.pem"}
        for key, resolver in config["resolvers"].items():
            protocol = "doh3" if resolver.get("transport") == "quic" else resolver["protocol"]
            port = at["dtls"] if key == "own-server" else behind[protocol]
            if protocol == "odoh":
                # The proxy only forwards to public addresses.
                del resolver["address"]
                resolver |= {"target": f"https://localhost:{at['odoh']}/dns-query", "ca": lab.ca}
            elif protocol in ("udp", "tcp"):
                resolver["address"] = f"127.0.0.1:{port}"
            else:
                host = f"localhost:{port}"
                resolver["address"] = f"https://{host}/dns-query" if protocol.startswith("doh") else host
                resolver |= {"ca": lab.ca, "bootstrap-address": "127.0.0.1"}
                resolver.pop("server-name", None)
        lab.resolver(f"protocol-{name}", dump(config), env={"ODOH_KEY_SEED": SEED})
    lab.resolver("asking", clients(lab, fronts, at))
    lab.wait_for(*behind_tcp(behind), *behind_tcp(at), *fronts.values(), at["udp"], 5530)
    for name in files:
        for question, expected in (("one.test", 1), ("long.test", LONG)):
            check(f"{name}, {question}", lambda: ask_tcp(fronts[name], question), (NOERROR, expected))
        check(f"{name}, missing.test", lambda: ask_tcp(fronts[name], "missing.test"), (NXDOMAIN, 0))
    check("dtls, the other side", lambda: ask_tcp(5530, "long.test"), (NOERROR, LONG))
    check("dtls, the other side over UDP", lambda: ask_udp(5530, "one.test"), (NOERROR, 1))
    check("odoh, the other side", lambda: ask_udp(5531, "one.test"), (NOERROR, 1))


def behind_tcp(at):
    return [at[name] for name in ("tcp", "dot", "doh", "odoh")]


def main():
    report = Report()
    environment = {"VALKEY_PASSWORD": "unused", "LINK_SECRET": "s" * 32, "PROXY_LOGIN": "a:b", "ODOH_KEY_SEED": SEED, "ALLOWED_NET": "192.0.2.10"}
    environment |= {"MAP_BASE_URL": "https://api.example/", "API_KEY": "key", "BIND_BASE_URL": "https://api.example/", "ADMIN_KEY": "k" * 32, "TELEGRAM_TOKEN": "", "TELEGRAM_CHAT": ""}
    for path in sorted((ROOT / "examples").rglob("*.toml")):
        command, sample = [binary(), "--check", str(path)], path.with_name(".env.example")
        lines = sample.read_text().splitlines() if sample.exists() else []
        values = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
        # The compose file does the same.
        values |= {name: values.get(name) or "direct" for name in ("BD_SOCKS5", "BD_HTTP")}
        name = path.relative_to(ROOT / "examples")
        report.check(f"{name} is valid", lambda: subprocess.run(command, env=values | environment).returncode, NOERROR)
        if "PANEL_ORIGIN" in values:
            with tempfile.TemporaryDirectory() as folder:
                copy = Path(folder, "config.toml")
                copy.write_text(path.read_text().replace('"/data/', f'"{folder}/'))
                command = [binary(), "--check", str(copy)]
                panel = {"PANEL_ORIGIN": "https://panel.example.com, https://other.example.com"}
                report.check(f"{name} is valid with a panel", lambda: subprocess.run(command, env=values | environment | panel).returncode, NOERROR)
                panel["PANEL_ORIGIN"] += "/"
                report.check(f"{name} needs an exact address", lambda: subprocess.run(command, env=values | environment | panel, stderr=subprocess.DEVNULL).returncode, 1)
    with Lab() as lab:
        for example in (private_dns, home, family, office, public_server, bangladesh, nextdns, sni_proxy, protocols, renewal, tenant_source, device_report, admin_api, admin_lists, bd_domains):
            name = example.__name__.replace("_", "-")
            example(lab, lambda what, action, expected: report.check(f"{name}: {what}", action, expected))
        report.finish()


if __name__ == "__main__":
    main()
