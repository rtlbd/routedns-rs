#!/usr/bin/env python3
"""Tests the proxies with curl as the client, through to the sites.

Sites need public addresses, so this runs in a network namespace of its own,
where the internet is only this machine. Needs root, Linux, and Python 3.12.
"""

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
        response = file.read(struct.unpack("!H", file.read(2))[0])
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
