#!/usr/bin/env python3
"""Tests examples/two-servers as it is, only with other values in .env.

Both servers have a network and a Docker of their own on this machine, and at the
end WireGuard between them. Needs root, Python 3.12 and wireguard-tools.

Usage: deploy/test/two_servers.py IMAGE
"""

import json
import os
import resource
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EXAMPLE = Path(__file__).resolve().parents[2] / "examples/two-servers"
IMAGE = sys.argv[1]
SERVERS = {"dns": "198.51.100.5", "proxy": "198.51.100.1"}
# The customers' database and the SOCKS5 proxy
WORLD = "198.51.100.30"
PAID, EXPIRED, STRANGER, LATER = (f"198.51.100.{number}" for number in range(21, 25))
KEYS = {"API_KEY": "customers", "ADMIN_KEY": "k$" * 16}
SECRET = "s$" * 16
SITE = "app.bank.bd"
# The DNS server of the example, which is every site as well when it is asked directly
INTERNET = "1.1.1.1"
NOERROR, SERVFAIL, NXDOMAIN = 0, 2, 3


def run(*args, **options):
    options = {"check": True, "text": True, "capture_output": True, **options}
    return subprocess.run([str(arg) for arg in args], **options).stdout.strip()


def expect(what, actual, expected):
    if actual != expected:
        raise AssertionError(f"{what}: expected {expected}, got {actual}")
    print(f"ok  {what}", flush=True)


def make_certificates(folder):
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    run("openssl", "req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test",
        "-addext", "keyUsage=critical,keyCertSign", cwd=folder)
    for name, names in (("server", "DNS:*.dns.test"), ("site", f"DNS:{SITE},DNS:shop.example")):
        (folder / "ext").write_text(f"subjectAltName={names}\nauthorityKeyIdentifier=keyid\n")
        run("openssl", "req", *key, "-keyout", f"{name}.key", "-out", "csr", "-subj", f"/CN={name}", cwd=folder)
        run("openssl", "x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "2", "-extfile", "ext", "-out", f"{name}.pem", cwd=folder)


class Database(BaseHTTPRequestHandler):
    """Lists the customers, and takes the reports about devices."""

    def do_GET(self):
        tenants = [("482913", 1), ("900001", 0)]
        tenants = [{"code": code, "is_active": active, "expires_at": "2099-01-01 00:00:00"} for code, active in tenants]
        is_ours = self.headers["X-API-Key"] == KEYS["API_KEY"]
        self.answer(200 if is_ours else 403, {"success": is_ours, "tenants": tenants})

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.answer(200, {"allowed": True})

    def answer(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *_):
        pass


def in_background(function):
    threading.Thread(target=function, daemon=True).start()


def answer_dns():
    """Every name has the same address."""

    def serve(stream):
        try:
            with stream, stream.makefile("rb") as file:
                while size := file.read(2):
                    query = file.read(struct.unpack("!H", size)[0])
                    end = query.index(b"\0", 12) + 5
                    is_a = query[end - 4 : end - 2] == b"\0\x01"
                    record = b"\xc0\x0c" + struct.pack("!2HIH", 1, 1, 60, 4) + socket.inet_aton(INTERNET)
                    header = query[:2] + struct.pack("!5H", 0x8180, 1, is_a, 0, 0)
                    response = header + query[12:end] + record * is_a
                    stream.sendall(struct.pack("!H", len(response)) + response)
        except (OSError, ValueError, struct.error):
            pass

    server = socket.create_server((INTERNET, 53))
    while True:
        in_background(lambda stream=server.accept()[0]: serve(stream))


def sites(folder):
    """All sites, which send what they were asked for: through a SOCKS5 proxy, and
    directly."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "site.pem", folder / "site.key")

    def site(stream, asked):
        with context.wrap_socket(stream, server_side=True) as tls:
            tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(asked) + asked)

    def socks5(stream):
        read = lambda size: stream.recv(size, socket.MSG_WAITALL)
        read(read(2)[1])
        stream.sendall(b"\x05\x00")
        read(4)
        name = read(read(1)[0]).decode()
        port = struct.unpack("!H", read(2))[0]
        stream.sendall(b"\x05\x00\x00\x01" + bytes(6))
        site(stream, f"{name}:{port}".encode())

    def direct(stream):
        site(stream, f"{stream.getpeername()[0]}, directly".encode())

    def serve(server, answer):
        def one(stream):
            try:
                with stream:
                    answer(stream)
            except (OSError, IndexError, struct.error):
                pass

        while True:
            in_background(lambda stream=server.accept()[0]: one(stream))

    for address, answer in (((WORLD, 1080), socks5), ((INTERNET, 443), direct), ((INTERNET, 20002), direct)):
        in_background(lambda server=socket.create_server(address), answer=answer: serve(server, answer))


class Server:
    """A machine with one of the folders."""

    def __init__(self, folder, name):
        self.name, self.address = name, SERVERS[name]
        self.home = folder / name
        self.docker_folder = folder / f"docker-{name}"
        self.docker_folder.mkdir()
        shutil.copytree(EXAMPLE / name, self.home)
        # The proxy server has no use for a certificate.
        certificate = (("server.pem", "fullchain.pem"), ("server.key", "privkey.pem"))
        for file, copy in certificate if name == "dns" else ():
            shutil.copy(folder / file, self.home / "certs" / copy)
            os.chown(self.home / "certs" / copy, 1000, 1000)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (100000, 100000))
        except (OSError, ValueError):
            # Inside of a container, even root may not have more files.
            most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            print(f"only {most} open files, instead of those in docker-compose.yml")
            override = {"services": {name: {"ulimits": {"nofile": {"soft": most, "hard": most}}}}}
            (self.home / "docker-compose.override.yml").write_text(json.dumps(override))
        self.socket = f"unix://{folder}/{name}.sock"
        self.log = open(folder / f"docker-{name}.log", "w")
        self.daemon = None

    def here(self, *command, **options):
        return run("nsenter", f"--net=/run/netns/two-{self.name}", *command, **options)

    def start_docker(self):
        # Not "ip netns exec", which hides mounts from the containers.
        self.daemon = subprocess.Popen(
            ["nsenter", f"--net=/run/netns/two-{self.name}", "dockerd", "--host", self.socket,
             "--data-root", self.docker_folder / "data", "--exec-root", self.docker_folder / "run",
             "--pidfile", self.docker_folder / "pid", "--containerd-namespace", f"two-{self.name}",
             "--containerd-plugins-namespace", f"two-{self.name}-plugins"],
            stdout=self.log, stderr=subprocess.STDOUT,
        )
        for _ in range(150):
            if subprocess.run(["docker", "-H", self.socket, "info"], capture_output=True).returncode == 0:
                return
            time.sleep(0.2)
        raise AssertionError("Docker doesn't start")

    def docker(self, *args, **options):
        return run("docker", "-H", self.socket, *args, **options)

    def compose(self, *args, **options):
        return self.docker("compose", "--project-directory", self.home, *args, **options)

    def set(self, **values):
        """Changes .env as someone would do it, who starts with the example."""
        path = self.home / ".env"
        lines = (path if path.exists() else self.home / ".env.example").read_text().splitlines()
        for name, value in values.items():
            found = [i for i, line in enumerate(lines) if line.removeprefix("# ").startswith(f"{name}=")]
            assert len(found) == 1, f"{name} is not in .env.example"
            lines[found[0]] = f"{name}='{value}'"
        path.write_text("\n".join(lines) + "\n")

    def start(self):
        self.compose("up", "-d", "--wait", "--wait-timeout", "90")

    def api(self, method, path, body=None):
        """The command of README.md."""
        data = ("-d", json.dumps(body)) if body else ()
        url = "https://api.dns.test:8443" if self.name == "dns" else "http://127.0.0.1:8443"
        answer = self.here("curl", "-sS", "-X", method, "--noproxy", "*", "--cacert", self.home.parent / "ca.pem",
                           "--resolve", "api.dns.test:8443:127.0.0.1", "-H", f"X-API-Key: {KEYS['ADMIN_KEY']}", *data,
                           f"{url}/api/v1/{path}")
        return json.loads(answer)

    def stop(self):
        tunnel = self.home.parent / f"wg-{self.name}.conf"
        self.here("wg-quick", "down", tunnel, check=False)
        if not self.daemon:
            return
        subprocess.run(["docker", "-H", self.socket, "compose", "--project-directory", self.home, "down", "-v"],
                       capture_output=True)
        subprocess.run(["docker", "-H", self.socket, "rmi", "-f", IMAGE], capture_output=True)
        self.daemon.terminate()
        self.daemon.wait(30)


def dot(folder, client, tenant, name=SITE):
    """The code and the address in the answer for a customer."""
    question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    query = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + question + struct.pack("!2H", 1, 1)
    context = ssl.create_default_context(cafile=folder / "ca.pem")
    plain = socket.create_connection((SERVERS["dns"], 853), 10, (client, 0))
    with context.wrap_socket(plain, server_hostname=f"{tenant}.dns.test") as stream:
        stream.sendall(struct.pack("!H", len(query)) + query)
        file = stream.makefile("rb")
        response = file.read(struct.unpack("!H", file.read(2))[0])
    code, answers = response[3] & 15, struct.unpack("!H", response[6:8])[0]
    # After the question, the name of the first answer is a reference to it.
    record = response[len(query) :]
    return code, socket.inet_ntoa(record[12:16]) if answers else None


def visit(folder, client, name=SITE, port=443):
    """What the site sends, through the proxy server."""
    result = subprocess.run(
        ["curl", "-sS", "-m", "10", "--noproxy", "*", "--cacert", folder / "ca.pem", "--interface", client,
         "--connect-to", f"::{SERVERS['proxy']}:", f"https://{name}:{port}/"], capture_output=True, text=True)
    return result.stdout or "closed"


def port_53():
    """What someone gets who isn't the DNS server."""
    try:
        with socket.create_connection((SERVERS["proxy"], 53), 5) as stream:
            stream.sendall(b"PROXY TCP4 198.51.100.23 198.51.100.1 1 53\r\n")
            return stream.recv(100) or "closed"
    except ConnectionRefusedError:
        return "refused"
    except ConnectionError:
        return "closed"


class Wire:
    """Someone between the servers, who reads what the DNS server and port 53 of the
    proxy server say to each other."""

    def __init__(self):
        self.seen = b""
        # Everything that goes through the port of the proxy server
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.socket.bind(("to-proxy", 0))
        in_background(self.read)

    def read(self):
        while True:
            packet = self.socket.recv(65535)[14:]
            size = (packet[0] & 15) * 4
            if packet[0] >> 4 == 4 and packet[9] == 6 and 53 in struct.unpack("!2H", packet[size : size + 4]):
                self.seen += packet[size:]

    def shows(self, action, text):
        """The result of the action, and whether this could be read meanwhile."""
        self.seen = b""
        result = action()
        time.sleep(0.2)
        assert self.seen, "nothing was sent"
        return result, text in self.seen


def make_networks():
    ip = lambda *args: run("ip", *args)
    ip("netns", "add", "two-world")
    ip("-n", "two-world", "link", "set", "lo", "up")
    ip("-n", "two-world", "link", "add", "sw0", "type", "bridge")
    ip("-n", "two-world", "link", "set", "sw0", "up")
    for address in (WORLD, PAID, EXPIRED, STRANGER, LATER):
        ip("-n", "two-world", "addr", "add", f"{address}/24", "dev", "sw0")
    ip("-n", "two-world", "addr", "add", f"{INTERNET}/32", "dev", "sw0")
    for name, address in SERVERS.items():
        ip("netns", "add", f"two-{name}")
        ip("link", "add", f"to-{name}", "netns", "two-world", "type", "veth", "peer", "name", "eth0", "netns", f"two-{name}")
        ip("-n", "two-world", "link", "set", f"to-{name}", "master", "sw0", "up")
        ip("-n", f"two-{name}", "link", "set", "lo", "up")
        ip("-n", f"two-{name}", "addr", "add", f"{address}/24", "dev", "eth0")
        ip("-n", f"two-{name}", "link", "set", "eth0", "up")
        ip("-n", f"two-{name}", "route", "add", "default", "via", WORLD)


def wireguard(folder, servers, action):
    """With the samples in the example."""
    # Not wg0 for both, since a WireGuard outside of the kernel finds it by name.
    paths = {name: folder / f"wg-{name}.conf" for name in SERVERS}
    if action == "up":
        private = {name: run("wg", "genkey") for name in SERVERS}
        for name, path in paths.items():
            text = (EXAMPLE / f"wireguard/{name}.conf.example").read_text()
            for server in SERVERS:
                for what, value in (("PRIVATE_KEY", private[server]), ("PUBLIC_IP", SERVERS[server]),
                                    ("PUBLIC_KEY", run("wg", "pubkey", input=private[server]))):
                    text = text.replace(f"{server.upper()}_SERVER_{what}", value)
            path.write_text(text)
            path.chmod(0o600)
    for name, path in paths.items():
        servers[name].here("wg-quick", action, path)


def test(folder, dns, proxy):
    servers, wire = {"dns": dns, "proxy": proxy}, Wire()
    proxy.set(ZONE="dns.test", PUBLIC_IP=SERVERS["proxy"], BD_SOCKS5=f"socks5://{WORLD}:1080",
              DNS_SERVER_IP=SERVERS["dns"], DNS_LISTEN_IP=SERVERS["proxy"], LINK_SECRET=SECRET)
    dns.set(ZONE="dns.test", BIND_BASE_URL=f"http://{WORLD}:8000/bind", PROXY_SERVER_IP=SERVERS["proxy"], LINK_SECRET=SECRET)
    for server in servers.values():
        result = subprocess.run(["docker", "compose", "--project-directory", server.home, "config"], capture_output=True, text=True)
        expect(f"{server.name}: says what is missing in .env", "write it to .env" in result.stderr, True)
        server.set(MAP_BASE_URL=f"http://{WORLD}:8000/api", ROUTEDNS_RS_IMAGE=IMAGE, **KEYS)
    for server in (proxy, dns):
        server.start()
        print(f"ok  {server.name}: is healthy", flush=True)

    answer = (NOERROR, SERVERS["proxy"])
    expect("a customer gets the address of the proxy server", wire.shows(lambda: dot(folder, PAID, "482913"), b"482913"), (answer, False))
    expect("not without a subscription", dot(folder, EXPIRED, "900001"), (NXDOMAIN, None))
    passes = [[p["ip"], p["tenant"], p["verdict"]] for p in proxy.api("GET", "passes")["passes"]]
    expect("the pass has the address of the customer", passes, [[PAID, "482913", "ok"]])
    everyone = (PAID, EXPIRED, STRANGER)
    expect("log lets everyone through", [visit(folder, client) for client in everyone], [f"{SITE}:443"] * 3)
    refused = sorted(r["ip"] for r in proxy.api("GET", "passes")["refused"])
    expect("and lists those without a subscription", refused, [EXPIRED, STRANGER])
    expect("enforce", proxy.api("PATCH", "passes", {"mode": "enforce"}), {"mode": "enforce"})
    for port in (443, 20002):
        expected = [f"{SITE}:{port}", "closed", "closed"]
        expect(f"lets only the customer through on port {port}", [visit(folder, c, port=port) for c in everyone], expected)
    expect("port 53 doesn't answer others", port_53(), "closed")

    path = "links/proxy-server"
    expect("the encryption can be switched off", dns.api("PATCH", path, {"encrypted": False})["encrypted"], False)
    expect("then others can read who asks", wire.shows(lambda: dot(folder, PAID, "482913"), b"482913"), (answer, True))
    dns.compose("restart")
    dns.start()
    expect("a restart keeps that", wire.shows(lambda: dot(folder, PAID, "482913"), b"482913"), (answer, True))
    expect("and on again", dns.api("PATCH", path, {"encrypted": True})["encrypted"], True)
    expect("so that nobody can read it", wire.shows(lambda: dot(folder, PAID, "482913"), b"482913"), (answer, False))

    expect("someone without a subscription gets a pass", proxy.api("PUT", f"passes/{STRANGER}", {"note": "monitor"})["ip"], STRANGER)
    expect("as long as it lasts", [visit(folder, STRANGER), proxy.api("DELETE", f"passes/{STRANGER}")["removed"], visit(folder, STRANGER)],
           [f"{SITE}:443", 1, "closed"])
    problems = lambda server, code: [problem["id"] for problem in server.api("GET", f"tenants/{code}/diagnose")["problems"]]
    expect("nothing is wrong with the servers", [server.api("GET", "alerts")["alerts"] for server in (dns, proxy)], [[], []])
    expect("both know what is wrong", [problems(server, code) for server in (dns, proxy) for code in ("482913", "900001", "1")],
           [[], ["switched-off"], ["unknown"]] * 2)

    expect("other sites aren't forwarded", visit(folder, PAID, "shop.example"), "closed")
    for server in (proxy, dns):
        server.api("POST", "bd/names", {"name": "shop.example"})
    expect("a name that was added on both", dot(folder, PAID, "482913", "shop.example"), (NOERROR, SERVERS["proxy"]))
    expect("is forwarded", visit(folder, PAID, "shop.example"), "shop.example:443")

    itself = f"{SERVERS['proxy']}, directly"
    route = proxy.api("POST", "site-routes", {"name": "shop.example", "servers": [f"{WORLD}:1", "direct"]})
    expect("a route from the API shows what works", [server["up"] for server in route["servers"]], [False, None])
    expect("and is used at once", visit(folder, PAID, "shop.example"), itself)
    proxy.compose("restart")
    proxy.start()
    expect("a restart keeps passes, names, routes and the mode",
           [visit(folder, PAID, "shop.example"), visit(folder, STRANGER)], [itself, "closed"])
    expect("DNS works after it", dot(folder, LATER, "482913"), (NOERROR, SERVERS["proxy"]))
    for action, expected in (("suspend", "closed"), ("unsuspend", f"{SITE}:443")):
        proxy.api("POST", f"tenants/482913/{action}")
        expect(action, visit(folder, LATER), expected)

    wireguard(folder, servers, "up")
    proxy.set(DNS_SERVER_IP="10.77.0.1", DNS_LISTEN_IP="10.77.0.2", LINK_SECRET="")
    dns.set(PROXY_SERVER_IP="10.77.0.2", LINK_SECRET="")
    for server in (proxy, dns):
        server.start()
    expect("with WireGuard instead", dot(folder, PAID, "482913"), answer)
    expect("only customers", [visit(folder, client) for client in everyone], [f"{SITE}:443", "closed", "closed"])
    expect("port 53 can't be reached from outside", port_53(), "refused")

    proxy.set(BD_SOCKS5="")
    proxy.start()
    for port in (443, 20002):
        expected = [itself, "closed", "closed"]
        expect(f"without a SOCKS5 or HTTP proxy, port {port}", [visit(folder, c, port=port) for c in everyone], expected)


def clean():
    for name in ("world", *SERVERS):
        subprocess.run(["ip", "netns", "del", f"two-{name}"], capture_output=True)


def main():
    clean()
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        servers = []
        try:
            make_networks()
            make_certificates(folder)
            run("docker", "save", "-o", folder / "image.tar", IMAGE)
            for name in SERVERS:
                servers.append(Server(folder, name))
                servers[-1].start_docker()
                servers[-1].docker("load", "-i", folder / "image.tar")
            with open("/run/netns/two-world") as world:
                os.setns(world.fileno(), os.CLONE_NEWNET)
            in_background(ThreadingHTTPServer((WORLD, 8000), Database).serve_forever)
            in_background(answer_dns)
            sites(folder)
            test(folder, *servers)
            print("all passed")
        except Exception as error:
            print(getattr(error, "stderr", None) or error)
            for server in servers:
                logs = subprocess.run(["docker", "-H", server.socket, "compose", "--project-directory", server.home, "logs", "--tail", "40"],
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
                daemon = (folder / f"docker-{server.name}.log").read_text().splitlines()[-15:]
                print(f"--- {server.name}", logs, *daemon, sep="\n")
            raise
        finally:
            for server in servers:
                server.stop()
            clean()


main()
