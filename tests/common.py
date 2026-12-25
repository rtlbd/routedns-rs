"""What the tests with real programs share: certificates, processes, queries."""

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOERROR, SERVFAIL, NXDOMAIN = 0, 2, 3
A = 1
#: Records of "long.test", more than fit into a UDP packet.
LONG = 100
SEED = "000102030405060708090a0b0c0d0e0f"


def binary():
    """The resolver to test: ROUTEDNS_RS, or else the debug build."""
    return os.path.abspath(os.environ.get("ROUTEDNS_RS", ROOT / "target/debug/routedns-rs"))


def tool(name):
    path = shutil.which(name)
    if not path:
        sys.exit(f"{name} is missing")
    return path


class Lab:
    """A temporary directory with certificates, and programs that are stopped
    at the end. Their output is only shown after a failure."""

    def __enter__(self):
        self.path = Path(tempfile.mkdtemp(prefix="routedns-rs-"))
        self.processes = {}
        self.make_certificates()
        return self

    def __exit__(self, kind, *_):
        for process in self.processes.values():
            process.terminate()
        for process in self.processes.values():
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
        if kind:
            for log in sorted(self.path.glob("*.log")):
                print(f"--- {log.name}", *log.read_text(errors="replace").splitlines()[-40:], sep="\n")
        shutil.rmtree(self.path)

    def make_certificates(self):
        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        names = "DNS:localhost,DNS:dns.test,DNS:*.dns.test,IP:127.0.0.1,IP:10.99.0.1"
        (self.path / "ext").write_text(f"subjectAltName={names}\nbasicConstraints=CA:FALSE\n")
        for command in (
            ["req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test",
             "-addext", "keyUsage=critical,keyCertSign"],
            ["req", *key, "-keyout", "key.pem", "-out", "csr", "-subj", "/CN=dns.test"],
            ["x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
             "-days", "2", "-extfile", "ext", "-out", "cert.pem"],
        ):
            subprocess.run(["openssl", *command], cwd=self.path, check=True, capture_output=True)

    @property
    def tls(self):
        return f'server-crt = "{self.path}/cert.pem"\nserver-key = "{self.path}/key.pem"\n'

    @property
    def ca(self):
        return f"{self.path}/ca.pem"

    def start(self, name, *command, env=None):
        with open(self.path / f"{name}.log", "a") as log:
            self.processes[name] = subprocess.Popen(
                command, cwd=self.path, stdout=log, stderr=subprocess.STDOUT, env={**os.environ, **(env or {})}
            )
        return self.processes[name]

    def resolver(self, name, config, program=None, prefix=(), env=None):
        """Starts routedns-rs, or RouteDNS, whose configuration is the same."""
        path = self.path / f"{name}.toml"
        path.write_text(config)
        return self.start(name, *prefix, program or binary(), str(path), env=env)

    def wait_for(self, *ports, host="127.0.0.1"):
        """Until something listens on these TCP ports."""
        deadline = time.monotonic() + 20
        for port in ports:
            while True:
                try:
                    socket.create_connection((host, port), 1).close()
                    break
                except OSError:
                    for name, process in self.processes.items():
                        if process.poll() is not None:
                            raise RuntimeError(f"{name} has stopped") from None
                    if time.monotonic() > deadline:
                        raise RuntimeError(f"nothing listens on port {port}") from None
                    time.sleep(0.05)


def listener(name, protocol, address, extra="", resolver="router"):
    return f'[listeners.{name}]\nprotocol = "{protocol}"\naddress = "{address}"\nresolver = "{resolver}"\n{extra}\n'


def fixed_answers():
    """The groups behind the servers of the tests."""
    many = ", ".join(f'"IN A 10.1.0.{i + 1}"' for i in range(LONG))
    return f"""
[routers.router]
routes = [
  {{ name = '^long\\.', resolver = "long" }},
  {{ name = '^missing\\.', resolver = "missing" }},
  {{ resolver = "one" }},
]
[groups.one]
type = "static-responder"
answer = ["IN A 192.0.2.1"]
[groups.long]
type = "static-responder"
answer = [{many}]
[groups.missing]
type = "static-responder"
rcode = 3
"""


def ports(base):
    names = ["udp", "tcp", "dot", "doh", "doh3", "doq", "dtls", "odoh"]
    # UDP and TCP share a port, since long answers over UDP are asked for again.
    return {name: base + max(number, 1) for number, name in enumerate(names)}


def front_ports(base):
    """One TCP port for each protocol of the other side."""
    return {name: base + number for number, name in enumerate(ports(0))}


def servers(lab, at, host="127.0.0.1"):
    """A listener for each protocol."""
    config = fixed_answers()
    for name, port in at.items():
        protocol = "doh" if name == "doh3" else name
        extra = "" if name in ("udp", "tcp") else lab.tls
        if name == "doh3":
            extra += 'transport = "quic"\n'
        if name == "odoh":
            extra += f'key-seed = "{SEED}"\n'
        config += listener(name, protocol, f"{host}:{port}", extra)
    return config


def clients(lab, at, servers_at, host="127.0.0.1"):
    """A TCP listener for each protocol, which is used to ask the servers."""
    config = ""
    for name, server in servers_at.items():
        protocol = "doh" if name == "doh3" else name
        config += listener(name, "tcp", f"127.0.0.1:{at[name]}", resolver=f"to-{name}")
        config += f'[resolvers.to-{name}]\nprotocol = "{protocol}"\n'
        if name == "odoh":
            config += f'target = "https://{host}:{server}/dns-query"\n'
        elif protocol == "doh":
            config += f'address = "https://localhost:{server}/dns-query"\n'
        elif name in ("udp", "tcp"):
            # RouteDNS ignores bootstrap-address here.
            config += f'address = "{host}:{server}"\n'
        else:
            config += f'address = "localhost:{server}"\n'
        if name == "doh3":
            config += 'transport = "quic"\n'
        if name not in ("udp", "tcp"):
            config += f'ca = "{lab.ca}"\n'
        if name not in ("udp", "tcp", "odoh"):
            config += f'bootstrap-address = "{host}"\n'
    return config


def make_query(name, number=7, payload=1232, kind=A):
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!2H", kind, 1)
    opt = b"\0" + struct.pack("!2HIH", 41, payload, 0, 0)
    return struct.pack("!6H", number, 0x0100, 1, 0, 0, 1) + question + opt


def parse(response, number=7):
    """The response code and the number of records, or None if it's cut."""
    got, flags, _, answers = struct.unpack("!4H", response[:8])
    assert got == number, "answer to another query"
    return (flags & 15, None if flags & 0x200 else answers)


def ask_tcp(port, name, host="127.0.0.1", timeout=10, kind=A):
    with socket.create_connection((host, port), timeout) as stream:
        query = make_query(name, kind=kind)
        stream.sendall(struct.pack("!H", len(query)) + query)
        file = stream.makefile("rb")
        return parse(file.read(struct.unpack("!H", file.read(2))[0]))


def ask_udp(port, name, host="127.0.0.1", timeout=10, kind=A):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.connect((host, port))
        client.send(make_query(name, kind=kind))
        return parse(client.recv(4096))


class Report:
    """Runs all checks, even after a failure."""

    def __init__(self):
        self.failed = []

    def check(self, what, action, expected):
        try:
            actual = action()
        except Exception as error:  # noqa: BLE001 - whatever it is, it's a failure
            actual = f"{type(error).__name__}: {error}"
        if actual == expected:
            print(f"ok    {what}")
        else:
            print(f"FAIL  {what}: expected {expected}, got {actual}")
            self.failed.append(what)
        sys.stdout.flush()

    def finish(self):
        if self.failed:
            raise SystemExit(f"{len(self.failed)} failed")
        print("all passed")
