#!/usr/bin/env python3
"""Tests a container image behind a real HAProxy, with fake upstream servers.

Usage: deploy/test/run.py IMAGE
"""

import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CERTS = HERE / "generated"
NOERROR, NXDOMAIN, REFUSED = 0, 3, 5


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs).stdout


def replace(name, text):
    """As the API and the updater of the tenants do it."""
    (CERTS / "new").write_text(text)
    (CERTS / "new").rename(CERTS / name)


def compose(*args):
    return run("docker", "compose", "--project-directory", str(HERE), "-f", str(HERE / "compose.yml"), *args)


def make_certificates():
    shutil.rmtree(CERTS, ignore_errors=True)
    CERTS.mkdir()
    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    (CERTS / "ext").write_text("subjectAltName=DNS:dns.test,DNS:*.dns.test\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\n")
    commands = [
        ["req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test",
         "-addext", "keyUsage=critical,keyCertSign"],
        ["req", *key, "-keyout", "key.pem", "-out", "csr", "-subj", "/CN=dns.test"],
        ["x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-days", "2", "-extfile", "ext", "-out", "cert.pem"],
    ]
    for command in commands:
        run("openssl", *command, cwd=CERTS)
    (CERTS / "haproxy.pem").write_text((CERTS / "cert.pem").read_text() + (CERTS / "key.pem").read_text())
    # The containers run as other users. These keys are only for this test.
    for path in CERTS.iterdir():
        path.chmod(0o644)


def port(service, number):
    number, _, protocol = str(number).partition("/")
    return int(compose("port", "--protocol", protocol or "tcp", service, number).strip().rsplit(":", 1)[1])


def receive(stream, size):
    data = b""
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def make_query(name):
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    return struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + question


def parse(response):
    """The response code and the last byte of the address in the answer."""
    number, flags, _, answers = struct.unpack("!4H", response[:8])
    assert number == 7, response
    return flags & 15, response[-1] if answers else None


def ask_udp(number, name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(10)
        client.connect(("127.0.0.1", port("routedns", f"{number}/udp")))
        client.send(make_query(name))
        return parse(client.recv(4096))


def ask(tenant, name, dot=None, other_device=False):
    """Asks through HAProxy, or directly at the port `dot`."""
    context = ssl.create_default_context(cafile=str(CERTS / "ca.pem"))
    if other_device:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    query = make_query(name)
    with socket.create_connection(("127.0.0.1", dot or DOT), timeout=10) as plain:
        with context.wrap_socket(plain, server_hostname=f"{tenant}.dns.test") as stream:
            stream.sendall(struct.pack("!H", len(query)) + query)
            response = receive(stream, struct.unpack("!H", receive(stream, 2))[0])
    return parse(response)


def expect(what, actual, expected):
    if actual != expected:
        raise AssertionError(f"{what}: expected {expected}, got {actual}")
    print(f"ok  {what}")


def wait_until(what, condition, seconds=40):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out: {what}")
        time.sleep(0.3)
    print(f"ok  {what}")


def inspect(service, template):
    return run("docker", "inspect", "-f", template, compose("ps", "-aq", service).strip()).strip()


def haproxy_sees_both_listeners():
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{STATS}/;csv", timeout=5) as response:
            rows = [line.split(",") for line in response.read().decode().splitlines()]
    except OSError:
        # Docker opens the port before HAProxy does.
        return False
    states = [row[17] for row in rows if row[0].startswith("bk_dot") and row[1] == "routedns"]
    return states == ["UP", "UP"]


def wait_until_ready():
    # Docker picks new ports when a container starts.
    global DOT, STATS, ADMIN
    DOT, STATS, ADMIN = port("haproxy", 853), port("haproxy", 8404), port("routedns", 443)
    wait_until("container is healthy", lambda: inspect("routedns", "{{.State.Health.Status}}") == "healthy")
    wait_until("HAProxy health checks pass", haproxy_sees_both_listeners)


def ask_admin(path, **options):
    context = ssl.create_default_context(cafile=str(CERTS / "ca.pem"))
    context.check_hostname = False
    request = urllib.request.Request(f"https://127.0.0.1:{ADMIN}{path}", **options)
    with urllib.request.urlopen(request, context=context, timeout=5) as response:
        return json.load(response)


def read_metrics():
    return ask_admin("/routedns/vars")


def test():
    wait_until_ready()

    expect("global name over DoT upstream", ask("acme", "www.example.com"), (NOERROR, 1))
    expect("Bangladeshi name", ask("acme", "www.gov.bd"), (NOERROR, 2))
    expect("blocked name", ask("acme", "ads.example"), (NXDOMAIN, None))
    expect("expired tenant, global name", ask("expired", "www.example.com"), (NOERROR, 1))
    expect("expired tenant, Bangladeshi name", ask("expired", "www.gov.bd"), (NXDOMAIN, None))
    expect("without HAProxy, over DoT", ask("any", "www.example.com", port("routedns", 8853)), (NOERROR, 1))
    for number, what in [(5300, "UDP"), (5310, "UDP and DoH"), (5311, "UDP and DoQ")]:
        expect(f"without HAProxy, over {what}", ask_udp(number, "www.example.com"), (NOERROR, 1))

    def ask_sni(tenant, name, **options):
        try:
            return ask(tenant, name, port("routedns", 8854), **options)
        except (ConnectionError, ssl.SSLError):
            return "refused"

    expect("tenant by server name", ask_sni("DIRECT", "www.gov.bd"), (NOERROR, 2))
    expect("expired tenant by server name", ask_sni("old", "www.gov.bd"), (NXDOMAIN, None))
    expect("suspended tenant by server name", ask_sni("bad", "www.example.com"), "refused")
    expect("unknown server name", ask_sni("nobody", "www.example.com"), "refused")
    expect("too many devices", ask_sni("old", "www.example.com", other_device=True), "refused")
    answer = ask_admin("/internal/v1/tenant/old/device-lock/reset", method="POST", headers={"X-Internal-Token": "secret"})
    expect("device lock reset", answer["slots_cleared"], 1)
    expect("device after the reset", ask_sni("old", "www.example.com", other_device=True), (NOERROR, 1))
    expect("the other device after the reset", ask_sni("old", "www.example.com"), "refused")
    ask_admin("/internal/v1/tenant/old/device-lock/reset", method="POST", headers={"X-Internal-Token": "secret"})
    replace("suspended.map", "bad 1\ndirect 1\n")
    wait_until("suspended while it runs", lambda: ask_sni("direct", "www.gov.bd") == "refused", 5)

    idle = [socket.create_connection(("127.0.0.1", port("routedns", 8854))) for _ in range(3)]
    expect("too many connections", ask_sni("old", "www.example.com"), "refused")
    for connection in idle:
        connection.close()
    wait_until("connections were closed", lambda: ask_sni("old", "www.example.com") == (NOERROR, 1), 5)

    # The test connects through the gateway of the network.
    haproxy = inspect("haproxy", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}").split()

    def ban(*addresses):
        replace("bans.json", json.dumps({"version": 1, "bans": [{"ip": a, "expires_at": None} for a in addresses]}))

    ban(haproxy[1])
    wait_until("banned address", lambda: ask_sni("old", "www.example.com") == "refused", 5)
    try:
        answer = ask("expired", "www.example.com")
    except (ConnectionError, ssl.SSLError):
        answer = "refused"
    expect("banned address behind HAProxy", answer, "refused")
    ban()
    wait_until("ban lifted", lambda: ask_sni("old", "www.example.com") == (NOERROR, 1), 5)

    codes = [ask("BUSY", "www.example.com")[0] for _ in range(6)]
    expect("tenant limit", codes, [NOERROR] * 5 + [REFUSED])
    compose("stop", "bd1")
    expect("fail over to the next server", ask("other", "other.gov.bd"), (NOERROR, 2))

    metrics = read_metrics()
    queries = metrics["routedns.tenant.queries"]
    # As often as it took to see the suspension.
    expect("metrics of the tenant by server name", queries.pop("direct", 0) >= 1, True)
    expect("metrics per tenant", queries, {"acme": 3, "busy": 5, "other": 1})
    expect("fail-over metric", metrics["routedns.router.bd-lb.failure"], {"bd1": 1})

    compose("stop", "routedns")
    expect("stops cleanly", inspect("routedns", "{{.State.ExitCode}}"), "0")
    container = compose("ps", "-aq", "routedns").strip()
    # Only standard output, where the log collector finds the events.
    events = [json.loads(line) for line in run("docker", "logs", container).splitlines()]
    direct = [e for e in events if e["tenant"] == "direct"]
    expect("query log of the tenant by server name", {e["protocol"] for e in direct}, {"sni"})
    expect("query log", [e["tenant"] for e in events if e not in direct], ["acme"] * 3 + ["busy"] * 6 + ["other"])
    expect("client address, not that of HAProxy", {e["client_ip"] for e in events}, {haproxy[1]})

    compose("stop", "upstream")
    compose("start", "routedns")
    # It only looks up addresses when it starts.
    compose("restart", "-t", "1", "haproxy")
    wait_until_ready()
    expect("Valkey keeps answers over a restart", ask("acme", "www.example.com"), (NOERROR, 1))
    expect("Valkey hit metric", read_metrics()["routedns.cache.global-cache-valkey.hit"], 1)

    compose("start", "upstream")
    wait_until("upstream is healthy", lambda: inspect("upstream", "{{.State.Health.Status}}") == "healthy")
    compose("pause", "valkey")
    started = time.monotonic()
    expect("answers while Valkey hangs", ask("other", "other.gov.bd"), (NOERROR, 2))
    expect("without a long delay", time.monotonic() - started < 1, True)
    compose("unpause", "valkey")


os.environ["IMAGE"] = sys.argv[1]
make_certificates()
replace("tenants.map", "direct 1\nold 0\nbad 1\n")
replace("suspended.map", "bad 1\n")
try:
    compose("up", "-d")
    test()
    print("all passed")
except BaseException as error:
    print(compose("logs", "--no-color", "--tail", "60"))
    print(getattr(error, "stderr", "") or "")
    raise
finally:
    compose("down", "-v", "--timeout", "3")
    shutil.rmtree(CERTS, ignore_errors=True)
