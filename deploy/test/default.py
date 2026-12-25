#!/usr/bin/env python3
"""Tests that a container image works without any options but its ports.

Its upstream servers are fake ones with the real addresses, in networks of
Docker. While this runs, this machine can't reach 1.1.1.1 and 8.8.8.8.

Usage: deploy/test/default.py IMAGE
"""

import io
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = sys.argv[1]
NAME = "routedns-rs-default"
UPSTREAMS = {"cloudflare": ("1.1.1", "192.0.2.1"), "google": ("8.8.8", "192.0.2.8")}
LOCKED = ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges")
ANY = 255


def run(*args, **options):
    return subprocess.run(args, check=True, text=True, capture_output=True, **options).stdout.strip()


def expect(what, actual, expected):
    if actual != expected:
        raise AssertionError(f"{what}: expected {expected}, got {actual}")
    print(f"ok  {what}")


def make_certificates(folder):
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    (folder / "ext").write_text("subjectAltName=DNS:one.one.one.one,DNS:dns.google\nauthorityKeyIdentifier=keyid\n")
    run("openssl", "req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=test",
        "-addext", "keyUsage=critical,keyCertSign", cwd=folder)
    run("openssl", "req", *key, "-keyout", "key.pem", "-out", "csr", "-subj", "/CN=upstream", cwd=folder)
    run("openssl", "x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-days", "2", "-extfile", "ext", "-out", "cert.pem", cwd=folder)
    # The containers run as other users. These keys are only for this test.
    folder.chmod(0o755)
    for path in folder.iterdir():
        path.chmod(0o644)


class Server:
    """The image, with nothing but its ports and the test's own needs."""

    def __init__(self, folder, *options):
        run("docker", "run", "-d", "--name", NAME, "-p", "127.0.0.1::53/udp", "-p", "127.0.0.1::53/tcp",
            "--network", f"{NAME}-cloudflare", "-v", f"{folder}/ca.pem:/ca.pem:ro", "-e", "SSL_CERT_FILE=/ca.pem",
            *options, IMAGE)
        run("docker", "network", "connect", f"{NAME}-google", NAME)
        self.ports = {p: int(run("docker", "port", NAME, f"53/{p}").rsplit(":", 1)[1]) for p in ("udp", "tcp")}
        deadline = time.monotonic() + 30
        while (state := run("docker", "inspect", "-f", "{{.State.Health.Status}}", NAME)) != "healthy":
            if time.monotonic() > deadline:
                raise AssertionError(f"still {state}")
            time.sleep(0.2)

    def __enter__(self):
        return self

    def __exit__(self, error, *_):
        if error:
            print(subprocess.run(["docker", "logs", NAME], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout)
        run("docker", "rm", "-f", NAME)

    def ask(self, protocol, name="www.example.com", kind=1):
        """The response code, whether it is truncated, and the address."""
        question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
        query = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + question + struct.pack("!2H", kind, 1)
        address = ("127.0.0.1", self.ports[protocol])
        try:
            if protocol == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(8)
                    client.connect(address)
                    client.send(query)
                    response = client.recv(4096)
            else:
                with socket.create_connection(address, 8) as client, client.makefile("rb") as stream:
                    client.sendall(struct.pack("!H", len(query)) + query)
                    length = stream.read(2)
                    response = stream.read(*struct.unpack("!H", length))
        except TimeoutError:
            return "nothing"
        _, flags, _, answers = struct.unpack("!4H", response[:8])
        return flags & 15, bool(flags & 0x200), socket.inet_ntoa(response[-4:]) if answers else None


def test(folder):
    cloudflare, google = (answer for _, answer in UPSTREAMS.values())
    with Server(folder) as server:
        for protocol in ("udp", "tcp"):
            expect(f"answers over {protocol}", server.ask(protocol), (0, False, cloudflare))
            expect(f"refuses ANY over {protocol}", server.ask(protocol, kind=ANY), (5, False, None))
        expect("runs as", run("docker", "inspect", "-f", "{{.Config.User}}", NAME), "1000:1000")
        archive = subprocess.run(["docker", "cp", f"{NAME}:/data", "-"], check=True, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            owner = files.next().uid
        expect("can write to /data, and to volumes there", owner, 1000)
        run("docker", "stop", "-t", "2", f"{NAME}-cloudflare")
        expect("uses the other server", server.ask("udp", "second.example.com"), (0, False, google))
        expect("answers from the cache", server.ask("udp"), (0, False, cloudflare))
        # From one address. The limit starts again each minute, maybe now.
        answers = {server.ask("udp") for _ in range(2200)}
        expect("tells busy clients to use TCP", answers, {(0, False, cloudflare), (0, True, None)})
        expect("which works", server.ask("tcp"), (0, False, cloudflare))
        run("docker", "stop", NAME)
        expect("stops cleanly", run("docker", "inspect", "-f", "{{.State.ExitCode}}", NAME), "0")
    run("docker", "start", f"{NAME}-cloudflare")

    with Server(folder, *LOCKED, "-e", "ALLOWED_NET=192.0.2.10, 198.51.100.0/24") as server:
        for protocol in ("udp", "tcp"):
            expect(f"refuses others over {protocol}", server.ask(protocol), (5, False, None))
    # Clients on this machine have the address of the gateway.
    with Server(folder, *LOCKED, "-e", "ALLOWED_NET=192.0.2.10,1.1.1.1/29,8.8.8.1/29") as server:
        expect("answers those who are allowed", server.ask("udp"), (0, False, cloudflare))
    for value in ("", "192.0.2.10,,", "everyone"):
        result = subprocess.run(["docker", "run", "--rm", "-e", f"ALLOWED_NET={value}", IMAGE], capture_output=True)
        expect(f"doesn't start with ALLOWED_NET={value!r}", result.returncode, 1)


def clean():
    names = [NAME, *(f"{NAME}-{name}" for name in UPSTREAMS)]
    subprocess.run(["docker", "rm", "-f", *names], capture_output=True)
    subprocess.run(["docker", "network", "rm", *names[1:]], capture_output=True)


def main():
    clean()
    with tempfile.TemporaryDirectory() as folder:
        make_certificates(Path(folder))
        try:
            for name, (network, answer) in UPSTREAMS.items():
                name = f"{NAME}-{name}"
                run("docker", "network", "create", "--subnet", f"{network}.0/28", "--gateway", f"{network}.2", name)
                config = Path(folder) / f"{name}.toml"
                config.write_text((HERE / "upstream-dot.toml").read_text().replace("${ADDRESS}", answer))
                config.chmod(0o644)
                run("docker", "run", "-d", "--name", name, "--network", name, "--ip", f"{network}.{network[0]}",
                    "-v", f"{config}:/etc/routedns-rs/config.toml:ro", "-v", f"{folder}:/certs:ro", IMAGE)
            test(folder)
            print("all passed")
        except subprocess.CalledProcessError as error:
            print(error.stderr)
            raise
        finally:
            clean()


main()
