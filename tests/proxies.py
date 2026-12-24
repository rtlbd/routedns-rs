#!/usr/bin/env python3
"""Tests the proxies with curl as the client, through to the sites.

Sites need public addresses, so this runs in a network namespace of its own,
where the internet is only this machine. Needs root, Linux, and Python 3.12.
"""

import os
import socket
import ssl
import subprocess
import threading

from common import ROOT, Lab, Report, tool

SITE = "8.8.4.4"
PORTS = (443, 20002)
LOGIN = "rahim:p:ss"
BIG = 20_000_000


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
        report.finish()


if __name__ == "__main__":
    main()
