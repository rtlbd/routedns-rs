#!/usr/bin/env python3
"""Tests every protocol with programs of others, as our own client and server
could have the same mistake.

Needs kdig, curl, openssl, and in the PATH: dnsproxy (AdGuard) and routedns.
"""

import base64
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

from common import LONG, NOERROR, NXDOMAIN, Lab, Report, ask_tcp, ask_udp, binary, clients, front_ports, make_query
from common import parse, ports, servers, tool

NAMES = [("one.test", (NOERROR, 1)), ("missing.test", (NXDOMAIN, 0)), ("long.test", (NOERROR, LONG))]


def kdig(lab, port, name, *options):
    command = [tool("kdig"), "@127.0.0.1", "-p", str(port), name, "A", "+timeout=5", "+retry=0", *options]
    if options and not {"+tcp", "+notcp"} & set(options):
        command += [f"+tls-ca={lab.ca}", "+tls-hostname=localhost"]
    output = subprocess.run(command, capture_output=True, text=True, timeout=20).stdout
    status = re.search(r"HEADER.* status: (\w+)", output)
    if not status:
        return output[-300:]
    code = {"NOERROR": NOERROR, "NXDOMAIN": NXDOMAIN}.get(status[1], status[1])
    return code, int(re.search(r"ANSWER: (\d+)", output)[1])


def curl(lab, port, name, *options, get=False):
    query = make_query(name)
    url = f"https://localhost:{port}/dns-query"
    command = [tool("curl"), "-sS", "--max-time", "10", "--cacert", lab.ca, "--resolve", f"localhost:{port}:127.0.0.1"]
    command += ["-H", "accept: application/dns-message", "-w", "%{stderr}%{http_code} %{content_type}", *options]
    if get:
        url += "?dns=" + base64.urlsafe_b64encode(query).rstrip(b"=").decode()
    else:
        command += ["-H", "content-type: application/dns-message", "--data-binary", "@-"]
    result = subprocess.run([*command, url], input=b"" if get else query, capture_output=True, timeout=20)
    if result.stderr != b"200 application/dns-message":
        return result.stderr
    return parse(result.stdout)


def main():
    report = Report()
    with Lab() as lab:
        ours, theirs = ports(6000), ports(6010)
        lab.resolver("ours", servers(lab, ours))
        lab.resolver("routedns", servers(lab, theirs), tool("routedns"))
        lab.wait_for(*(at[name] for at in (ours, theirs) for name in ("tcp", "dot", "doh", "odoh")))

        print("## kdig -> routedns-rs")
        for name, expected in NAMES:
            if name != "long.test":
                report.check(f"UDP {name}", lambda: kdig(lab, ours["udp"], name, "+notcp"), expected)
            for what, port, *options in (
                ("TCP", "tcp", "+tcp"),
                ("DoT", "dot", "+tls"),
                ("DoH POST", "doh", "+https=/dns-query"),
                ("DoH GET", "doh", "+https=/dns-query", "+https-get"),
                ("DoQ", "doq", "+quic"),
            ):
                report.check(f"{what} {name}", lambda: kdig(lab, ours[port], name, *options), expected)

        print("## curl -> routedns-rs")
        for name, expected in NAMES:
            for version in ("--http1.1", "--http2"):
                for get in (False, True):
                    what = f"DoH {version} {'GET' if get else 'POST'} {name}"
                    report.check(what, lambda: curl(lab, ours["doh"], name, version, get=get), expected)

        print("## dnsproxy -> routedns-rs")
        schemes = {"udp": "udp", "tcp": "tcp", "dot": "tls", "doh": "https", "doh3": "h3", "doq": "quic"}
        for number, (protocol, scheme) in enumerate(schemes.items()):
            port, path = 6020 + number, "/dns-query" if protocol.startswith("doh") else ""
            upstream = f"{scheme}://127.0.0.1:{ours[protocol]}{path}"
            lab.start(f"dnsproxy-{protocol}", tool("dnsproxy"), "-l", "127.0.0.1", "-p", str(port), "-u", upstream,
                      env={"SSL_CERT_FILE": lab.ca})
            lab.wait_for(port)
            for name, expected in NAMES:
                report.check(f"{protocol} {name}", lambda: ask_tcp(port, name), expected)

        print("## routedns-rs -> dnsproxy")
        at = {"dot": 6031, "doh": 6032, "doh3": 6032, "doq": 6033}
        lab.start("dnsproxy", tool("dnsproxy"), "-l", "127.0.0.1", "-p", "6030", "-u", f"tcp://127.0.0.1:{ours['tcp']}",
                  f"--tls-port={at['dot']}", f"--https-port={at['doh']}", f"--quic-port={at['doq']}", "--http3",
                  f"--tls-crt={lab.path}/cert.pem", f"--tls-key={lab.path}/key.pem")
        lab.wait_for(at["dot"], at["doh"])
        fronts = front_ports(6040)
        lab.resolver("ours-dnsproxy", clients(lab, fronts, at))
        lab.wait_for(*(fronts[name] for name in at))
        for protocol in at:
            for name, expected in NAMES:
                report.check(f"{protocol} {name}", lambda: ask_tcp(fronts[protocol], name), expected)

        directions = [
            ("RouteDNS -> routedns-rs", tool("routedns"), ours, front_ports(6050)),
            ("routedns-rs -> RouteDNS", binary(), theirs, front_ports(6060)),
            ("routedns-rs -> routedns-rs", binary(), ours, front_ports(6070)),
        ]
        for title, program, server, fronts in directions:
            print(f"## {title}")
            lab.resolver(title.replace(" ", ""), clients(lab, fronts, server), program)
            lab.wait_for(*fronts.values())
            for protocol, port in fronts.items():
                for name, expected in NAMES:
                    # RouteDNS doesn't ask again over TCP, and only allows for
                    # short answers over DTLS.
                    if name == "long.test" and program != binary() and protocol in ("udp", "dtls"):
                        continue
                    report.check(f"{protocol} {name}", lambda: ask_tcp(port, name), expected)
                with ThreadPoolExecutor(20) as pool:
                    many = lambda: set(pool.map(lambda _: ask_tcp(port, "one.test"), range(40)))  # noqa: E731
                    report.check(f"{protocol} 40 at the same time", many, {(NOERROR, 1)})

        print("## limits of UDP")
        report.check("long answers are truncated", lambda: ask_udp(ours["udp"], "long.test"), (NOERROR, None))
        report.finish()


if __name__ == "__main__":
    main()
