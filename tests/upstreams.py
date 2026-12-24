#!/usr/bin/env python3
"""Asks public DNS servers with every protocol, to notice when they change or
when our clients don't work with them. Also loads the lists of the examples. If routedns is in the PATH, it gets the
queries that failed as well, which shows whose mistake it is."""

import re
import shutil
import time
import urllib.request

from common import NOERROR, NXDOMAIN, ROOT, Lab, Report, ask_tcp, listener

UPSTREAMS = {
    "Google over UDP": ("udp", "8.8.8.8:53", ""),
    "Google over TCP": ("tcp", "8.8.8.8:53", ""),
    "Google over DoT": ("dot", "dns.google:853", 'bootstrap-address = "8.8.8.8"'),
    "Google over DoH": ("doh", "https://dns.google/dns-query", 'bootstrap-address = "8.8.8.8"'),
    "Google over DoH3": ("doh", "https://dns.google/dns-query", 'transport = "quic"\nbootstrap-address = "8.8.8.8"'),
    "Cloudflare over DoT": ("dot", "one.one.one.one:853", 'bootstrap-address = "1.1.1.1"'),
    "Cloudflare over DoH": ("doh", "https://cloudflare-dns.com/dns-query", ""),
    "Cloudflare over DoH3": ("doh", "https://cloudflare-dns.com/dns-query", 'transport = "quic"'),
    "Cloudflare over DoH3 with GET": ("doh", "https://cloudflare-dns.com/dns-query{?dns}",
                                      'transport = "quic"\ndoh = { method = "GET" }'),
    "Cloudflare over ODoH": ("odoh", None, 'target = "https://odoh.cloudflare-dns.com/dns-query"'),
    "Quad9 over DoT": ("dot", "dns.quad9.net:853", 'bootstrap-address = "9.9.9.9"'),
    "Cloudflare for families": ("dot", "family.cloudflare-dns.com:853", 'bootstrap-address = "1.1.1.3"'),
    "CleanBrowsing for families": ("dot", "family-filter-dns.cleanbrowsing.org:853",
                                   'bootstrap-address = "185.228.168.168"'),
    "AdGuard over DoQ": ("doq", "dns.adguard-dns.com:853", ""),
}


def ask(port, name):
    """The response code, and whether there are records. Tries it three times,
    as this is the internet."""
    for pause in (1, 5, 0):
        try:
            code, answers = ask_tcp(port, name)
            if code in (NOERROR, NXDOMAIN):
                return code, answers != 0
            error = f"response code {code}"
        except OSError as caught:
            error = repr(caught)
        time.sleep(pause)
    return error


def config(base):
    text = ""
    for number, (protocol, address, options) in enumerate(UPSTREAMS.values()):
        text += listener(f"l{number}", "tcp", f"127.0.0.1:{base + number}", resolver=f"r{number}")
        text += f'[resolvers.r{number}]\nprotocol = "{protocol}"\n{options}\n'
        if address:
            text += f'address = "{address}"\n'
    return text


def lists():
    """The addresses of all lists in the examples."""
    texts = [path.read_text() for path in (ROOT / "examples").rglob("*.toml")]
    return sorted({url for text in texts for url in re.findall(r'source = "(https://[^"]+)"', text)})


def rules(url):
    """How many lines a list has that aren't comments."""
    with urllib.request.urlopen(url, timeout=60) as response:
        return sum(line[:1] not in (b"", b"#", b"!") for line in map(bytes.strip, response))


def main():
    report = Report()
    for url in lists():
        report.check(url, lambda: rules(url) > 10, True)
    with Lab() as lab:
        lab.resolver("client", config(5200))
        lab.wait_for(*range(5200, 5200 + len(UPSTREAMS)))
        failed = []
        for number, what in enumerate(UPSTREAMS):
            for name, expected in (("example.com", (NOERROR, True)), ("missing.invalid", (NXDOMAIN, False))):
                before = len(report.failed)
                report.check(f"{what}, {name}", lambda: ask(5200 + number, name), expected)
                if len(report.failed) > before:
                    failed.append((number, what, name))
        if failed and (routedns := shutil.which("routedns")):
            lab.resolver("routedns", config(5300), routedns)
            lab.wait_for(*range(5300, 5300 + len(UPSTREAMS)))
            for number, what, name in failed:
                print(f"      RouteDNS gets {ask(5300 + number, name)} from {what}, {name}")
        report.finish()


if __name__ == "__main__":
    main()
