#!/usr/bin/env python3
"""Asks public DNS servers with every protocol, to notice when they change or
when our clients don't work with them."""

import time

from common import NOERROR, NXDOMAIN, Lab, Report, ask_tcp, listener

UPSTREAMS = {
    "Google over UDP": ("udp", "8.8.8.8:53", ""),
    "Google over TCP": ("tcp", "8.8.8.8:53", ""),
    "Google over DoT": ("dot", "dns.google:853", 'bootstrap-address = "8.8.8.8"'),
    "Google over DoH": ("doh", "https://dns.google/dns-query", 'bootstrap-address = "8.8.8.8"'),
    "Google over DoH3": ("doh", "https://dns.google/dns-query", 'transport = "quic"\nbootstrap-address = "8.8.8.8"'),
    "Cloudflare over DoT": ("dot", "one.one.one.one:853", 'bootstrap-address = "1.1.1.1"'),
    "Cloudflare over DoH": ("doh", "https://cloudflare-dns.com/dns-query", ""),
    "Cloudflare over DoH3": ("doh", "https://cloudflare-dns.com/dns-query", 'transport = "quic"'),
    "Cloudflare over ODoH": ("odoh", None, 'target = "https://odoh.cloudflare-dns.com/dns-query"'),
    "Quad9 over DoT": ("dot", "dns.quad9.net:853", 'bootstrap-address = "9.9.9.9"'),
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


def main():
    report = Report()
    with Lab() as lab:
        config = ""
        for number, (protocol, address, options) in enumerate(UPSTREAMS.values()):
            config += listener(f"l{number}", "tcp", f"127.0.0.1:{5200 + number}", resolver=f"r{number}")
            config += f'[resolvers.r{number}]\nprotocol = "{protocol}"\n{options}\n'
            if address:
                config += f'address = "{address}"\n'
        lab.resolver("client", config)
        lab.wait_for(*range(5200, 5200 + len(UPSTREAMS)))
        for number, what in enumerate(UPSTREAMS):
            port = 5200 + number
            report.check(what, lambda: ask(port, "example.com"), (NOERROR, True))
            report.check(f"{what}, missing name", lambda: ask(port, "missing.invalid"), (NXDOMAIN, False))
        report.finish()


if __name__ == "__main__":
    main()
