#!/usr/bin/env python3
"""Measures the speed and the memory of a release build.

RouteDNS runs with the same configuration on the same machine, so that the
result doesn't depend on how fast the machine is. Needs dnsperf, h2load, openssl,
and routedns in the PATH. (dnsperf 2.14 loses answers over HTTP/2 if several
arrive at once.)
"""

import argparse
import base64
import os
import random
import re
import struct
import subprocess

from common import Lab, Report, binary, listener, tool

MODES = ["udp", "tcp", "dot", "doh"]


def config(lab, base):
    """A cache, a list, a route and fixed answers instead of an upstream."""
    text = ""
    for number, mode in enumerate(MODES):
        extra = lab.tls if mode in ("dot", "doh") else ""
        text += listener(mode, mode, f"127.0.0.1:{base + number}", extra, "cache")
    blocked = ", ".join(f'".ads{number}.test"' for number in range(1000))
    return text + f"""
[groups.cache]
type = "cache"
resolvers = ["block"]
backend = {{ type = "memory", size = 10000 }}
[groups.block]
type = "blocklist-v2"
resolvers = ["router"]
blocklist-format = "domain"
blocklist = [{blocked}]
[routers.router]
routes = [{{ types = ["MX", "TXT"], resolver = "refused" }}, {{ resolver = "one" }}]
[groups.refused]
type = "static-responder"
rcode = 5
[groups.one]
type = "static-responder"
answer = ["IN A 192.0.2.1"]
"""


def names(path):
    """Some names are popular, many are only asked for once."""
    choose = random.Random(1)
    lines = []
    for _ in range(100_000):
        kind = choose.random()
        if kind < 0.1:
            lines.append(f"www.ads{choose.randrange(1000)}.test A")
        elif kind < 0.15:
            lines.append(f"mail{choose.randrange(100)}.test MX")
        else:
            lines.append(f"host{int(choose.paretovariate(0.7)) % 1_000_000}.test A")
    (path / "names").write_text("\n".join(lines) + "\n")
    # The same as HTTPS requests
    types = {"A": 1, "MX": 15}
    with open(path / "urls", "w") as urls:
        for line in lines[:20_000]:
            name, kind = line.split()
            labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            query = struct.pack("!6H", 0, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", types[kind], 1)
            urls.write("https://127.0.0.1/dns-query?dns=" + base64.urlsafe_b64encode(query).rstrip(b"=").decode() + "\n")


def h2load(lab, port, seconds):
    """Queries per second, the part that failed, and the average time."""
    command = [tool("h2load"), "-c", "20", "-m", "10", "-t", "2", "-D", str(seconds), "-i", str(lab.path / "urls"),
               "-H", "accept: application/dns-message", "--connect-to", f"127.0.0.1:{port}"]
    output = subprocess.run(command, capture_output=True, text=True, timeout=seconds + 30).stdout
    done, succeeded = (int(re.search(rf"(\d+) {what}", output)[1]) for what in ("done", "2xx"))
    value, unit = re.search(r"time for request:\s+\S+\s+\S+\s+([\d.]+)(us|ms|s)", output).groups()
    latency = float(value) * {"us": 1e-6, "ms": 1e-3, "s": 1}[unit]
    return succeeded / seconds, max(0.0, 1 - succeeded / max(done, 1)), latency


def measure(lab, mode, port, seconds, rate=None):
    """As fast as possible, or with a rate of queries per second."""
    if mode == "doh":
        return h2load(lab, port, seconds)
    command = [tool("dnsperf"), "-s", "127.0.0.1", "-p", str(port), "-m", mode, "-d", str(lab.path / "names"),
               "-l", str(seconds), "-c", "20", "-T", "2", "-q", "200", *(["-Q", str(rate)] if rate else [])]
    output = subprocess.run(command, capture_output=True, text=True, timeout=seconds + 30).stdout
    number = lambda what: float(re.search(rf"{what}:\s+([\d.]+)", output)[1])  # noqa: E731
    return number("Queries per second"), number("Queries lost") / number("Queries sent"), number(r"Average Latency \(s\)")


def memory(process):
    with open(f"/proc/{process.pid}/status") as status:
        return int(re.search(r"VmRSS:\s+(\d+)", status.read())[1]) / 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=3, help="for each protocol and round")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--ratio", type=float, default=1.0, help="lowest speed compared with RouteDNS")
    args = parser.parse_args()
    report = Report()
    table = ["| | routedns-rs | RouteDNS | Lost | Latency |", "|---|--:|--:|--:|--:|"]
    with Lab() as lab:
        names(lab.path)
        ours = lab.resolver("ours", config(lab, 5000), env={"RUST_LOG": "warn"})
        theirs = lab.resolver("theirs", config(lab, 5010), tool("routedns"))
        lab.wait_for(5001, 5002, 5003, 5011, 5012, 5013)
        results = {mode: [] for mode in MODES}
        used = []
        for _ in range(args.rounds):
            for number, mode in enumerate(MODES):
                mine = measure(lab, mode, 5000 + number, args.seconds)
                results[mode].append((mine, measure(lab, mode, 5010 + number, args.seconds)))
            used.append(memory(ours))
        for mode, rounds in results.items():
            # The best round: others may have been disturbed.
            speed, other = (max(pair[side][0] for pair in rounds) for side in (0, 1))
            lost = min(mine[1] for mine, _ in rounds)
            latency = min(mine[2] for mine, _ in rounds) * 1000
            table.append(f"| {mode} | {speed:,.0f}/s | {other:,.0f}/s | {lost:.2%} | {latency:.2f} ms |")
            report.check(f"{mode}: speed compared with RouteDNS", lambda: speed >= args.ratio * other, True)
            report.check(f"{mode}: hardly any query is lost", lambda: lost < 0.001, True)
        table.append(f"\nMemory after each round: {', '.join(f'{size:.0f}' for size in used)} MB, "
                     f"RouteDNS at the end: {memory(theirs):.0f} MB")
        # The first rounds fill the cache and the pools.
        report.check("memory doesn't keep growing", lambda: used[-1] <= used[1] * 1.15 + 5, True)
    print("\n".join(table))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            file.write(f"## Load ({os.path.basename(binary())})\n\n" + "\n".join(table) + "\n")
    report.finish()


if __name__ == "__main__":
    main()
