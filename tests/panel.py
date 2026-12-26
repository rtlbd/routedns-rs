#!/usr/bin/env python3
"""Measures what the panel costs: speed, processor, memory and disk.

The same configuration runs without a panel, with one that nobody looks at, and
with one whose dashboard and live queries are open. They take turns, so that
whatever else the machine does hits all of them. Needs dnsperf, h2load and
openssl in the PATH.
"""

import argparse
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from common import Lab, Report, binary
from load import MODES, config, measure, memory, names

CASES = {"off": 5000, "on": 5100, "watched": 5200}
ORIGIN = "https://panel.example.com"
#: What the dashboard and its frame ask for, and how often, in seconds.
ASKED = {
    "stats?hours=1&top=10": 10, "stats?hours=2&top=1": 60, "system?hours=1": 10,
    "status": 30, "alerts": 30, "upstreams": 30,
}


class Watcher:
    """A browser with the dashboard and the live queries."""

    token = None

    def __init__(self, port, log):
        self.url = f"http://127.0.0.1:{port}/api/v1/"
        code = re.findall(r"[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}", log.read_text())[-1]
        account = {"setup_code": code, "name": "admin", "password": "correct horse battery"}
        with self.request("login/setup", account) as answer:
            self.token = json.load(answer)["token"]
        self.slowest, self.seen, self.failed = 0.0, 0, 0
        self.is_looking = threading.Event()
        for path, seconds in ASKED.items():
            threading.Thread(target=self.poll, args=(path, seconds), daemon=True).start()
        threading.Thread(target=self.live, daemon=True).start()

    def request(self, path, body=None):
        headers = {"origin": ORIGIN, "content-type": "application/json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.url + path, json.dumps(body).encode() if body else None, headers)
        return urllib.request.urlopen(request, timeout=60)

    def poll(self, path, seconds):
        while self.is_looking.wait():
            started = time.monotonic()
            try:
                self.request(path).read()
            except urllib.error.HTTPError as error:
                # Without [alerts], and as long as nothing is measured
                self.failed += error.code not in (404, 503)
            except OSError:
                self.failed += 1
            self.slowest = max(self.slowest, time.monotonic() - started)
            time.sleep(seconds)

    def live(self):
        while self.is_looking.wait():
            try:
                with self.request("queries/live") as stream:
                    for line in stream:
                        self.seen += line.startswith(b"id:")
                        if not self.is_looking.is_set():
                            break
            except OSError:
                # At the end, there is no server.
                self.failed += 1
                time.sleep(1)


def with_panel(lab, base, name):
    # The panel keeps its default number of queries.
    return config(lab, base) + f"""
[panel]
file = "{lab.path}/{name}.db"
origins = ["{ORIGIN}"]
[listeners.admin]
address = "127.0.0.1:{base + 9}"
protocol = "admin"
panel = true
"""


def spent(process):
    """Seconds of the processor, and bytes for the disk, so far."""
    with open(f"/proc/{process.pid}/stat") as stat:
        user, system = stat.read().rsplit(")", 1)[1].split()[11:13]
    with open(f"/proc/{process.pid}/io") as io:
        written = int(re.search(r"^write_bytes: (\d+)", io.read(), re.M)[1])
    return (int(user) + int(system)) / os.sysconf("SC_CLK_TCK"), written


def lost(port):
    """Queries that weren't saved, but only counted."""
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/routedns/vars", timeout=20) as answer:
        return next(value for name, value in json.load(answer).items() if name.endswith("panel.queries.lost"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=3, help="for each protocol, case and round")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--rate", type=int, default=5000, help="queries per second of a usual day")
    parser.add_argument("--ratio", type=float, default=0.8, help="lowest speed compared with no panel")
    parser.add_argument("--modes", nargs="+", default=MODES, choices=MODES)
    args = parser.parse_args()
    report = Report()
    table = ["| | Panel | Queries | Share | Lost | Latency | Processor per query |", "|---|---|--:|--:|--:|--:|--:|"]
    with Lab() as lab:
        names(lab.path)
        servers = {}
        for case, base in CASES.items():
            text = config(lab, base) if case == "off" else with_panel(lab, base, case)
            servers[case] = lab.resolver(case, text, env={"RUST_LOG": "info"})
        lab.wait_for(*(base + 1 for base in CASES.values()), 5109, 5209)
        watcher = Watcher(5209, lab.path / "watched.log")
        results = {(mode, case): [] for mode in args.modes for case in CASES}
        started = time.monotonic()
        for number in range(args.rounds):
            for mode in args.modes:
                # Each one is the first as often as the others.
                order = list(CASES)[number % 3:] + list(CASES)[:number % 3]
                for case in order:
                    (watcher.is_looking.set if case == "watched" else watcher.is_looking.clear)()
                    before = spent(servers[case])[0]
                    speed, missing, latency = measure(lab, mode, CASES[case] + MODES.index(mode), args.seconds)
                    # What is left to be saved belongs to it as well.
                    time.sleep(1.2)
                    each = (spent(servers[case])[0] - before) / (speed * args.seconds)
                    results[mode, case].append((speed, missing, latency, each))
        for mode in args.modes:
            best = {case: max(row[0] for row in results[mode, case]) for case in CASES}
            for case in CASES:
                rows = results[mode, case]
                share, missing = best[case] / best["off"], min(row[1] for row in rows)
                table.append(f"| {mode} | {case} | {best[case]:,.0f}/s | {share:.0%} | {missing:.2%} "
                             f"| {min(row[2] for row in rows) * 1000:.2f} ms | {min(row[3] for row in rows) * 1e6:.1f} µs |")
                if case != "off":
                    report.check(f"{mode}, {case}: speed compared with no panel", lambda: share >= args.ratio, True)
                report.check(f"{mode}, {case}: hardly any query is lost", lambda: missing < 0.001, True)
        table += [f"\nWith {args.rate:,} queries per second:\n", "| Panel | Processor | Latency | Written |", "|---|--:|--:|--:|"]
        for case, base in CASES.items():
            (watcher.is_looking.set if case == "watched" else watcher.is_looking.clear)()
            time.sleep(1.2)
            before, seconds = spent(servers[case]), 4 * args.seconds
            _, missing, latency = measure(lab, "udp", base, seconds, args.rate)
            time.sleep(1.2)
            used, written = (now - old for now, old in zip(spent(servers[case]), before))
            table.append(f"| {case} | {used / seconds:.1%} of a core | {latency * 1000:.2f} ms | {written / seconds / 1e6:.1f} MB/s |")
            report.check(f"{case}: no query is lost on a usual day", lambda: missing, 0)
        table.append("")
        for case, base in CASES.items():
            files = sum(file.stat().st_size for file in lab.path.glob(f"{case}.db*")) / 1e6
            text = f"{case}: {memory(servers[case]):.0f} MB of memory"
            if case != "off":
                sent = sum(row[0] * args.seconds for (_, one), rows in results.items() if one == case for row in rows)
                text += (f", {files:.0f} MB in the file, {spent(servers[case])[1] / sent:.0f} bytes written per query, "
                         f"{lost(base + 9) / sent:.1%} of {sent / 1e6:.1f} million queries only counted")
            table.append(f"- {text}")
        table.append(f"- The browser saw {watcher.seen:,} live queries. Its slowest answer took {watcher.slowest:.2f} s.")
        report.check("the browser sees live queries", lambda: watcher.seen > 0, True)
        table.append(f"- All of it took {time.monotonic() - started:.0f} s.")
        report.check("every request of the browser is answered", lambda: watcher.failed, 0)
    print("\n".join(table))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            file.write(f"## Panel ({os.path.basename(binary())})\n\n" + "\n".join(table) + "\n")
    report.finish()


if __name__ == "__main__":
    main()
