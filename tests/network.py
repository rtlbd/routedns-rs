#!/usr/bin/env python3
"""Tests every protocol over a bad network: lost, late and reordered packets, a
small MTU, and an interruption.

The network is made up of two network namespaces, and this program forwards the
packets between them. Needs root, Linux, and Python 3.12.
"""

import argparse
import fcntl
import heapq
import os
import random
import select
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from common import LONG, NOERROR, Lab, Report, ask_tcp, clients, front_ports, ports, servers

SERVER, CLIENT = "10.99.0.1", "10.99.0.2"
TRIES = 5


def run(*command):
    subprocess.run(command, check=True)


class Link(threading.Thread):
    """Two namespaces with a connection that loses and delays packets."""

    def __init__(self, loss, delay, jitter, mtu):
        super().__init__(daemon=True)
        self.loss, self.delay, self.jitter, self.mtu = loss, delay, jitter, mtu
        self.random = random.Random(1)
        self.interrupted = False
        self.stopped = False
        self.names = {SERVER: f"rdns-server-{os.getpid()}", CLIENT: f"rdns-client-{os.getpid()}"}

    def __enter__(self):
        self.files = [self._end(address, name) for address, name in self.names.items()]
        self.start()
        return self

    def __exit__(self, *_):
        self.stopped = True
        self.join()
        for file in self.files:
            os.close(file)
        for name in self.names.values():
            run("ip", "netns", "del", name)

    def _end(self, address, name):
        run("ip", "netns", "add", name)
        file = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        device = f"rdns{address[-1]}"
        tun, no_header, set_interface = 0x0001, 0x1000, 0x400454CA
        fcntl.ioctl(file, set_interface, struct.pack("16sH22x", device.encode(), tun | no_header))
        run("ip", "link", "set", device, "netns", name)
        inside = ("ip", "-n", name)
        run(*inside, "address", "add", f"{address}/24", "dev", device)
        run(*inside, "link", "set", device, "mtu", str(self.mtu), "up")
        run(*inside, "link", "set", "lo", "up")
        return file

    def run(self):
        waiting = []
        number = 0
        other = dict(zip(self.files, reversed(self.files)))
        while not self.stopped:
            pause = min(0.1, max(0, waiting[0][0] - time.monotonic())) if waiting else 0.1
            for file in select.select(self.files, [], [], pause)[0]:
                packet = os.read(file, 65535)
                if self.interrupted or self.random.random() < self.loss:
                    continue
                number += 1
                late = time.monotonic() + self.delay + self.random.uniform(0, self.jitter)
                heapq.heappush(waiting, (late, number, other[file], packet))
            while waiting and waiting[0][0] <= time.monotonic():
                _, _, file, packet = heapq.heappop(waiting)
                try:
                    os.write(file, packet)
                except BlockingIOError:
                    pass  # It is lost, as in a router with a full queue.

    def enter(self, address):
        """Lets this thread use the network at this end."""
        with open(f"/run/netns/{self.names[address]}") as file:
            os.setns(file.fileno(), os.CLONE_NEWNET)


def ask(port, name):
    """How many tries it takes, or None. Clients of a resolver ask again."""
    for number in range(1, TRIES + 1):
        try:
            code, answers = ask_tcp(port, name)
        except OSError:
            continue
        if (code, answers) == (NOERROR, LONG if name == "long.test" else 1):
            return number
    return None


def scenario(report, title, queries, interruption=False, **options):
    print(f"## {title}")
    with Lab() as lab, Link(**options) as link:
        at, fronts = ports(5000), front_ports(5100)
        inside = {address: ("ip", "netns", "exec", name) for address, name in link.names.items()}
        lab.resolver("server", servers(lab, at, SERVER), prefix=inside[SERVER])
        lab.resolver("client", clients(lab, fronts, at, SERVER), prefix=inside[CLIENT])
        with ThreadPoolExecutor(20, initializer=link.enter, initargs=(CLIENT,)) as pool:
            pool.submit(lab.wait_for, *fronts.values()).result()
            pool.submit(lab.wait_for, at["tcp"], at["dot"], at["doh"], at["odoh"], host=SERVER).result()

            def answers(port, name, count):
                tries = list(pool.map(lambda _: ask(port, name), range(count)))
                first = tries.count(1) * 100 // count
                print(f"      {first} % at the first try")
                return None not in tries and first >= 60

            for protocol, port in fronts.items():
                report.check(f"{protocol}: {queries} short answers", lambda: answers(port, "one.test", queries), True)
                report.check(f"{protocol}: 20 long answers", lambda: answers(port, "long.test", 20), True)
            if not interruption:
                return
            link.interrupted = True
            time.sleep(1)
            # These connections break while queries are waiting.
            lost = [pool.submit(ask_tcp, port, "one.test") for port in fronts.values()]
            time.sleep(4)
            link.interrupted = False
            for future in lost:
                future.exception()

            def recovers(port):
                started = time.monotonic()
                while time.monotonic() < started + 10:
                    if ask(port, "one.test"):
                        return True
                return False

            again = {protocol: pool.submit(recovers, port) for protocol, port in fronts.items()}
            for protocol, future in again.items():
                report.check(f"{protocol}: works again after an interruption", future.result, True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--queries", type=int, default=100, help="for each protocol and network")
    queries = parser.parse_args().queries
    report = Report()
    scenario(report, "mobile network: 2 % lost, 30 to 45 ms late, reordered", queries, interruption=True,
             loss=0.02, delay=0.03, jitter=0.015, mtu=1400)
    scenario(report, "MTU of 1280, as in tunnels", queries, loss=0, delay=0.005, jitter=0, mtu=1280)
    report.finish()


if __name__ == "__main__":
    main()
