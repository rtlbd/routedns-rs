#!/usr/bin/env python3
"""Forwards all connections to one address: relay.py 127.0.0.1:4443 8.8.4.4:443"""

import socket
import sys
import threading


def address(text):
    ip, port = text.rsplit(":", 1)
    return ip, int(port)


def copy(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def main():
    here, there = map(address, sys.argv[1:])
    with socket.create_server(here) as server:
        while True:
            client, _ = server.accept()
            site = socket.create_connection(there, 5)
            for pair in ((client, site), (site, client)):
                threading.Thread(target=copy, args=pair, daemon=True).start()


main()
