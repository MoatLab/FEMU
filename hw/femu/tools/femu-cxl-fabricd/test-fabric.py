#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise fabric ownership and callback ordering on independent sockets."""

import errno
import os
import socket
import struct
import subprocess
import tempfile
import time
import unittest

MAGIC = 0x43584C46
MESSAGE = struct.Struct("=IIIiQQQ")
CONNECT, ADD, RELEASE, SNOOP, ACK, STATS, QUIT, CALLBACK = range(1, 9)


def send(sock, opcode, host, page=0, length=0, shared=False):
    sock.sendall(MESSAGE.pack(MAGIC, opcode, host, 0, page, length, shared))


def receive(sock):
    # recv() discards the optional memfd. These tests exercise control RPCs.
    data = bytearray()
    while len(data) < MESSAGE.size:
        part = sock.recv(MESSAGE.size - len(data))
        if not part:
            raise EOFError("incomplete fabric reply")
        data.extend(part)
    return MESSAGE.unpack(data)


class FabricTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = directory.name + "/fabric"
        binary = os.environ.get("FEMU_CXL_FABRICD", "./femu-cxl-fabricd")
        self.server = subprocess.Popen([binary, "--socket", self.path],
                                       stdout=subprocess.PIPE)
        self.addCleanup(self.stop)
        self.assertIn(b"listening", self.server.stdout.readline())
        self.a = self.connect(0)
        self.b = self.connect(1)
        self.callback = self.connect(1, CALLBACK)
        self.rpc(self.a, ADD, 0, 0, 2, True)
        self.rpc(self.b, ADD, 1, 0, 2, True)

    def stop(self):
        if self.server.poll() is None:
            self.server.terminate()
        self.server.wait(timeout=5)
        self.server.stdout.close()

    def channel(self):
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.settimeout(8)
        sock.connect(self.path)
        return sock

    def rpc(self, sock, opcode, host, *args, status=0):
        send(sock, opcode, host, *args)
        reply = receive(sock)
        self.assertEqual(reply[:4], (MAGIC, opcode, host, status))
        return reply[4:]

    def connect(self, host, opcode=CONNECT):
        sock = self.channel()
        self.rpc(sock, opcode, host)
        return sock

    def snoop(self, page):
        send(self.a, SNOOP, 0, page)
        self.assertEqual(receive(self.callback)[:5],
                         (MAGIC, SNOOP, 0, 0, page))

    def test_mismatched_reply(self):
        for host, page in [(0, 3), (1, 4)]:
            self.snoop(3)
            send(self.callback, ACK, host, page)
            self.assertEqual(receive(self.a)[3], -errno.EIO)
            self.assertEqual(self.callback.recv(1), b"")
            self.rpc(self.a, SNOOP, 0, 3, status=-errno.EIO)
            self.callback = self.connect(1, CALLBACK)
        self.snoop(3)
        send(self.callback, ACK, 1, 3)
        self.assertEqual(receive(self.a)[3:6], (0, 5, 1))

    def test_release_and_reconnect(self):
        self.rpc(self.channel(), CALLBACK, 1, status=-errno.EINVAL)
        self.snoop(7)
        send(self.b, RELEASE, 1, 0, 2)
        send(self.callback, ACK, 1, 7)
        self.assertEqual(receive(self.a)[3:6], (0, 1, 1))
        self.assertEqual(receive(self.b)[3], 0)
        self.assertEqual(self.rpc(self.a, SNOOP, 0, 7)[:2], (1, 1))
        self.rpc(self.b, ADD, 1, 0, 2, True)
        self.snoop(8)
        self.callback.close()
        self.b.close()
        self.assertEqual(receive(self.a)[3:6], (-errno.EIO, 2, 1))
        deadline = time.monotonic() + 5
        while True:
            peer = self.channel()
            send(peer, CONNECT, 1)
            status = receive(peer)[3]
            if not status:
                break
            peer.close()
            self.assertEqual(status, -errno.EINVAL)
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.callback = self.connect(1, CALLBACK)
        self.rpc(peer, ADD, 1, 0, 2, True)
        self.snoop(9)
        send(self.callback, ACK, 1, 9)
        self.assertEqual(receive(self.a)[3:6], (0, 3, 2))

    def test_shutdown_with_pending_connection(self):
        pending = self.channel()
        self.rpc(pending, STATS, 0)
        self.rpc(self.a, QUIT, 0)
        self.assertEqual(self.server.wait(timeout=5), 0)


if __name__ == "__main__":
    unittest.main()
