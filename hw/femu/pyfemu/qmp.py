#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared synchronous QMP client for FEMU scripts and tools."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple


class QmpError(Exception):
    """QMP returned an error object for a command."""

    def __init__(self, desc: str, cls: str = "GenericError") -> None:
        super().__init__(desc)
        self.desc = desc
        self.cls = cls


class QmpConnectError(QmpError):
    """Could not connect to or speak QMP with the server."""


class QmpClient:
    """Synchronous QMP client over a Unix or TCP stream socket.

    Performs the QMP greeting and ``qmp_capabilities`` handshake on
    construction, skips asynchronous QMP events, and matches replies by
    command ``id``.
    """

    def __init__(self, sock: socket.socket, timeout: float = 30.0) -> None:
        self.sock = sock
        self.sock.settimeout(timeout)
        self.file = sock.makefile("rwb")
        self.next_id = 0
        greeting = self._read()
        if not isinstance(greeting, dict) or not isinstance(
            greeting.get("QMP"), dict
        ):
            self.close()
            raise QmpConnectError(f"not a QMP server: {greeting!r}")
        self.greeting = greeting
        self.execute("qmp_capabilities")

    @classmethod
    def connect(
        cls,
        address: str,
        timeout: float = 30.0,
        wait_sec: float = 0.0,
    ) -> "QmpClient":
        """Connect to a Unix socket path or ``HOST:PORT`` TCP address."""
        host, sep, port = address.rpartition(":")
        is_tcp = bool(sep and port.isdigit() and not os.path.exists(address))
        deadline = time.monotonic() + max(0.0, wait_sec)

        while True:
            try:
                if is_tcp:
                    sock = socket.create_connection(
                        (host or "localhost", int(port)), timeout
                    )
                else:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    sock.connect(address)
                return cls(sock, timeout)
            except OSError as exc:
                if wait_sec > 0.0 and time.monotonic() < deadline:
                    time.sleep(0.05)
                    continue
                raise QmpConnectError(
                    f"cannot connect to QMP at {address}: {exc}"
                ) from exc

    def _read(self) -> Dict[str, Any]:
        try:
            line = self.file.readline()
        except (OSError, socket.timeout) as exc:
            raise QmpConnectError(f"QMP connection failed: {exc}") from exc
        if not line:
            raise QmpConnectError("QMP connection closed")
        try:
            msg = json.loads(line)
        except ValueError as exc:
            raise QmpConnectError(
                f"QMP sent non-JSON data: {line!r}"
            ) from exc
        if not isinstance(msg, dict):
            raise QmpConnectError(
                f"QMP sent non-object JSON: {msg!r}"
            )
        return msg

    def cmd(
        self,
        execute: str,
        args: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Send a QMP command and return the raw reply dict."""
        self.next_id += 1
        req: Dict[str, Any] = {"execute": execute, "id": self.next_id}
        if args:
            req["arguments"] = args
        try:
            self.file.write(json.dumps(req).encode("utf-8") + b"\n")
            self.file.flush()
        except OSError as exc:
            raise QmpConnectError(f"QMP send failed: {exc}") from exc
        while True:
            reply = self._read()
            if "event" in reply or reply.get("id") != self.next_id:
                continue
            return reply

    def execute(
        self,
        cmd: str,
        args: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """Send a QMP command and return ``reply['return']`` or raise."""
        reply = self.cmd(cmd, args)
        if "error" in reply:
            err = reply["error"] if isinstance(reply["error"], dict) else {}
            raise QmpError(err.get("desc", "?"), err.get("class", "?"))
        return reply.get("return")

    def close(self) -> None:
        try:
            self.file.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "QmpClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def find_femu_devices(qmp: QmpClient) -> List[str]:
    """Return QOM paths of all realized ``femu`` devices."""
    paths: List[str] = []
    for parent in ("/machine/peripheral", "/machine/peripheral-anon"):
        try:
            children = qmp.execute("qom-list", {"path": parent})
        except QmpError:
            continue
        for child in children:
            if child.get("type") == "child<femu>":
                paths.append(f"{parent}/{child['name']}")
    return paths


def run_qmp_stdio(
    argv: List[str],
    commands: List[Dict[str, Any]],
    timeout: float = 60.0,
    preexec_fn: Optional[Callable[[], None]] = None,
) -> Tuple[int, List[Dict[str, Any]], str]:
    """Run a QEMU process with ``-qmp stdio`` and send a batch of commands.

    Automatically wraps ``commands`` with ``qmp_capabilities`` and ``quit``.
    Returns ``(returncode, command_replies, stderr)`` where ``command_replies``
    contains only the replies corresponding to ``commands`` (excluding
    ``qmp_capabilities`` and ``quit``).
    """
    seq = [{"execute": "qmp_capabilities"}] + list(commands) + [
        {"execute": "quit"}
    ]
    payload = "".join(json.dumps(c) + "\n" for c in seq)
    proc = subprocess.run(
        argv,
        input=payload,
        capture_output=True,
        text=True,
        timeout=timeout,
        preexec_fn=preexec_fn,
        check=False,
    )
    replies: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and ("return" in msg or "error" in msg):
            replies.append(msg)
    cmd_replies = replies[1 : 1 + len(commands)]
    return proc.returncode, cmd_replies, proc.stderr


def _self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="pyfemu-qmp-") as tmp:
        sock_path = os.path.join(tmp, "qmp.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)

        def serve() -> None:
            conn, _ = srv.accept()
            fp = conn.makefile("rwb")
            fp.write(b'{"QMP": {"version": {"qemu": {"major": 11}}}}\n')
            fp.flush()
            while True:
                raw = fp.readline()
                if not raw:
                    break
                msg = json.loads(raw)
                cmd = msg["execute"]
                cid = msg.get("id")
                if cmd == "qmp_capabilities":
                    resp: Dict[str, Any] = {"return": {}, "id": cid}
                elif cmd == "query-femu":
                    # Inject an async event first to verify skipping.
                    fp.write(b'{"event": "RESET"}\n')
                    resp = {"return": {"mode": "bbssd"}, "id": cid}
                else:
                    resp = {
                        "error": {"class": "CommandNotFound", "desc": cmd},
                        "id": cid,
                    }
                fp.write(json.dumps(resp).encode("utf-8") + b"\n")
                fp.flush()
            fp.close()
            conn.close()
            srv.close()

        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            with QmpClient.connect(sock_path, timeout=5.0) as client:
                res = client.execute("query-femu")
                assert res == {"mode": "bbssd"}, res
                try:
                    client.execute("no-such-cmd")
                    raise AssertionError("expected QmpError")
                except QmpError as err:
                    assert err.cls == "CommandNotFound", err.cls
        finally:
            th.join(timeout=5.0)

    print("pyfemu.qmp: self-test ok")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(_self_test())
    print("Usage: python3 hw/femu/pyfemu/qmp.py --self-test", file=sys.stderr)
    sys.exit(2)
