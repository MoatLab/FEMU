#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Select FEMU outgoing stream settings before starting QEMU migration."""

import argparse
import json
import math
import sys
from contextlib import ExitStack, closing

from ftk.qmp import QEMUMonitorProtocol, QMPError


def connect(stack, path, timeout):
    monitor = stack.enter_context(closing(QEMUMonitorProtocol(path)))
    monitor.settimeout(timeout)
    monitor.connect()
    return monitor


def target(path):
    return {"path": path} if path else {}


def select(source, path, caps):
    args = target(path)
    if caps is not None:
        args["peer"] = caps
    return source.command("femu-set-migration-peer", **args)


def negotiate(source, destination, devices):
    # Finish discovery before changing any controller. Missing commands
    # on older peers are errors, never implicit permission to use v2.
    plan = []
    for src, dst in devices:
        current = source.command("query-femu-migration", **target(src))
        caps = None
        if destination:
            remote = destination.command("query-femu-migration", **target(dst))
            caps = remote["receive"]
            if not isinstance(caps, dict):
                raise ValueError("invalid destination capabilities")
            # Older QAPI input visitors reject unknown optional fields.
            caps = caps.copy()
            for field in ("temperature-latch", "sanitize-state"):
                if field not in current.get("receive", {}):
                    caps.pop(field, None)
        plan.append((src, current.get("peer"), caps))

    applied = []
    results = []
    try:
        for src, previous, caps in plan:
            info = select(source, src, caps)
            applied.append((src, previous))
            results.append({"source": src, "settings": info})
    except (Exception, KeyboardInterrupt):
        for path, previous in reversed(applied):
            try:
                select(source, path, previous)
            except Exception as err:
                print(f"Rollback failed for {path or 'default controller'}: "
                      f"{err}", file=sys.stderr)
        print("A lost reply can leave source settings uncertain. "
              "Query all source controllers before migration.", file=sys.stderr)
        raise
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="source QMP socket")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--destination", help="destination QMP socket")
    action.add_argument("--clear", action="store_true",
                        help="restore launch settings on the source")
    parser.add_argument("--device", action="append", metavar="SRC[=DST]",
                        help="QOM path or pair of paths, repeat per controller")
    parser.add_argument("--timeout", type=float, default=10,
                        help="socket timeout in seconds (default 10)")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("timeout must be finite and positive")
    if args.source == args.destination:
        parser.error("source and destination sockets must differ")
    devices = []
    for pair in args.device or []:
        src, sep, dst = pair.partition("=")
        if not src or (sep and (not dst or args.clear or "=" in dst)):
            parser.error(
                "expected SRC for --clear or SRC[=DST] for negotiation")
        devices.append((src, dst or src))
    if any(len(set(paths)) != len(paths) for paths in zip(*devices)):
        parser.error("each source and destination path must be unique")

    with ExitStack() as stack:
        source = connect(stack, args.source, args.timeout)
        destination = None
        if not args.clear:
            destination = connect(stack, args.destination, args.timeout)
        result = negotiate(source, destination, devices or [(None, None)])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, QMPError, ValueError, KeyError,
            TypeError, AttributeError) as exc:
        sys.exit(f"FEMU migration negotiation failed: {exc}")
