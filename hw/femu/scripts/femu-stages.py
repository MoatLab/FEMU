#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Convert FEMU's log trace of per-request stage boundaries to CSV."""

import argparse
import csv
import sys

EVENT = "femu_io_stages"
KEYS = "sq cid ns op submit handoff return due post".split()
HEADER = ["device", "sqid", "cid", "nsid", "opcode", "submit_ns",
          "frontend_ns", "worker_ns", "hold_ns", "post_delay_ns",
          "total_ns", "past_due_ns"]


def stages(lines):
    for index, line in enumerate(lines, 1):
        fields = line.split()
        if EVENT not in fields:
            continue
        event = fields[fields.index(EVENT) + 1:]
        if len(event) != 19 or event[1::2] != KEYS:
            raise ValueError(f"line {index}: malformed stage event")
        values = [int(v) for v in event[2::2]]
        start, handoff, back, due, post = values[4:]
        if post < start:
            raise ValueError(f"line {index}: clock moved backwards")
        # An inline or cancelled request may have no worker interval.
        if handoff and back:
            if not start <= handoff <= back <= post:
                raise ValueError(f"line {index}: invalid worker interval")
            front, worker = handoff - start, back - handoff
        else:
            front = worker = None
            back = start
        ready = min(post, max(back, due))
        yield [event[0], *values[:4], start, front, worker, ready - back,
               post - ready, post - start, max(0, post - due)]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=argparse.FileType("r"), nargs="?",
                        default=sys.stdin)
    args = parser.parse_args()
    out = csv.writer(sys.stdout)
    out.writerow(HEADER)
    count = 0
    try:
        for count, row in enumerate(stages(args.log), 1):
            out.writerow(row)
        if not count:
            parser.error("no femu_io_stages events found")
    except ValueError as exc:
        parser.error(str(exc))
