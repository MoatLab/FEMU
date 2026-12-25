#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Scaffold an out-of-tree FemuPolicyOps v1 plugin project in one command."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


PLUGIN_C_TMPL = """/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "femu-plugin.h"

typedef struct MyPluginCtx {
    uint64_t calls;
} MyPluginCtx;

static void *plugin_init(const FemuPluginDeviceInfo *info, char *err_buf,
                         size_t err_len)
{
    (void)info;
    (void)err_buf;
    (void)err_len;
    return calloc(1, sizeof(MyPluginCtx));
}

static void plugin_exit(void *ctx)
{
    free(ctx);
}

static int plugin_select_victim(void *opaque, const FemuVictimCand *cands,
                                size_t ncands, uint64_t now_ns, bool force)
{
    MyPluginCtx *ctx = opaque;
    int best = -1;

    (void)now_ns;
    (void)force;
    for (size_t i = 0; i < ncands; i++) {
        if (best < 0 || cands[i].vpc < cands[best].vpc) {
            best = (int)i;
        }
    }
    if (ctx && best >= 0) {
        ctx->calls++;
    }
    return best;
}

static const FemuPluginDesc plugin_desc = {
    .abi_version = FEMU_PLUGIN_ABI_VERSION,
    .name = "__NAME__",
    .version = "0.1.0",
    .init = plugin_init,
    .exit = plugin_exit,
    .select_victim = plugin_select_victim,
};

const FemuPluginDesc *femu_plugin_init(void)
{
    return &plugin_desc;
}
"""

MAKEFILE_TMPL = """# SPDX-License-Identifier: GPL-2.0-or-later
CC ?= cc
FEMU_INC ?= __INC__
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=gnu11 -fPIC -I$(FEMU_INC)

all: __NAME__.so

__NAME__.so: __NAME__.c $(FEMU_INC)/femu-plugin.h
\t$(CC) $(CFLAGS) -shared -o $@ __NAME__.c

clean:
\trm -f __NAME__.so

.PHONY: all clean
"""


def scaffold(name: str, out_dir: Path, inc_dir: Path) -> None:
    if not re.match(r"^[a-zA-Z0-9_-]{1,48}$", name):
        raise ValueError(f"invalid plugin name '{name}'")
    out_dir.mkdir(parents=True, exist_ok=True)
    c_src = PLUGIN_C_TMPL.replace("__NAME__", name)
    mk_src = MAKEFILE_TMPL.replace("__NAME__", name).replace(
        "__INC__", str(inc_dir.resolve())
    )
    (out_dir / f"{name}.c").write_text(c_src, encoding="utf-8")
    (out_dir / "Makefile").write_text(mk_src, encoding="utf-8")


def run_self_test() -> int:
    inc_dir = Path(__file__).resolve().parents[2] / "inc"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "demo_plug"
        scaffold("demo_plug", out, inc_dir)
        res = subprocess.run(
            ["make", "-C", str(out)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            print(res.stdout, res.stderr, file=sys.stderr)
            return 1
        so_path = out / "demo_plug.so"
        if not so_path.is_file() or so_path.stat().st_size == 0:
            print("self-test: missing compiled .so", file=sys.stderr)
            return 1
    print("femu-plugin-init: self-test ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--name", help="plugin name (alphanumeric, -, _)")
    ap.add_argument("--out", help="destination directory")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.name or not args.out:
        ap.error("--name and --out are required")
    inc_dir = Path(__file__).resolve().parents[2] / "inc"
    scaffold(args.name, Path(args.out), inc_dir)
    print(f"scaffolded plugin '{args.name}' in {os.path.abspath(args.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
