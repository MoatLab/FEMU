<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# FEMU Policy Plugin SDK (`FemuPolicyOps` v1)

Compile out-of-tree FTL, cache, preemption, and custom NVMe vendor-opcode
plugins against the single pure-C11 Tier-1 header
[`femu-plugin.h`](../../inc/femu-plugin.h) without rebuilding QEMU.

## Build the Example Plugin

```bash
make -C hw/femu/tools/femu-plugin-sdk
```

## Load in QEMU or Standalone `femu-model`

```bash
# QEMU
-device femu,devsz_mb=512,femu_mode=1,hot_cold_sep=on,read_cache_mb=8,\
policy_plugin=hw/femu/tools/femu-plugin-sdk/example-policy-plugin.so,\
policy_plugin_arg="mode=cb"

# Standalone libfemu-core
./build/hw/femu/tests/femu-model --mode bbssd --size-mb 64 --bench-ops 50000 \
  --policy-plugin hw/femu/tools/femu-plugin-sdk/example-policy-plugin.so
```

## Scaffold a New Plugin

```bash
python3 hw/femu/tools/femu-plugin-sdk/femu-plugin-init.py \
  --name my_gc_policy --out /tmp/my_gc_policy
make -C /tmp/my_gc_policy
```
