## Environment variables

FEMU reads these variables from the environment of the QEMU process. They are
debugging and host-placement aids, not device configuration, so they have no
`-device` property. When QEMU runs under `sudo`, pass them through, for example
`sudo FEMU_EXP_LOG=1 ./run-blackbox.sh` or `sudo -E`.

| Variable | Read by | Effect |
| --- | --- | --- |
| `FEMU_MBE_INTERLEAVE` | memory backend, every mode (`hw/femu/backend/dram.c`) | `on` interleaves the backend memory across NUMA nodes 0 and 1; `0` or `1` binds it to that node. Other values are ignored with a message. Unset leaves the host default policy. |
| `FEMU_FDP_DEBUG` | bbssd FTL (`hw/femu/bbssd/ftl.c`) | Any value, even empty, prints FDP placement and reclaim traces to stderr. |
| `FEMU_EXP_LOG` | bbssd FTL (`hw/femu/bbssd/ftl-exp.c`) | A non-empty value prints `[EXP]` lines to stderr that trace the writes, overwrites, deallocations, garbage collection moves and erases of pages whose data contains `FEMU_SECRET`; without `FEMU_SECRET` nothing is traced. |
| `FEMU_SECRET` | bbssd FTL (`hw/femu/bbssd/ftl-exp.c`) | A non-empty marker string that selects the pages `FEMU_EXP_LOG` traces. |
| `FEMU_DUMP_LPN` | bbssd FTL (`hw/femu/bbssd/ftl-exp.c`) | A logical page number (decimal or 0x hex) whose backend page is hex-dumped to stderr on every read not served from the write buffer, independent of `FEMU_EXP_LOG`. |
| `FEMU_KV_SELFTEST` | KV FTL (`hw/femu/kvssd/kvssd-ftl.c`) | Any value runs the KV FTL self-test once at realize and logs the result. |
| `FEMU_KV_CHECK` | KV FTL (`hw/femu/kvssd/kvssd-ftl.c`) | Any value checks the owner of every NAND page after each value GC and every 64 commands, and stops QEMU on a broken invariant. The qtests set it. It is slow on a large device. |
| `FEMU_DSA_NUMA` | Intel DSA copy engine (`hw/femu/dsa-copy.c`) | Non-zero value restricts `/dev/dsa/wq*` selection to DSA work queues on the poller's local NUMA node when `hiops_dsa=on`. |
| `FEMU_DSA_PCI` | Intel DSA copy engine (`hw/femu/dsa-copy.c`) | Comma-separated list of DSA PCI BDFs (for example `0000:75:01.0,0000:f2:01.0`) bound to `vfio-pci` to use when `/dev/dsa/wq*` SVA is unavailable and `hiops_dsa=on`. |
| `FEMU_DSA_RATIO` | Per-poller copy context (`hw/femu/dsa-copy.c`) | Percentage (`0` to `100`, default `100`) of qualifying BBSSD reads offloaded to Intel DSA when `hiops_dsa=on`; the remainder run on the CPU copy path for hybrid CPU+DSA throughput. |
| `FEMU_PLUGIN_DIR` | policy plugin loader (`hw/femu/femu-plugin-loader.c`) | Optional host directory confining `policy_plugin` shared libraries via `realpath()` so `dlopen()` refuses plugins outside the allowed directory. |
| `XDG_RUNTIME_DIR` | standalone host transport daemon (`hw/femu/tools/femu-transports/femu-hostd.c`) | Default parent directory for the `vfio-user` Unix socket (`$XDG_RUNTIME_DIR/femu-hostd.sock`, falling back to `/tmp/femu-hostd.sock`) when `--socket` is omitted. |
