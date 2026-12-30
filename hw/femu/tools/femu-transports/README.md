<!--
SPDX-License-Identifier: GPL-2.0-or-later
-->
# FEMU Multi-Transport Daemons (`femu-hostd` & `femu-nvmf`)

Standalone bare-metal and disaggregated storage transport daemons linking the
exact same Tier-2 `libfemu-core.a` FTL and NAND media engine as QEMU FEMU:

- **`femu-hostd`**: Exposes `libfemu-core.a` over `vfio-user` (Unix socket
  PCIe NVMe server for SPDK/KVM without compiling into QEMU) or Linux 6.0+
  `ublk` (`/dev/ublk-control` userspace block device with zero kernel modules).
- **`femu-nvmf`**: Standard NVMe-oF/TCP 1.1 target supporting Fabrics
  `Connect`/`Property Get`/`Property Set`, `Identify`, FDP `Write`
  (`DTYPE=2`/`DSPEC`), `Read`, `Flush`, `DSM Deallocate`, and JBOF DPU pacing.

Both NVMe targets expose namespace 1. Flush also accepts the broadcast
namespace ID. DSM Deallocate accepts up to 256 little-endian range
descriptors. The engine checks the entire list before modifying data.
Untagged writes use the engine's placement policy. Explicit placement
zero remains distinct from an untagged write.

## Listener configuration and shutdown

The TCP target defaults to loopback on port 4420. For separate hosts on
an isolated lab network, pass a specific local IPv4 address with
`--listen 192.0.2.10` (replace the example address with the lab interface
address). All clients share one writable namespace. The target does not
authenticate initiators or encrypt traffic. Wildcard addresses are refused.
Discovery advertises the bound address and port. With `--port 0`, use the
port printed at startup. Each initiator must use its own host identity.
SIGINT and SIGTERM stop admission and drain connection workers.

Both daemons accept unsigned decimal numeric options and reject overflow.
The TCP DPU model accepts 0 through 32 cores and a 32-bit page cost in
nanoseconds. Zero cores or zero cost disables DPU delay. The subsystem
name must fit in 255 bytes and differ from the discovery subsystem name.

Use a private runtime directory for vfio-user. The server accepts one
connection, creates its socket with owner-only permissions and refuses
an occupied path. After an unclean exit, choose a fresh path or confirm
the previous listener has exited before moving its stale socket aside.
The protocol accepts one file descriptor per message. A partial header or
payload, extra descriptors or truncated control data cause the daemon to
close any received descriptors and end the connection. The self-test
uses a pipe to verify that every copy of the writer closes. It also
exercises queue creation and deletion, shared completion queues and
recovery after a missing completion mapping in both doorbell modes.
Normal disconnect, SIGINT and SIGTERM trigger cleanup. The daemon checks
the socket device and inode before unlinking the path.

The vfio-user controller supports I/O queue depths of 2 through 64.
Delete every submission queue associated with a completion queue before
deleting that completion queue. Creating a queue with an active ID fails
without changing its state. Both rings must have DMA mappings when the
server dispatches a command. After restoring a mapping, a socket client
must ring the submission doorbell again.

Both socket and mapped doorbells reserve one entry in each completion
queue. Advance the completion head after consuming entries, including on
the admin queue. A full completion queue stalls its submission queues
without consuming the waiting commands. Advancing the head resumes them
without another submission doorbell. Head updates beyond the published
entries are ignored. When a shared completion queue was full, the next
scan starts after the submission queue that posted the last entry. This
lets other queues progress even when the client frees one slot at a time.

## Experimental vfio-user mapped doorbells

The default endpoint processes doorbell writes through the socket. For a
polling client that requires a direct mapping, start the daemon with
`--transport vfio-user --mapped-doorbells --socket /run/user/1000/femu/cntrl`.
Use a private directory owned by the daemon user and substitute the actual
runtime directory. SPDK expects the parent directory as its transport address
and appends the final component itself.

The Linux daemon offers one sparse BAR0 area at offset 4096, length 4096.
The shared file has a fixed size. Its first page contains padding. Controller
registers remain socket operations. The socket thread polls shared SQ tails
and CQ heads while the controller is ready, backing off after idle polls.
Partial socket frames allow continued polling. During normal shutdown the
controller reports shutdown in progress until the pending queues drain.
Clients must keep advancing CQ heads to release space. Use a trusted local peer on a little-endian Linux system
with 4 KiB pages. One connection owns the daemon and its DMA mappings.

The endpoint has 16 DMA regions, 16 I/O queue pairs and no interrupt
delivery. It holds one asynchronous event request until reset. It does
not generate asynchronous events. Controller-wide log support covers one
empty error record, basic SMART read and write counters and one read-only
firmware slot. Log offsets and per-namespace logs are unsupported.

### SPDK integration check

Use an SPDK build with the VFIOUSER NVMe initiator linked. From this
directory, run `make femu-hostd`, then
`python3 check-spdk.py "$SPDK_ROOT/build/bin"`. The script launches
a fresh daemon per client in a private temporary directory. It requires
the controller model and active NSID 1 in `spdk_nvme_identify`, then
checks for completed reads from NSID 1 in `spdk_nvme_perf`. Both clients
use `--no-huge` and an explicit transport address and subsystem NQN.
Omitting the NQN can select discovery, which this endpoint does not serve.

## Build & Self-Test

Set `FEMU_GUEST_PACE=1` for the diskless guest test to pass `--pace` to
both daemons. The host admits a ready batch before waiting for deadlines.
Completions within a batch remain ordered, so an earlier command with a
long deadline can delay later commands.

```bash
make -C hw/femu/tools/femu-transports check
```

## Linux client test

Use an empty build directory for the transport kernel. The optional
fragment adds Linux NVMe/TCP and ublk to the functional guest configuration.
On a Linux x86-64 host, install the guest kernel build prerequisites,
static BusyBox with dd direct input support, cpio and GLib development
files. Set `BUSYBOX` to the executable path if the system version lacks
`iflag=direct`. Set QEMU to the local
x86-64 system emulator and OUT to the new directory.

```bash
bash hw/femu/scripts/build-guest-kernel.sh "$OUT" --transports
hw/femu/tools/femu-transports/transport-test.sh "$QEMU" "$OUT/bzImage" "$OUT"
```

The script builds the two daemons and packages them and their runtime
libraries into an initramfs. A diskless VM uses Linux ublk and two
NVMe/TCP I/O queues over guest loopback. Each path must return two
concurrently written 32 KiB random payloads after fsync and cache eviction.
A second Linux TCP client uses a distinct host ID and NQN. The clients
write disjoint ranges and verify each other's data with multipath disabled.
After deleting the second controller, the first reads both original ranges,
reconnects and verifies them again. The guest stops the ublk daemon,
requires both device nodes to disappear and restarts it on the same ID.
It suspends the new daemon, waits for a direct read to appear in the kernel
inflight count and kills the daemon. The read must fail, the block device
must disappear and TCP data must still match. The restarted ublk device has
fresh volatile storage. The host checks all six markers and
retains the console log in the output directory. TCG is the default. Set
`FEMU_GUEST_ACCEL=kvm` to use KVM.

The TCP target allocates a controller ID per admin connection and keeps it
until its I/O queues drain. All controllers access one namespace.
Enable the controller through its admin connection before connecting I/O
queues. Clearing CC.EN or requesting shutdown disconnects that controller's
I/O queues. The admin connection stays available. After re-enabling the
controller, reconnect the I/O queues. Their queue IDs can be reused while
old workers finish disconnecting. Other controllers retain their queues
and the shared namespace contents survive the reset.

The target receives write and discard payloads outside the engine lock.
Once admin disconnect or target shutdown takes that lock, waiting commands
from the affected queues cannot reach the engine. A command already inside
the engine may have completed even if the initiator loses its response.
Losing one admin connection leaves other controllers active. The daemon
accepts up to 64 simultaneous connections including admin and I/O queues.
The socket self-test interrupts a write halfway through its data transfer,
checks continued progress on another queue and compares the original data
byte for byte. It holds engine admission across queue replacement and
admin disconnect, checking that a stale write and a queued discard do
not reach the engine.

## Three-guest recovery test

Run the same launcher with the cluster option to boot a target and two
initiators on a private Ethernet hub backed by local Unix sockets.

```sh
FEMU_GUEST_ACCEL=kvm FEMU_TRANSPORT_CLUSTER=1 \
    bash transport-test.sh "$QEMU" "$KERNEL" "$OUT"
```

Build the guest kernel with the Ethernet options in `transport.config`,
procfs and IPv4 proc reporting. Use a static BusyBox with ip, stty,
sha256sum and direct I/O support in dd. For modular drivers set
`FEMU_TRANSPORT_MODULES` to a directory containing matching uncompressed
`.ko` files with numeric prefixes in dependency order. Each guest loads
these files with insmod. The output directory retains all three consoles.

The initiators check independent ublk devices and share a volatile TCP
namespace. The test detaches each client in turn. Its peer reads both
ranges and writes fresh data before the disconnected client returns. The test stops the target cleanly
three times and kills the target process once. During each outage,
both clients must enter reconnect and block on new direct writes.
Each client writes and reads back a separate local ublk device while
the TCP writer is blocked. Both writers must still be blocked before
the target restarts. Each client then verifies its own data and the other
client's digest after dropping caches. The target starts with fresh
storage each time. By default all three guests run on one physical host.

For a physical cluster, provide two SSH aliases for the initiator hosts
and three existing TAP interfaces in target, first client, second client
order. Connect these TAPs to the same isolated test LAN with addresses
192.0.2.1 through 192.0.2.3 reserved for the guests. Use a shared output
directory and identical absolute paths for QEMU and the kernel. The
remote hosts need noninteractive SSH, sha256sum and GNU timeout.

```sh
FEMU_TRANSPORT_CLIENTS="client-a client-b" \
FEMU_TRANSPORT_TAPS="tap-target tap-a tap-b" \
FEMU_GUEST_ACCEL=kvm FEMU_TRANSPORT_CLUSTER=1 \
    bash transport-test.sh "$QEMU" "$KERNEL" "$OUT"
```

The coordinator compares Linux boot IDs and checks both clients' binary,
kernel and initramfs hashes before launching any VM. The operator verifies
physical machine placement. QEMU never runs network setup scripts. Remote
VMs have a 320 second lifetime limit in case the coordinator disconnects.
This exercise tests target process loss. Host power loss, RDMA and GPU
data paths need separate validation.
