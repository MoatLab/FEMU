# PCIe SR-IOV (PF and VFs)

A `femu` controller can act as a PCIe SR-IOV Physical Function (PF) and expose
up to 64 Virtual Functions (VFs). The PF owns the memory backend, namespaces
and FTL; each VF is an NVMe secondary controller with its own PCIe function,
admin and I/O queues, MSI-X vectors, poller thread(s) and `FEMU-FTL-Thread`,
serialized with the PF on the shared FTL via `sriov_ftl_lock`.

## Requirements

- Machine: `q35` (a PCIe bus such as `pcie.0`, or a `pcie-root-port`). Realize
  refuses `sriov_max_vfs > 0` on a legacy PCI bus (`femu: sriov_max_vfs
  requires a PCIe bus/root port`). When booting a Linux guest, placing the PF
  behind a `pcie-root-port` (`-device pcie-root-port,id=rp1,chassis=1,slot=1`
  with `bus=rp1`) gives ARI-capable root-port enumeration for the VFs.
- Guest: Linux `nvme` driver and `nvme-cli` (`nvme primary-ctrl-caps`,
  `nvme list-secondary`, `nvme virt-mgmt`).

## Launch

On a `q35` machine, attach the PF to a PCIe root port and set
`sriov_max_vfs`:

<!-- femu-untested: SR-IOV requires pcie-root-port and nvme virt-mgmt; covered by sriov-pf-vf-io qtest -->
```
-device pcie-root-port,id=rp1,chassis=1,slot=1
-device femu,id=pf0,bus=rp1,femu_mode=1,devsz_mb=64,sriov_max_vfs=2,sriov_vq_flexible=8,sriov_vi_flexible=4
```

Optional per-VF bandwidth cap in MB/s (`sriov_vf_bw_mbps`):

<!-- femu-untested: SR-IOV requires pcie-root-port and nvme virt-mgmt; covered by sriov-pf-vf-io qtest -->
```
-device pcie-root-port,id=rp1,chassis=1,slot=1
-device femu,id=pf0,bus=rp1,femu_mode=1,devsz_mb=64,sriov_max_vfs=2,sriov_vq_flexible=8,sriov_vi_flexible=4,sriov_vf_bw_mbps=500
```

## Enabling a VF in the guest

From the guest, assign queue (`-r 0`) and interrupt vector (`-r 1`) resources
to secondary controller 1, bring it online (`-a 9`), then enable the VF in
sysfs:

```sh
sudo nvme primary-ctrl-caps /dev/nvme0
sudo nvme list-secondary /dev/nvme0
sudo nvme virt-mgmt /dev/nvme0 -c 1 -r 0 -a 8 -n 3
sudo nvme virt-mgmt /dev/nvme0 -c 1 -r 1 -a 8 -n 2
sudo nvme virt-mgmt /dev/nvme0 -c 1 -a 9
echo 1 | sudo tee /sys/class/nvme/nvme0/device/sriov_numvfs
```

Bringing a secondary controller online requires at least 2 VQ (Admin queue
plus at least one I/O queue) and 1 VI. Because PF and VFs share the same
serial number, model number, firmware revision and subsystem NQN (with CMIC
bits 1/2 and NMIC bit 0 set), Linux NVMe native multipath merges both paths
into one `/dev/nvme0n1` head. To address each controller path separately in a
single guest (for example to compare PF and VF I/O), load `nvme_core` with
`multipath=N`.

## Configuration

Properties: [SR-IOV](../reference/properties.md).

- `sriov_max_vfs`: maximum VFs exposed by the PF (`0` to `64`; `0` disables
  SR-IOV).
- `sriov_vq_flexible`: flexible queue pool shared by the PF and VFs; `0`
  auto-sizes to `sriov_max_vfs * 4` (minimum `sriov_max_vfs * 2`).
- `sriov_vi_flexible`: flexible MSI-X vector pool; `0` auto-sizes to
  `sriov_max_vfs * 2` (minimum `sriov_max_vfs`).
- `sriov_vf_bw_mbps`: optional per-VF bandwidth limit in MB/s (`0` is
  unlimited).

Because QEMU creates VFs with default property values, `femu_sriov_inherit_vf()`
copies the PF's mode, geometry, backend, `mdts`, `poll_mode`, `idle_backoff`,
`adaptive_batch` and `io_numa_node` to each VF. Identity fields (`sn`, `mn`,
`fr`, `subnqn`) and shared namespace pointers are refreshed when the VF is
enabled (`CC.EN=1`).

VFs inherit `io_stages`, `stage_ns`, `io_causes` and `io_causes_detail`.
Each function allocates its own counters and optional dependency ring.
Use `qom-list` on `/machine/unattached` to locate the generated FEMU
devices, then pass the desired device path to `query-femu-stages`.
Resetting one function's counters leaves the other functions intact.

## Primary allocation

Use Virtualization Management action `0x01` with the primary controller
ID. Resource type 0 selects queues and 1 selects interrupts. The requested
count replaces the previous flexible allocation for that type. Zero returns
all flexible resources of that type. The private allocation includes the
admin queue and vector in addition to the configured I/O queue count.

The PF reserves an increase immediately. A PCI function reset applies the
new limits and releases any decrease. Disabling CC.EN alone leaves the
assignment unchanged. Identify CNS 14h reports active primary and secondary
assignments separately. The device provisions queue and MSI-X storage at
realization for the larger flexible pool, subject to the controller limit.
With multiple pollers enabled, the private queue count determines the
number of threads. Flexible queues share those threads round-robin.

## Fixed namespace assignment

By default every VF can access all PF namespaces. To assign one namespace
per VF, add `namespaces=2,sriov_max_vfs=2,sriov_vf_nsids=2:1` to the PF
configuration, specifying each property once. VF 0 sees NSID 2 and VF 1
sees NSID 1. The PF retains both. The list must contain one distinct
decimal ID per VF, in function order. Omitted namespaces remain PF-only.
This option requires fixed namespaces with no subsystem or namespace
management.

Identify lists preserve PF IDs. Reads and writes to other namespaces fail
with Invalid Namespace. Assigned VFs support queue management, Identify,
Get Log Page, Get and Set Features, Abort, asynchronous events and doorbell
buffers. Use the PF for Format, Sanitize and vendor management. VF reset or
removal leaves peer queues running. Recreating a VF restores its assignment
from the PF configuration. Include the same assignment when restarting
QEMU with persistent storage.

## Limits

- The PF owns the backend and FTLs. Namespace assignment provides no
  independent resource or timing guarantees.
- `migratable=on` cannot be combined with `sriov_max_vfs > 0`.

## Related pages

- [Architecture](../concepts/architecture.md)
- [NVMe frontend design](../design/nvme-frontend.md)
- [Live migration](live-migration.md)
