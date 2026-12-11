# TCG Key Per I/O (kpio)

`kpio=on` makes FEMU answer as a TCG Key Per I/O drive (KPIO SSC 1.00).
The host injects media encryption keys (MEKs) and names one of them in
each I/O command. The feature is off by default. It is not yet
conformant, so do not use it to certify host software.

FEMU encrypts no data. Each logical block keeps the key id of the MEK
that wrote it. A read with another MEK returns other bytes.

## What it models

```
 host (KMIP client, nvme-cli)
   | Security Send / Receive
   |   SECP 01h: Admin SP, KPIO SP (tables, sessions),
   |             Namespace Level 0 (ComID 0002h, with the NSID)
   |   SECP 02h: Clear Single MEK, Clear All MEKs
   |   SECP 03h: KMIP 2.1 Import, Query (ComID 0801h)
   v
 TPer
   |-- Admin SP:  MSID, SID, PSID, Activate, Revert
   `-- KPIO SP:   KeyTagAllocation (Managed, count, allowed KEKs),
                  KEK table, MEK slots per key tag
                        |
                        | key view (copy, published while I/O is stopped)
                        v
 I/O path: Read, Write, Write Zeroes, Compare, Verify
           CDW12 bits 19:16 CETYPE (1h: key tag), CDW13 bits 15:0 KEYTAG
```

- 1 to 4 namespaces, on NoSSD, without metadata or PI.
- MSID and PSID are `FEMU-MSID-` and `FEMU-PSID-` plus the serial.
- `kpio_tags` sets the key tags of the namespace (16 by default).
- MEKs come in as AES-256-XTS pairs, wrapped by a KEK with AES key wrap.
- Namespace Level 0 (Security Receive, Protocol 01h, ComID 0002h) needs
  no session. Each allocated NSID gets the header and descriptor 040Ah,
  with the Managed bit and the key tag count. NSID FFFFFFFFh gets the
  header alone. Other NSIDs give Invalid Field in Command.

## Host flow

1. Open a SID session to the Admin SP and Activate the KPIO SP.
2. Open an Admin1 session to the KPIO SP.
3. Set Managed True in KeyTagAllocation row 1.
4. Set the key tag count and the allowed KEKs of that row.
5. Import a KEK, then MEK pairs wrapped by that KEK (SECP 03h).
6. Send I/O with CETYPE 1h and the key tag of an MEK.

## Command rules

| Namespace | CETYPE | KEYTAG | Result |
| --- | --- | --- | --- |
| not managed | 0h | any | normal command |
| not managed | other | any | Invalid Field, DNR |
| managed | 1h | below the count, with an MEK | command runs with that MEK |
| managed | 1h | no MEK, or not below the count | Invalid Key Tag (25h), DNR |
| managed | 0h, 2h to Fh | any | Invalid Field, DNR |

```
 Read LBA x with key k
   key id of x == 0 --> zeros (deallocated)
   key id of x == k --> stored bytes
   else             --> a stable stream, unlike the stored bytes
```

Write Zeroes keeps the key id of its key tag. With Deallocate, the
blocks get key id 0. Compare moves no data to the host. A Compare with
another key reports a Compare Failure.

## What kpio changes

| Item | Change |
| --- | --- |
| Identify Controller byte 358 | KPIOS set |
| Identify CNS 06h byte 16 | KPIOCAP: KPIOS set |
| Identify Namespace byte 81 | KPIOSNS set; KPIOENS while Managed |
| Identify CNS 08h bytes 15 to 17 | KPIOS byte; MAXKT while Managed |
| ONCS | Copy and Write Uncorrectable off |
| Sanitize | Access Denied (86h, DNR) while the KPIO SP is owned |
| Format NVM | SES 2h refused while Managed; SES 0h and 1h keep the MEKs |

## Resets

| Event | MEK slots | TCG sessions |
| --- | --- | --- |
| NVMe controller reset | kept | kept |
| QMP `system_reset` (TCG hardware reset) | kept | closed |
| TCG programmatic reset | kept | closed |
| `x-opal-power-cycle` (test property) | cleared | closed |
| QEMU restart | lost, with the NoSSD data | lost |

## Linux hosts

Linux sends its own reads with CETYPE 0h. While a namespace is
managed, FEMU refuses them with Invalid Field. A partition rescan by
udev then logs lines such as:

```
nvme0n1: I/O Cmd(0x2) @ LBA 0, 8 blocks, I/O Error (sct 0x0 / sc 0x2) DNR
Buffer I/O error on dev nvme0n1, logical block 0, async page read
```

These lines are expected. To avoid them, set Managed False before the
host closes a block device that it opened for write.

## Refused configurations

FEMU refuses `kpio=on` with each of these:

- `x-opal`, `cxl_ssd` or FDP.
- More than 4 namespaces, or a namespace that is not NoSSD.
- Metadata, PI, `power_loss` or `ns_wp`.
- `ns_mgmt` on the controller itself (a femu-subsys with `ns_mgmt=on`
  works, see [In a femu-subsys](#in-a-femu-subsys)).
- `fused_cw` or `streams`.

FEMU keeps 8 bytes of key id for each block. `mem_limit` counts these
bytes, so a device of 64 GiB with 512 B blocks needs 1 GiB more. Set
`mem_limit` for a large device: Linux can grant the memory at start and
stop QEMU later, when Managed keys zero the whole namespace.

### Key Per I/O and CXL

A controller with `cxl_ssd` shares the backend of a femu-cxl-ssd. FEMU
keeps the plaintext in that backend and a key ID per block on the
namespace.
CXL.mem loads and stores reach the same bytes with no key tag, so they
skip the key checks. FEMU refuses `kpio` with `cxl_ssd` for this reason.

A kpio controller next to a femu-cxl-ssd works when it has no link:

```
 femu (kpio=on, femu_mode=2)      femu (cxl_ssd=ssd) --> femu-cxl-ssd (id=ssd)
 own backend                      the backend of the CXL medium
```

The two backends are separate. A key change, a TCG power cycle, Format
or Sanitize on the kpio controller does not touch the CXL medium. CXL
writes and a CXL Sanitize do not touch the kpio data. FEMU does not
model one package with shared NAND for both.

## More than one namespace

Each namespace has its own KPIO row (KPIO 4.3.5.2): row r serves NSID
r + 1. FEMU allows 1 to 4 namespaces, each NoSSD. With
`namespace_modes`, every entry must be `nossd`.

```
 NSID 1 --> KeyTagAllocation row 0: Managed, NumberOfKeyTags, KEK list
 NSID 2 --> KeyTagAllocation row 1: its own values
 ...
 total key tags = namespaces x kpio_tags; each row up to kpio_tags
```

- Identify, CNS 08h and Namespace Level 0 report each namespace from
  its own row.
- A Managed change removes the data of its own namespace only.
- Format with SES 2h fails if any target namespace is Managed. A
  broadcast Format checks every namespace before it changes one.
- The namespaces may share KEK1. Each row lists its own allowed KEKs.
- `persist_file` does not work with `namespace_modes`.

## In a femu-subsys

A femu-subsys with `ns_mgmt=off` gives each controller namespaces of
its own. Each kpio controller then keeps its own TPer, with its own
MSID, SP tables, KEKs and MEKs.

```
 femu-subsys (ns_mgmt=off)
   controller A: TPer A --> NS 1 of A
   controller B: TPer B --> NS 1 of B
 ownership or a MEK on A does not change B
```

A femu-subsys with `ns_mgmt=on` shares its namespaces among the
controllers. Then one TPer serves all of them. FEMU keeps it with the
shared namespaces, so it stays when the first controller goes. One TPer
per subsystem is a FEMU choice: the TCG documents do not fix it.

```
 femu-subsys (ns_mgmt=on)
   controller A --+
   controller B --+--> one TPer --> NS 1 (row 0), NS 2 (row 1)
   controller C --+    (kept with the shared namespaces)
```

- Every controller of the shared namespaces must have `kpio=on` and
  the same `kpio_tags`.
- A kpio controller sees every namespace from the start. It has no
  Namespace Management or Namespace Attachment (OACS bit 3 is 0).
  Identify Controller NN is the number of shared namespaces. The
  controller sends no Namespace Attribute Notices and has no Changed
  Namespace List log.
- A first controller that fails to realize releases the shared
  namespaces it took.
- A Security Send, Format or Sanitize through one controller stops
  the I/O of all of them first.
- A session that starts through one controller also answers through
  the others.
- `persist_file`, `sanitize_ns` and `namespace_modes` do not work with
  shared namespaces.

## Sanitize

FEMU takes choice b of KPIO 5.9: it supports Sanitize and fails it
while the KPIO SP is owned.

```
 Sanitize (84h) or Sanitize Namespace (8Ch)
   KPIO SP Manufactured --> Access Denied (SCT 2h, SC 86h), DNR
                            every SANACT, Managed True or False
   KPIO SP Inactive     --> runs as on NoSSD
```

KPIO 5.9 names the Sanitize command only. FEMU also refuses Sanitize
Namespace while the SP is owned. An Inactive SP has no key id on any
block, because a Managed change and a Revert remove the data and the
ids. `sanitize_ops` and `sanitize_ns` work with `kpio=on`.

## persist_file

With `persist_file`, a save keeps the state that a Power Cycle keeps
(KPIO 2.2.3.1). A load at device start is a Power Cycle (KPIO 2.2.4).

```
 saved, then loaded                 not saved
 ---------------------------------  ---------------------------------
 committed Admin SP and KPIO SP     MEK slots (each key tag is empty)
 tables: life cycle, PINs,          sessions and open transactions
 TryLimit, policies, Managed,       Tries (C_PIN Persistence False)
 key tag counts, KEK lists, ACEs    Block SID, unread responses
 KEK bytes and KMIP identifiers
 the key id of each block
```

After the load, each lock with Power Cycle in its LockOnReset is
locked. The host injects the same MEK pair again to read its data. A
save during an open transaction keeps the committed tables only.

A file loads only on a `kpio=on` device with the same `serial`,
`kpio_tags` and namespace. A file without Key Per I/O state does not
load on a `kpio=on` device, and the reverse is also true.

The file is an emulator checkpoint, not encrypted media. It holds the
plaintext data, the PINs and the KEKs. The key id of an MEK pair is a
64-bit FNV-1a hash of the two halves: a model id, not a secret. Keep the
file private, as a drive with no locks.

## Example

<!-- femu-example: kpio -->
```
-device femu,femu_mode=2,devsz_mb=1024,kpio=on,kpio_tags=16,serial=kp1
```
