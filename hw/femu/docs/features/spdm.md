# SPDM over DOE and Security Send/Receive (spdm_port)

`spdm_port=N` connects the controller to an SPDM responder in another
process. FEMU reaches it at TCP port N on the loopback address. The
feature is off by default. `spdm_trans` picks one transport:

```
 spdm_trans   host path                         responder
 -----------  --------------------------------  ---------------------
 doe          PCIe DOE capability, CMA objects  spdm_responder_emu,
              (default)                         SPDM-Utils
 nvme         Security Send/Receive, protocol   SPDM-Utils
              E8h (DSP0286 storage binding)
```

FEMU keeps no SPDM state. The responder holds the certificates, the
measurements, the negotiated algorithms and the session keys. FEMU
moves the data objects, checks their framing, and resets the
responder at the PCI resets.

## What it models

```
 host (Linux CMA driver, spdm-utils)
   | config space: DOE capability, write mailbox, GO
   v
 FEMU controller
   |-- Discovery (answered in FEMU)
   |-- CMA (01h), Secured CMA (02h)
   |     check the size, send, wait for one reply, check it
   v
 loopback TCP (the spdm-socket format of QEMU: NORMAL, PCI_DOE)
   v
 SPDM responder (spdm_responder_emu): keys, certificates, sessions
```

The DOE capability has no interrupt; the host polls the status
register. It goes after the other extended capabilities:

```
 ocp=off:  100h DOE
 ocp=on:   100h AER --> 148h Device Serial Number --> 154h DOE
```

## Security Send and Receive (spdm_trans=nvme)

```
 host: Security Send/Receive, SECP E8h
   v
 FEMU controller
   |-- SECP 00h: protocol list (answered in FEMU)
   |-- SECP 01h to 03h: TCG Opal / Key Per I/O TPer, as before
   |-- SECP E8h: IF_SEND or IF_RECV, 7-byte storage header
   v
 loopback TCP (spdm-socket, transport NVME): ACK, then data
   v
 SPDM responder (SPDM-Utils): keys, certificates, sessions
```

- Identify OACS bit 0 and the Commands Supported and Effects entries
  of 81h and 82h are set, also with no TPer.
- Protocol 00h lists E8h after the TPer protocols: `00 E8`,
  `00 01 02 E8` with x-opal, `00 01 02 03 E8` with kpio.
- SPSP goes to the responder with all 16 bits. FEMU does not check
  NSSF or NSID.
- Realize runs a storage Discovery, then one GET_VERSION on each
  ConnectionID up to the advertised maximum. One deadline covers them
  all.
- The responder ACK status is the command status.
- A Discovery or Pending Info reply longer than AL is cut to AL.
- A Message or Secured Message reply must fit in AL (DSP0286 5.5.2).
  A longer one fails the endpoint.
- An ACK status must be a valid NVMe status: bit 15 clear, and DNR,
  More or CRD only with a nonzero SCT or SC. Another one fails the
  endpoint.
- E8h never goes to the TPer, so a waiting TCG reply stays.
- No DOE capability and no mailboxes; a conventional PCI bus works.

## Resets

```
 event                         DOE mailbox   DOE sessions   E8h sessions
 ----------------------------  ------------  -------------  ------------
 CC.EN 1 to 0                  kept          kept           ended
 FLR (ocp=on), machine reset   cleared       ended          ended
 power cut (simulate-power-loss
   or an events_file power-loss) cleared     ended          ended
 DOE Abort                     cleared       kept           -
 x-opal-power-cycle            kept          kept           kept
```

FEMU ends the sessions with an SPDM 1.0 GET_VERSION. A libspdm
responder resets its context on that request. The guest never sees the
VERSION reply.

- Realize connects and sends one GET_VERSION. Without a valid VERSION
  reply, realize fails.
- A reset sends GET_VERSION only after SPDM traffic since the last one.
  With E8h, it goes only to the ConnectionIDs with traffic.

## Failures

One deadline covers a whole exchange (`x-spdm-timeout-ms`, 1 to 60000
ms, 1000 ms by default). The connect at realize has a deadline of the
same length. These events close the socket:

- no reply by the deadline;
- a reply with another command or transport;
- a reply longer than 4608 bytes, or cut short;
- a reply that is not a whole CMA or Secured CMA data object with at
  least the 4-byte SPDM message header;
- a GET_VERSION at a reset that gets no valid VERSION reply.

After that, each request gets DOE Error. An Abort clears the error,
but the next request fails again. FEMU never reconnects and never
sends a request again. Some requests get DOE Error and stay in FEMU,
and the socket stays open:

- a request longer than 4608 bytes;
- a request with no SPDM message header (2 DWORDs);
- a request with reserved bits set in its Length DWORD.

With E8h, a failed endpoint gives Internal Error to each later E8h
command. Some commands get Invalid Field with no data transfer, also
after a failure:

- a Security Send longer than 4601 bytes;
- a Security Receive with AL over 64 KiB.

The DOE exchange runs inside the config write of DOE GO, and the E8h
exchange inside the admin command. A slow responder stops the vCPU
and the main loop until the deadline.

## Use

Start the responder, then QEMU:

<!-- femu-untested: needs a running spdm_responder_emu; the spdm-doe qtests use a fake responder -->
```
spdm_responder_emu --trans PCI_DOE &
qemu-system-x86_64 -M q35 ... \
    -device femu,femu_mode=1,devsz_mb=1024,spdm_port=2323
```

For E8h, start SPDM-Utils as a QEMU server with the storage transport:

<!-- femu-untested: needs a running SPDM-Utils server; the spdm-nvme qtests use a fake responder -->
```
spdm_utils --qemu-server --qemu-port 2323 \
    --spdm-transport-protocol storage response &
qemu-system-x86_64 ... \
    -device femu,femu_mode=1,devsz_mb=1024,spdm_port=2323,spdm_trans=nvme
```

SPDM-Utils revision 23fccf542 has known gaps. FEMU stays safe with
each, but the exchange fails:

- it refuses SPSP bits 15:8 that are not zero;
- a Message Receive with an AL smaller than the reply gets a success
  ACK and no data, so FEMU fails the endpoint at the deadline;
- with no reply waiting, it refuses a Discovery or Pending Info AL
  smaller than its own transport buffer;
- it refuses a Message Send while a reply waits. A reset that comes
  before the guest reads a reply thus fails the endpoint.

FEMU accepts a VERSION reply with or without a leading E8h, SPSP
header in its own checks. It passes each guest reply as it comes.

## Rules

- `spdm_trans` takes `doe` or `nvme`.
- With `doe`, the controller must sit on a PCI Express bus (for
  example q35), and `mem_limit` counts the two mailboxes, 2 MiB.
- Refused with `x-fuzz`.
- Each controller has its own socket, also in a femu-subsys.
- An SPDM session does not unlock a TCG Opal range and does not set a
  Key Per I/O key tag. See [TCG Opal](tcg-opal.md) and
  [Key Per I/O](key-per-io.md).
- The responder measurements are test values. They do not describe
  the FEMU binary or its settings.
