# SPDM over DOE (spdm_port)

`spdm_port=N` gives the controller a PCIe Data Object Exchange (DOE)
capability. Each SPDM message in a DOE data object goes to an SPDM
responder in another process. The DMTF `spdm_responder_emu` is one
such responder. FEMU reaches it at TCP port N on the loopback
address. The feature is off by default.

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

## Resets

```
 event                         DOE mailbox   responder sessions
 ----------------------------  ------------  ------------------
 CC.EN 1 to 0                  kept          kept
 FLR (ocp=on), machine reset   cleared       ended
 power cut (simulate-power-loss
   or an events_file power-loss) cleared       ended
 DOE Abort                     cleared       kept
 x-opal-power-cycle            kept          kept
```

FEMU ends the sessions with an SPDM 1.0 GET_VERSION. A libspdm
responder resets its context on that request. The guest never sees the
VERSION reply.

- Realize connects and sends one GET_VERSION. Without a valid VERSION
  reply, realize fails.
- A reset sends GET_VERSION only after SPDM traffic since the last one.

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

The exchange runs inside the config write of DOE GO. A slow
responder stops the vCPU and the main loop until the deadline.

## Use

Start the responder, then QEMU:

<!-- femu-untested: needs a running spdm_responder_emu; the spdm-doe qtests use a fake responder -->
```
spdm_responder_emu --trans PCI_DOE &
qemu-system-x86_64 -M q35 ... \
    -device femu,femu_mode=1,devsz_mb=1024,spdm_port=2323
```

## Rules

- `spdm_trans` takes only `doe`. SPDM in Security Send and Receive
  (protocol E8h) is not done yet.
- The controller must sit on a PCI Express bus (for example q35).
- Refused with `x-fuzz`.
- `mem_limit` counts the two DOE mailboxes, 2 MiB.
- Each controller has its own socket, also in a femu-subsys.
- An SPDM session does not unlock a TCG Opal range and does not set a
  Key Per I/O key tag. See [TCG Opal](tcg-opal.md) and
  [Key Per I/O](key-per-io.md).
- The responder measurements are test values. They do not describe
  the FEMU binary or its settings.
