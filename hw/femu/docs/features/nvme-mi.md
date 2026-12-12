# NVMe-MI over the in-band tunnel (nvme_mi)

`nvme_mi=on` adds the NVMe-MI 2.1 in-band tunnel to the controller. The
host sends NVMe-MI commands in two admin commands: NVMe-MI Send (1Dh)
and NVMe-MI Receive (1Eh). The feature is off by default.

The tunnel gives the host the management view of the drive: health
polls, the health change flags and the FRU data. FEMU has no MCTP
endpoint, so there is no out-of-band path. Identify NVMSR is 01h (NVMe
Storage Device), with VWCI and MEC 0.

## Command layout

```
 admin SQE                           admin CQE
 ----------------------------        ------------------------------------
 opcode  1Dh Send, 1Eh Receive       NVMe status: the tunnel itself
 CDW10   NVMe-MI message header      DW0 7:0   NVMe-MI status
 CDW11   NVMe-MI opcode (7:0)        DW0 31:8  NVMe-MI response
 CDW12   NMD0                                  (RENT, or the PEL of an
 CDW13   NMD1                                   Invalid Parameter)
 DPTR    data (PRP)
```

There are two error layers:

```
 tunnel fault (PSDT, FUSE, MDTS, a failed DMA)
   --> NVMe error status, DW0 = 0, the command clears no flags
 NVMe-MI fault (header, opcode, parameter)
   --> NVMe success, NVMe-MI status in DW0 7:0
```

The header must have MT 4h (NVMe-MI), IC 0, NMIMT 1h (NVMe-MI command),
ROR 0, MEB 0 and CIAP 0. FEMU ignores CSI and the reserved bits. A bad
field gets Invalid Parameter (04h). The PEL in DW0 gives the byte and
the bit of the first bad field, in byte order.

## Commands

```
 opcode  name                                 way      data to host
 ------  -----------------------------------  -------  --------------------
 00h     Read NVMe-MI Data Structure          Receive  RDL bytes (below)
 01h     NVM Subsystem Health Status Poll     Receive  8 bytes (NSHDS)
 02h     Controller Health Status Poll        Receive  16 bytes per CHDS
 03h     Configuration Set                    Send     none
 04h     Configuration Get                    Receive  none
 05h     VPD Read                             Receive  DLEN bytes of FRU
```

An unknown opcode, or a known opcode in the wrong command, gets Invalid
Opcode (03h). Configuration Set and Get accept one identifier in-band:
Health Status Change (02h). Other identifiers get Invalid Parameter.

Receive data goes to the host in whole dwords; FEMU pads the last
dword with zeros. A command with no data does no DMA.

## Data structures (00h)

NMD0 holds DTYP in bits 31:24, PORTID in bits 23:16 and CTRLID in bits
15:0. DW0 bits 23:8 give the Response Data Length (RDL).

```
 DTYP  structure                          RDL        bad field
 ----  ---------------------------------  ---------  ----------------
 00h   NVM Subsystem Information          32         -
 01h   Port Information, PORTID 0 only    32         PORTID: PEL 10
 02h   Controller List from CTRLID up     2 + 2 * n  -
 03h   Controller Information of CTRLID   32         CTRLID: PEL 8
 04h   Optionally Supported Command List  8          -
 05h+  reserved (no Management Endpoint   -          DTYP: PEL 11
       Buffer, so 05h is reserved too)
```

- NVM Subsystem Information gives one port (NUMP 0), version 2.1 and
  the status reporting enhancements (SRE).
- Port Information gives a PCIe port with no MCTP and no buffer. The
  link fields come from the PCI Express capability of the controller.
- Controller Information gives PORTID 0, the PCI vendor, device and
  subsystem IDs, and the bus, device and function of the controller.
  A bridge can supply a different requester ID for DMA.
- The optional command list holds 00h, 03h and 04h. In-band, NVMe Admin
  commands are not allowed, so CTRLID and IOCSI have no effect.

## Health change flags

FEMU keeps the flags for each responder controller. A controller that
takes the commands is a responder. Each responder has its own flags,
so a clear on one controller leaves the flags of another.

```
 live state (CSTS, SMART, events) --> changes since the last base
                                         |
          +------------------------------+
          v                              v
   CHSCF per controller            CCSF for the subsystem
   (Controller Health Status       (Composite Controller Status
    Changed Flags)                  Flags; a CHSCF bit 0 -> 1
          |                         sets the same CCSF bit)
          v                              v
   02h with CCF: clear the         01h with CS: clear after the
   controllers it returned         reply; 03h: clear the bits in NMD1
```

FEMU checks the live state at each command, at the device events and
once each second. A change that comes and goes between two polls still
leaves its flag. FEMU clears flags only after the DMA of the reply.

Sticky events:

- NAC: a namespace attribute change. A controller reset clears it.
- FA: a firmware image that a reset activated.
- TCIDA: controller-initiated telemetry data. It stays after a reset.

## FRU data (VPD Read)

The FRU is 256 bytes in the IPMI FRU format (NVMe-MI 2.1, 8.2). The
port speeds and width come from the PCI Express capability, as in Port
Information:

```
 offset 0    Common Header
 offset 8    Product Info area: "FEMU", MN (24), MN (40), "01", SN
 next        MultiRecord 0Dh (NVMe-MI topology):
               0  Upstream Connector, one PCIe port to element 1
               1  NVM Subsystem, one port (PORTID 0)
               2  FRU Information Device, 256 bytes
 rest        zero
```

The subsystem has one FRU. Each controller of a `femu-subsys` returns
the same image, from the model and serial numbers of the controller
with the lowest ID. DOFST past the end gets PEL byte 8; DOFST plus DLEN
past the end gets PEL byte 12. With a good DOFST, DLEN 0 is a success with no data.

## Use

<!-- femu-example: nvme-mi -->
```
-device femu,femu_mode=1,devsz_mb=1024,nvme_mi=on
```

In a `femu-subsys`, `nvme_mi` must be the same on every controller.
OC-SSD mode refuses `nvme_mi`. The Commands Supported and Effects log
(05h) lists 1Dh and 1Eh, and OACS bit 6 is set. The NVMe-MI Commands
Supported and Effects log (13h) lists opcodes 00h to 05h.

## Limits

- No NVMe Admin Commands over NVMe-MI (NMIMT 2h) and no PCIe commands.
- No out-of-band path (MCTP over SMBus or PCIe VDM).
- One port and one FRU for each subsystem (CMIC.MPORTS is 0).

## Tests

The qtests `mi-caps`, `mi-header`, `mi-vpd`, `mi-health`, `mi-reset`,
`mi-flr`, `mi-subsys`, `mi-read-ds`, `mi-nac` and `mi-wear` cover these
rules. The FLR test checks firmware activation and a reset with CC.EN
already zero. `mi-flr-cfs` checks that a fatal shutdown with CC.EN clear
does not report a new fatal status change after FLR. The wear test checks
the effect of Zone Reset on both sets of health change flags. The FRU
test parses the image and compares it to Identify. `mi-peer-shutdown`
checks the SHST flags of two controllers across a machine reset.
