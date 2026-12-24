# QMP query-femu

`query-femu` is a QMP command that reports the FTL state of a FEMU NVMe
controller to the host. It needs no guest tools. The schema is in
`qapi/femu.json`, and `query-qmp-schema` also returns it.

This release supports BlackBox (`bbssd`) namespaces, also with flexible
data placement (FDP), and zoned (`znssd`) namespaces. For a `csd`,
`kvssd` or `ocssd` namespace the reply has the NAND bus timing. A `kvssd`
namespace with `kv_index=lsm` also reports its LSM-tree index. A
selected `nossd` namespace, or one backed by a `femu-cxl-ssd` medium,
returns an error that names the mode.
A controller in an unsupported mode returns that error even when the
guest has not enabled it.

```
 QMP client                main loop                    device threads
 ----------                ---------                    --------------
 query-femu --------> check args, size buffers
                           |
                           |-- znssd: try the zone lock ----- pollers hold it
                           |   busy? sleep, try again         for zone changes
                           |   copy zones, unlock
                           |
                           |-- bbssd: post request ---------> FTL thread copies
                           |   sleep until done <------------ between 2 requests
                           |
 reply  <------------ build one entry per namespace
```

## Start a device with a QMP socket

To watch the counters change, run
[`femu-stat.py`](../guides/measuring.md#live-counters-on-the-host-femu-stat)
on the QMP socket. It polls this command and `query-femu-stages`.

<!-- femu-example: query-femu-qmp -->
```
-device femu,id=femu0,devsz_mb=1024,femu_mode=1 -qmp unix:/tmp/femu-qmp.sock,server=on,wait=off
```

For a `bbssd` namespace, the guest must enable the controller before a
query works. The NVMe driver does this when it binds to the device. A
`znssd` namespace needs no enabled controller.

## Arguments

| Argument | Type | Default | Meaning |
| --- | --- | --- | --- |
| `path` | string | the only `femu` device | QOM path of the device, for example `/machine/peripheral/femu0` |
| `nsid` | integer | every attached namespace | the namespace to report |
| `kind` | `summary`, `lines`, `zones`, `reclaim-units`, `blocks` or `dies` | `summary` | `lines` adds one record per line of a `bbssd` namespace; `zones` adds one record per zone of a `znssd` namespace; `reclaim-units` adds one record per reclaim unit of an FDP namespace; `blocks` one per flash block of a `bbssd` namespace; `dies` the wait counters of each LUN of a `bbssd` namespace with `die_stats=on` |
| `offset` | integer | 0 | with a listing kind, the first record to report |
| `limit` | integer | 256 | with a listing kind, the most records to report, 1 to 4096 |

`offset` and `limit` with `kind` `summary` are an error. With a listing
kind, give `nsid` if the controller has more than one namespace. Each
listing kind fits one namespace type:

```
 kind            bbssd   bbssd + FDP   znssd   csd, kvssd, ocssd
 summary         yes     yes           yes     yes (media, KV index)
 lines           yes     error         error   error
 reclaim-units   error   yes           error   error
 zones           error   error         yes     error
 blocks          yes     yes           error   error
 dies            yes (die_stats=on; FDP not yet)   error   error
```

## Reply

The reply has the device `path`, the controller `mode`, a controller-level
`provenance` record, and one entry in `namespaces` for each selected
namespace. Each entry has `nsid` and `mode` (`ocssd`, `bbssd`, `nossd`,
`znssd`, `csd` or `kvssd`). The `mode` selects the other members of the
entry.

`provenance` identifies the emulated physical behavior and configuration
inputs independently of `femu-persist.c`'s saved-state format digest:

| Member | Content |
| --- | --- |
| `schema-version` | version of the provenance canonicalization schema (`1`) |
| `config-generation` | configuration epoch (`1` at realize; incremented on QMP `femu-reload-nand` and BBSSD delay-control admin commands) |
| `physical-digest` | `sha256:` digest over canonicalized effective physical geometry, timing tables, media rules, FTL policies, firmware/fabric caps, and preconditioning parameters (identical whether timing came from `nand_profile` or equivalent explicit properties) |
| `input-digest` | `sha256:` digest over `physical-digest` inputs plus input provenance (explicit `op_pcent`, `pe_cycles_rated`, `pcie_fabric`, parsed `nand_profile` record, and ONFI parameter-page header) |
| `array-timing-source` | `default`, `cell-table`, `nand-profile`, or `user-override` |
| `bus-timing-source` | `off`, `onfi6-spec`, `onfi-param-page`, `nand-profile`, or `user-override` |

### BlackBox namespaces

A `bbssd` entry has these members:

| Member | Content |
| --- | --- |
| `geometry` | `channels`, `luns-per-channel`, `planes-per-lun`, `blocks-per-plane`, `pages-per-block`, `page-size` (bytes), `pages-per-line`, and the totals `total-sectors`, `total-pages` and `total-blocks` |
| `capacity` | non-overlapping native byte accounting across the FTL owner: `raw-native-bytes`, `host-addressable-bytes` (summed across namespaces sharing one FTL), `reserved-native-bytes` (OP and spare/reserve pool), `parity-native-bytes` (`die_parity` / `rain_parity`), `pslc-native-equivalent-bytes` (dense capacity currently consumed by pSLC lines), `metadata-native-bytes` (DFTL translation pages), and `retired-native-bytes` |
| `counters` | `host-write-pages`, `nand-write-pages`, `gc-write-pages`, `block-erases`, `pad-write-pages` (only after a pad), `map-write-pages` and `map-read-pages` (only with `mapping=dftl` and no FDP), `parity-write-pages` and `degraded-reads` (only with `die_parity` or `rain_parity`), `failed-dies`, `rebuild-lines-left`, `rebuild-pages`, `lost-pages` and `lost-blocks` (only with `rain_parity`), `gc-fw-pages` and `gc-fw-ns` (only with `fw_gc_page_ns` above 0, bbssd only), `idle-write-back-pages` (only with `buffer_size`; 0 while `buffer_low_pcent` is 0), and `waf` |
| `media` | the NAND bus timing: see [Media timing](#media-timing) |
| `line-counts` | lines that are `free`, `victim`, `full`, `retired` and `spare`, and the `total`; absent with FDP |
| `precondition` | only on a namespace that `precon_fill_pct` filled at this realize: `fill-pages`, `overwrite-pages`, `nand-write-pages`, `gc-write-pages`, `map-write-pages`, `pad-write-pages`, `parity-write-pages`, `block-erases`, `waf`, `elapsed-ms`, and `state-digest` (deterministic 6-field initial FTL state fingerprint) of that run; the `counters` start at zero after it. See [preconditioning](../design/ftl.md#preconditioning-at-realize-precon_fill_pct) |
| `fdp` | with FDP only: see [FDP namespaces](#fdp-namespaces) |
| `lines` | with `kind` `lines`: `id`, `state`, `vpc`, `ipc`, `erase-min` and `erase-max` of each line |
| `offset`, `next-offset` | with `kind` `lines` or `reclaim-units`: the first record in the listing, and the offset of the next call; `next-offset` is absent after the last record |

The page counters are the counters of [log page C0h](log-pages-and-counters.md#vendor-log-page-c0h)
for one namespace. C0h adds them over the namespaces of the controller.
C0h has no field for `idle-write-back-pages`. These pages are a part of
`nand-write-pages`, so `waf` does not add them again.
`waf` is (`nand-write-pages` + `gc-write-pages` + `map-write-pages` +
`pad-write-pages` + `parity-write-pages`) / `host-write-pages` as a
real number, and it is absent until the host writes a page. C0h reports the
same value multiplied by 1000 as an integer. `nand-write-pages` counts host
pages only. The copies of garbage collection are in `gc-write-pages` only.

`block-erases` is the sum of the erase counts of all blocks. C0h does not
report it. A line contains the same block index in every plane of every
LUN, so `erase-min` and `erase-max` give the range of the erase counts in
the line.

The `state` of a line is one of these values:

| State | Meaning |
| --- | --- |
| `free` | on the free list, erased |
| `open` | a write pointer programs it |
| `full` | closed, and all its pages are valid |
| `victim` | closed with invalid pages, a garbage collection candidate |
| `reclaiming` | garbage collection moves its valid pages |
| `unlisted` | on no list; a correct FTL does not report this state |
| `retired` | out of service: a block in it wore out (`blk_pe_limit`) |
| `spare` | held back so its blocks can replace worn-out ones (`spare_lines`) |
| `reserve` | held erased for the writes in flight at the end of life (`eol_read_only`) |

With `eol_read_only` and `blk_pe_limit`, `line-counts` (with FDP,
`unit-counts`) also has `reserve`, and the entry has `end-of-life`:

| Member | Content |
| --- | --- |
| `read-only` | the media is read-only |
| `credit-pages` | the most pages admitted writes may hold at once; the reserve lines hold this many erased pages, and with FDP each reclaim group's reserve units hold more |
| `held-pages`, `held-requests` | the pages and the write-class commands admitted now, not yet finished by the FTL |

### FDP namespaces

With FDP, reclaim units hold the lines, so the entry has `fdp` in place of
`line-counts`. The `geometry` and `counters` members do not change. `fdp`
has these members:

| Member | Content |
| --- | --- |
| `reclaim-groups`, `units-per-group` | reclaim groups, and reclaim units in each group |
| `groups` | each reclaim group: `id`, its dies (`first-channel` and `channels`, `first-lun` and `luns` in each of its channels) and its `free-units` |
| `pages-per-unit` | NAND pages in each reclaim unit |
| `handles` | each reclaim unit handle: `id`, `type` (`initially-isolated` or `persistently-isolated`), `host-bytes` and `media-bytes` |
| `unit-counts` | reclaim units that are `free`, `open`, `full`, `victim` and `retired`, the `reserve` ones with `eol_read_only`, and the `total` |
| `placement-handles` | the placement handle list of the namespace: the reclaim unit handle of placement handle 0, 1, ... |
| `ftl-nsid` | the namespace whose FTL holds the units |
| `reclaim-units` | with `kind` `reclaim-units`: `group`, `unit`, `handle`, `state`, `vpc`, `ipc`, `erase-min` and `erase-max` of each unit, by group and then by unit |

`host-bytes` counts the bytes of the logical blocks that the host wrote
through the handle, so a 512-byte write on a 4 KiB page adds 512.
`media-bytes` counts the whole page, 4096, when the page is programmed.
`media-bytes` also adds the data that garbage collection moved out of the
handle's units, and the pad pages that closed its units
(`pd_open_close_sec`). Both keep their values when a controller replaces another
on the same subsystem.
The FDP Statistics log (log page 22h) reports the sum of each counter over
the handles. Its fields are Host Bytes with Metadata Written (HBMW) and
Media Bytes with Metadata Written (MBMW). The log keeps 128-bit sums. The
handle counters stop at the largest 64-bit value.

```
 host write of n bytes via handle h, on p pages
                          --> host-bytes[h] += n
 the p pages programmed   -->                      media-bytes[h] += p * page
     (at once, or when the write buffer writes them back)
 GC moves m bytes out of
 a unit that h wrote      -->                      media-bytes[h] += m
 p pad bytes close a unit
 that h owns              -->                      media-bytes[h] += p
 log page 22h: HBMW = sum(host-bytes)   MBMW = sum(media-bytes)
```

With more than one FDP namespace, every namespace places into the FTL of
`ftl-nsid`. Each namespace then reports the same `handles`, units and
`counters`; only `placement-handles` differ. Add them once, not once per
namespace.

```
 query nsid 1: placement-handles [0, 1]  ftl-nsid 1  handles, units, counters
 query nsid 2: placement-handles [1, 2]  ftl-nsid 1  the same as nsid 1
```

The `state` of a unit is `free`, `open`, `full`, `victim`, `retired`,
`reserve` or `unlisted`. A `reserve` unit is held erased for the writes
in flight at the end of life (`eol_read_only`). An `open` unit gets host data or collected data from a handle.
A `victim` unit has invalid or unwritten pages. A Reclaim Unit Handle
Update makes a `victim` of the open unit, also when it is not full. A
`retired` unit left service after a block in it wore out (`blk_pe_limit`);
it holds no data. A correct FTL does not report `unlisted`. `handle` is the
handle that wrote the unit, and it is absent for a free, retired or
reserve unit.
Page counts are in NAND pages.

### Zoned namespaces

A `znssd` entry has these members. Addresses and sizes are in logical
blocks.

| Member | Content |
| --- | --- |
| `lba-size` | bytes per logical block |
| `zone-size`, `zone-capacity` | logical blocks per zone, and the writable part of a zone |
| `capacity` | non-overlapping native byte accounting across the zoned media (`raw-native-bytes`, `host-addressable-bytes`, `reserved-native-bytes`, `pslc-native-equivalent-bytes`, `retired-native-bytes`) |
| `max-open`, `max-active` | the zone resource limits; 0 means no limit |
| `zone-counts` | zones that are `empty`, `implicitly-open`, `explicitly-open`, `closed`, `read-only`, `full` and `offline`, and the `total` |
| `padding-bytes` | Cumulative unused bytes in programmed NAND pages after partial flushes. Excludes overruns and untouched planes |
| `page-overruns` | NAND pages a write cache flush could not take, because no block of the zone had a free page. A partial flush (an eviction) pads its page, and a rewrite takes a new page, so these can use up a zone's blocks before the zone is full. The data of such a page reads back, but takes no NAND time. 0 for writes that fill each stripe |
| `media` | the NAND bus timing: see [Media timing](#media-timing) |
| `zones` | with `kind` `zones`: `index`, `type`, `state`, `start-lba`, `capacity`, `write-pointer`, `zrwa` and `slc` of each zone |
| `offset`, `next-offset` | with `kind` `zones`: the first zone in `zones`, and the offset of the next call; `next-offset` is absent after the last zone |

The `state` and `write-pointer` of a zone are the values Report Zones
gives. `write-pointer` is absent where Report Zones has no valid write
pointer: in a `conventional` zone, and in a `full`, `read-only` or
`offline` zone. `type` is `sequential` or `conventional`. `zrwa` is true
when the zone holds a zone random write area. `slc` is true when the
blocks of the zone run in SLC mode (`zns_slc_zones`). `zone-capacity` is
the capacity of a native zone; `capacity` gives each zone its own.

### Media timing

Every namespace entry except `nossd` has a `media` member. A `csd`,
`kvssd` or `ocssd` entry has this member only. It gives the bus phases
the [NAND media layer](../design/nand-timing.md) charges, after its
fallbacks. Times are in ns.

```
 knobs (pg_xfer_lat, cmd_addr_lat, status_lat, tpl*bsy, onfi_mode, ...)
   |
   v
 media config --> fallbacks (a command phase of 0 takes cmd_addr_lat;
   |                          the bus off sets every bus phase to 0)
   v
 query-femu "media"  =  what each op is charged
```

| Member | Content |
| --- | --- |
| `staged-bus` | true when the channel bus phases are charged |
| `array-timing`, `read-ns`, `program-ns`, `erase-ns` | `flat` (one time each) or `table` (per NAND type and page type), and the base array times the media uses, before ECC and other additions; with `table`, page 0 of the media's table row. A ZNS program covers the pages of a wordline |
| `nand-profile`, `nand-profile-file` | the name in the `nand_profile` file and the file as given; absent without a profile |
| `slow-luns` | each LUN that `die-slow` made slow: `channel`, `lun`, `percent`; absent when no LUN is slow |
| `onfi-profile`, `onfi-mode` | true when `onfi_mode` 0 to 26 or `onfi_param_page` sets the bus phases; `onfi-mode` is present only then, and with a parameter page and `onfi_mode=-1` it is the highest mode the page lists |
| `column-cycles`, `row-cycles` | the address cycles of each command with the profile: 2 and 3, or the page's byte 101; 0 without the profile |
| `page-transfer-ns` | one page on the bus |
| `read-command-ns`, `program-command-ns`, `erase-command-ns` | the command and address phase of each op |
| `copyback-read-command-ns`, `copyback-program-command-ns` | the two command phases of a copyback |
| `status-ns` | one status read |
| `data-out-lead-ns`, `data-out-tail-ns` | the command and preamble before the page of a read, and the postamble and turnaround after it; with `sca`, the lead is the column select on the CA bus plus the tCCS wait, which holds no bus |
| `plane-select-ns` | the column select before each page of a multi-plane read |
| `data-in-edges-ns`, `program-confirm-ns` | the burst edges of the page of a program, and the confirm cycle after it |
| `plane-read-busy-ns`, `plane-program-busy-ns`, `plane-erase-busy-ns` | tPLRBSY, tPLPBSY and tPLEBSY between the planes of a multi-plane op; they apply with the bus on or off |
| `onfi-order` | a read reads its status before its data out, and a program or erase ends at its status |
| `page-register-hold` | an op sends its command only when its LUN is ready, and holds the LUN until its last bus phase ends |
| `status-per-plane` | a multi-plane program or erase reads one status per plane |
| `sca` | `onfi_sca` is on: the command, status and confirm members are times on the separate CA bus, and the channel bus carries only data bursts. The lead and plane select are the CA column select plus the tCCS wait, which holds no bus |
| `cache-read`, `read-cache-busy-ns`, `cache-step-ns`, `cache-select-ns` | `onfi_cache_read` is on for this namespace (never for `kvssd`); then tRCBSY, the 31h or 3Fh command, and the 78h status before it with several LUNs (0 with one LUN); every time is 0 when `cache-read` is false |
| `data-in-gap-ns`, `data-out-edges-ns` | with `sca`, the wait from a program command to its data burst (tCDL - SCE - tSCD - tWPRE2, as tCDL ends with the write preamble), and the burst time of a read without the page; 0 otherwise |

With `onfi_mode=26`, 4 KiB pages and two LUNs on a channel, `media` holds
the values of the [ONFI 6.0 profile table](../design/nand-timing.md#onfi-60-profile-bbssd-csd-kv):

```json
"media": {"staged-bus": true, "onfi-profile": true, "onfi-mode": 26,
          "column-cycles": 2, "row-cycles": 3, "page-transfer-ns": 855, "read-command-ns": 275,
          "program-command-ns": 562, "erase-command-ns": 225,
          "copyback-read-command-ns": 275, "copyback-program-command-ns": 275,
          "status-ns": 321, "data-out-lead-ns": 200, "data-out-tail-ns": 115,
          "plane-select-ns": 200, "data-in-edges-ns": 57,
          "program-confirm-ns": 125, "plane-read-busy-ns": 500,
          "plane-program-busy-ns": 500, "plane-erase-busy-ns": 500,
          "data-in-gap-ns": 0, "data-out-edges-ns": 0, "sca": false,
          "cache-read": false, "read-cache-busy-ns": 0, "cache-step-ns": 0,
          "cache-select-ns": 0, "onfi-order": true, "page-register-hold": true,
          "status-per-plane": true}
```

With `onfi_sca=1` on the same device, the CA bus lengths replace the
command members: `read-command-ns` 184, `program-command-ns` 84,
`status-ns` 277, `data-out-lead-ns` 84 and `data-out-tail-ns` 0. Then
`data-in-gap-ns` is 313 and `data-out-edges-ns` is 168.

A default `bbssd` device has no bus phases: `staged-bus` and every rule
are false, and every time is 0. With `cmd_addr_lat=1000`, the five
command phases and `plane-select-ns` report 1000, because they fall back
to it. Both Open-Channel versions report 0 for `page-transfer-ns`
when their channel timing switch is off.

The command reads `media` when it starts, under the BQL. Realize sets
the values. Later only admin commands change them (delay emulation,
OCSSD timing), and these also run under the BQL. Thus a namespace that
reports only `media` needs no enabled controller.

With `kv_timing=model`, a KV namespace still charges its NAND ops, so
`media` is correct for the media timelines. The time a Store or Retrieve
command takes comes from the model instead.

### KV LSM index

A `kvssd` entry has an `lsm` member when the device runs `kv_index=lsm`
([LSM-tree key index](../features/kv-lsm-index.md)). With the hash index
the entry has no `lsm` member. Its other members are `nsid`, `mode`,
`media` and, with value packing on, `pack`.

| Member | Meaning |
| --- | --- |
| `memtable-keys`, `memtable-capacity` | records in the memtable, and the records it holds before a flush |
| `size-ratio`, `pinned-levels` | the `kv_lsm_size_ratio` and `kv_lsm_pinned_levels` knobs |
| `records-per-page` | records of one meta page: the page size / 32 |
| `device-dram-bytes` | modelled controller DRAM: 32 bytes per memtable or pinned record, 24 per meta page of an unpinned level; a pinned level needs no level list |
| `meta-flash-bytes` | the meta pages of the unpinned levels, in bytes; they are real NAND pages |
| `levels` | levels 1 to the deepest one that holds a record: `level`, `records` (tombstones and older versions too), `capacity` (18446744073709551615 for level 24), `pages`, `pinned` |
| `flushes`, `compactions` | memtable merges into level 1; level merges into the next one |
| `dropped-records`, `reinserted-keys` | records merges dropped; keys that value GC put back in the memtable |
| `probe-read-pages`, `scan-read-pages` | meta page reads of lookups and of List |
| `compaction-read-pages`, `compaction-program-pages` | meta page reads and programs of merges |
| `gc-read-pages` | meta page reads that check values before value GC moves them |
| `gc-meta-pages` | meta pages that value GC moved out of a victim line |
| `gc-stale-value-pages` | value pages that value GC found stale (the tree had a newer record) and released with no move |
| `valid-value-pages` | value pages valid on flash, with the pages of old values whose records the tree has not dropped yet |
| `versions` | table slots in use: one for each live key, and one for each old value whose record the tree still holds |

The command copies these under the lock of the namespace, so they agree
with each other. It needs no enabled controller.

```json
"lsm": {"memtable-keys": 12, "memtable-capacity": 16, "size-ratio": 2,
        "pinned-levels": 1, "records-per-page": 128,
        "device-dram-bytes": 1456, "meta-flash-bytes": 8192,
        "levels": [{"level": 1, "records": 32, "capacity": 32, "pages": 1, "pinned": true},
                   {"level": 2, "records": 48, "capacity": 64, "pages": 1, "pinned": false},
                   {"level": 3, "records": 96, "capacity": 128, "pages": 1, "pinned": false}],
        "flushes": 11, "compactions": 4, "dropped-records": 0,
        "reinserted-keys": 0, "probe-read-pages": 37, "scan-read-pages": 2,
        "compaction-read-pages": 6, "compaction-program-pages": 5,
        "gc-read-pages": 0, "gc-meta-pages": 0, "gc-stale-value-pages": 0,
        "valid-value-pages": 180, "versions": 180}
```

### KV value packing

A `kvssd` entry has a `pack` member with `kv_pack=on`, the default
([KV value packing](../features/kv-value-packing.md)). With
`kv_pack=off` the member is absent.

| Member | Meaning |
| --- | --- |
| `record-header-bytes` | bytes a record takes beside its value (32) |
| `open-bytes`, `open-values` | bytes the open page holds, dead records too, and its live values |
| `packed-pages`, `packed-values` | packed pages that Stores and Flushes programmed; values Stores placed in a packed page |
| `flash-pages`, `flash-live-bytes` | packed pages on flash that hold a live value, and their live record bytes |
| `pad-bytes` | free bytes of the packed pages programmed, also by GC |
| `early-programs` | open pages that Flush, a cleared WCE or shutdown programmed before they were full |
| `dropped-pages` | open pages dropped with no live value and no program |
| `buffer-reads` | Retrieves that the open page answered with no NAND read |
| `gc-moved-values`, `gc-stale-values` | packed values that value GC moved, and the stale ones it released with no move (LSM index) |
| `host-bytes` | value bytes of the Stores |

For the exact write amplification, take the programmed bytes over
`host-bytes`. Log C0h rounds the host side down to whole pages. The command copies the members under the lock of the
namespace. It needs no enabled controller.

```json
"pack": {"record-header-bytes": 32, "open-bytes": 1188, "open-values": 9,
         "packed-pages": 1, "packed-values": 40, "flash-pages": 1,
         "flash-live-bytes": 4092, "pad-bytes": 4, "early-programs": 0,
         "dropped-pages": 0, "buffer-reads": 1, "gc-moved-values": 0,
         "gc-stale-values": 0, "host-bytes": 4000}
```

## Example

```json
{"execute": "query-femu", "arguments": {"path": "/machine/peripheral/femu0", "kind": "lines", "limit": 2}}
```

```json
{"return": {"path": "/machine/peripheral/femu0", "mode": "bbssd", "namespaces": [{
  "nsid": 1, "mode": "bbssd",
  "geometry": {"channels": 8, "luns-per-channel": 8, "planes-per-lun": 1,
               "blocks-per-plane": 256, "pages-per-block": 256,
               "page-size": 4096, "pages-per-line": 16384,
               "total-sectors": 33554432, "total-pages": 4194304,
               "total-blocks": 16384},
  "counters": {"host-write-pages": 20480, "nand-write-pages": 20480,
               "gc-write-pages": 0, "block-erases": 0, "waf": 1.0},
  "media": {"staged-bus": false, "onfi-profile": false, "column-cycles": 0,
            "row-cycles": 0, "page-transfer-ns": 0,
            "read-command-ns": 0, "program-command-ns": 0, "erase-command-ns": 0,
            "copyback-read-command-ns": 0, "copyback-program-command-ns": 0,
            "status-ns": 0, "data-out-lead-ns": 0, "data-out-tail-ns": 0,
            "plane-select-ns": 0, "data-in-edges-ns": 0, "program-confirm-ns": 0,
            "plane-read-busy-ns": 0, "plane-program-busy-ns": 0,
            "plane-erase-busy-ns": 0, "data-in-gap-ns": 0,
            "data-out-edges-ns": 0, "sca": false,
            "cache-read": false, "read-cache-busy-ns": 0, "cache-step-ns": 0,
            "cache-select-ns": 0, "onfi-order": false,
            "page-register-hold": false, "status-per-plane": false},
  "line-counts": {"free": 254, "victim": 0, "full": 1, "retired": 0, "spare": 0,
                  "total": 256},
  "lines": [{"id": 0, "state": "full", "vpc": 16384, "ipc": 0, "erase-min": 0, "erase-max": 0},
            {"id": 1, "state": "open", "vpc": 4096, "ipc": 0, "erase-min": 0, "erase-max": 0}],
  "offset": 0, "next-offset": 2}]}}
```

To read all lines, call again with `offset` set to `next-offset` until the
reply has no `next-offset`.

Kind `blocks` pages through every flash block of a BlackBox namespace in
the same way. Blocks come in channel, LUN, plane and block order. Each
record has the erase count, the block's P/E limit, whether it is
overworn and whether an erase failure killed it. The erase counts of all blocks add up to `block-erases`.

```json
{"execute": "query-femu", "arguments": {"kind": "blocks", "offset": 0, "limit": 2}}
```

```json
  "blocks": [{"channel": 0, "lun": 0, "plane": 0, "block": 0, "erase-count": 3,
              "pe-limit": 0, "overworn": false, "failed": false},
             {"channel": 0, "lun": 0, "plane": 0, "block": 1, "erase-count": 2,
              "pe-limit": 0, "overworn": false, "failed": false}],
  "offset": 0, "next-offset": 2
```

Kind `dies` (with `die_stats=on`) pages through the LUNs in channel and
LUN order. A booking is one array operation: a multi-plane group is one,
a copyback two. `waits` counts the bookings that found the LUN busy,
`wait-ns` sums how long they waited, and `array-ns` sums the array time
booked. `most-waited` is the LUN of the whole media with the largest
`wait-ns`, also outside the window.

```json
{"execute": "query-femu", "arguments": {"kind": "dies", "nsid": 1, "limit": 2}}
```

```json
  "dies": [{"channel": 0, "lun": 0, "ops": 3, "waits": 1,
            "wait-ns": 19800000, "array-ns": 40200000},
           {"channel": 0, "lun": 1, "ops": 0, "waits": 0, "wait-ns": 0,
            "array-ns": 0}],
  "most-waited": {"channel": 0, "lun": 0, "ops": 3, "waits": 1,
                  "wait-ns": 19800000, "array-ns": 40200000},
  "offset": 0, "next-offset": 2
```

An FDP namespace with four handles, just after the guest enabled it.
Each handle has one unit open:

```json
{"execute": "query-femu", "arguments": {"kind": "reclaim-units", "limit": 1}}
```

```json
{"return": {"path": "/machine/peripheral/femu0", "mode": "bbssd", "namespaces": [{
  "nsid": 1, "mode": "bbssd",
  "geometry": {"channels": 2, "luns-per-channel": 2, "planes-per-lun": 1,
               "blocks-per-plane": 25, "pages-per-block": 4,
               "page-size": 4096, "pages-per-line": 16,
               "total-sectors": 3200, "total-pages": 400,
               "total-blocks": 100},
  "counters": {"host-write-pages": 0, "nand-write-pages": 0,
               "gc-write-pages": 0, "block-erases": 0},
  "media": {"staged-bus": false, "onfi-profile": false, "column-cycles": 0,
            "row-cycles": 0, "page-transfer-ns": 0,
            "read-command-ns": 0, "program-command-ns": 0, "erase-command-ns": 0,
            "copyback-read-command-ns": 0, "copyback-program-command-ns": 0,
            "status-ns": 0, "data-out-lead-ns": 0, "data-out-tail-ns": 0,
            "plane-select-ns": 0, "data-in-edges-ns": 0, "program-confirm-ns": 0,
            "plane-read-busy-ns": 0, "plane-program-busy-ns": 0,
            "plane-erase-busy-ns": 0, "data-in-gap-ns": 0,
            "data-out-edges-ns": 0, "sca": false,
            "cache-read": false, "read-cache-busy-ns": 0, "cache-step-ns": 0,
            "cache-select-ns": 0, "onfi-order": false,
            "page-register-hold": false, "status-per-plane": false},
  "fdp": {"reclaim-groups": 1,
          "groups": [{"id": 0, "first-channel": 0, "channels": 2,
                      "first-lun": 0, "luns": 2, "free-units": 21}],
          "units-per-group": 25, "pages-per-unit": 16,
          "handles": [{"id": 0, "type": "persistently-isolated",
                       "host-bytes": 0, "media-bytes": 0},
                      {"id": 1, "type": "persistently-isolated",
                       "host-bytes": 0, "media-bytes": 0},
                      {"id": 2, "type": "persistently-isolated",
                       "host-bytes": 0, "media-bytes": 0},
                      {"id": 3, "type": "persistently-isolated",
                       "host-bytes": 0, "media-bytes": 0}],
          "unit-counts": {"free": 21, "open": 4, "full": 0, "victim": 0,
                          "retired": 0, "total": 25},
          "placement-handles": [0, 1, 2, 3], "ftl-nsid": 1,
          "reclaim-units": [{"group": 0, "unit": 0, "handle": 0,
                             "state": "open", "vpc": 0, "ipc": 0,
                             "erase-min": 0, "erase-max": 0}]},
  "offset": 0, "next-offset": 1}]}}
```

A zoned namespace with one zone written and one zone finished:

```json
{"execute": "query-femu", "arguments": {"kind": "zones", "limit": 2}}
```

```json
{"return": {"path": "/machine/peripheral/femu0", "mode": "znssd", "namespaces": [{
  "nsid": 1, "mode": "znssd", "lba-size": 512,
  "zone-size": 131072, "zone-capacity": 131072, "max-open": 0, "max-active": 0,
  "zone-counts": {"empty": 14, "implicitly-open": 1, "explicitly-open": 0,
                  "closed": 0, "read-only": 0, "full": 1, "offline": 0,
                  "total": 16},
  "padding-bytes": 0,
  "page-overruns": 0,
  "media": {"staged-bus": false, "onfi-profile": false, "column-cycles": 0,
            "row-cycles": 0, "page-transfer-ns": 0,
            "read-command-ns": 0, "program-command-ns": 0, "erase-command-ns": 0,
            "copyback-read-command-ns": 0, "copyback-program-command-ns": 0,
            "status-ns": 0, "data-out-lead-ns": 0, "data-out-tail-ns": 0,
            "plane-select-ns": 0, "data-in-edges-ns": 0, "program-confirm-ns": 0,
            "plane-read-busy-ns": 0, "plane-program-busy-ns": 0,
            "plane-erase-busy-ns": 0, "data-in-gap-ns": 0,
            "data-out-edges-ns": 0, "sca": false,
            "cache-read": false, "read-cache-busy-ns": 0, "cache-step-ns": 0,
            "cache-select-ns": 0, "onfi-order": false,
            "page-register-hold": false, "status-per-plane": false},
  "zones": [{"index": 0, "type": "sequential", "state": "full",
             "start-lba": 0, "capacity": 131072, "zrwa": false, "slc": false},
            {"index": 1, "type": "sequential", "state": "implicitly-open",
             "start-lba": 131072, "capacity": 131072,
             "write-pointer": 131080, "zrwa": false, "slc": false}],
  "offset": 0, "next-offset": 2}]}}
```

## Consistency and cost

The FTL thread of the controller copies the state of a `bbssd` namespace
between two I/O requests. Thus the counters, line counts and lines of one
namespace in one reply agree with each other. The same holds for the
handles and reclaim units of an FDP namespace. The main loop copies a
`znssd` namespace while it holds the zone lock, so its zone counts and
zones also agree. Different namespaces, and different calls, show
different points in time. A listing in pages is not one snapshot.

The pollers hold the zone lock while they change a zone, and for a whole
Report Zones command. The main loop does not wait on the lock: when a
poller holds it, the command sleeps and tries again. The zone counts are
kept with each state change, so the copy reads only the zones it lists.

The copy occupies the FTL thread for a short time. It does not stop the
pollers, and the main loop continues while the command waits. With
`kind` `lines`, the FTL thread walks the free, full and victim lists of the
namespace once per call. With FDP, it walks the unit lists of each reclaim
group once per call, also for a summary. The command fails with an error in these cases:

- A `bbssd` namespace is selected and the controller is not enabled.
- The FTL thread does not take the query in 5 seconds, for example because
  an admin command pauses the controller.
- The zone lock of a `znssd` namespace stays busy for 5 seconds.
- The device is removed during the query.
- A namespace changes during the query.

Only one query at a time can wait on a device.

## Timed actions: query-femu-events

QMP command `query-femu-events` returns the `events_file` schedule of a
controller: its state (`waiting`, `running`, `stopped` or `done`) and, for
each event, the file line, the action, its time and when it ran, in ms
after the start, and its result (`pending`, `done` or `failed`). It works
before the first enable and after a power cut. See
[timed actions](../guides/measuring.md#timed-actions-events_file).

QMP commands `femu-events-start` and `femu-events-stop` start, stop and
resume the schedule. Each takes an optional `path`. A stop freezes the
match counts and the times. With `events_start=qmp` the schedule waits for
the first `femu-events-start`. See
[start and stop](../guides/measuring.md#start-and-stop).

## I/O stage times: query-femu-stages

With `io_stages=on`, the pollers time each I/O command in stages, and the
QMP command `query-femu-stages` returns one histogram per stage. It shows
where the time of a command goes, and how far the real completion lands
after the time the model gives it.

```
 fetch --> handoff to FTL --> back from FTL --> ready --> CQE posted
   | submit |      ftl       |     hold      | post-delay |
   |<-------------------------- total ------------------------->|
 ready = the later of the model's due time and the return from the FTL
 past-due = due time --> CQE posted   (the completion-time metric; not in total)
```

| Stage | From, to |
| --- | --- |
| `submit` | the fetch of the command, to its handoff to the FTL ring |
| `ftl` | the handoff, to its return from the FTL, in host time |
| `hold` | the return, to ready |
| `post-delay` | ready, to the posted entry |
| `total` | the fetch, to the posted entry |
| `past-due` | the model's due time, to the posted entry |

For a command that goes through the FTL ring, the first four stages add up
to the total time. A large `past-due` means that completions land later than the
model says. `returned-after-due` counts the commands that came back from
the FTL after their due time; for those, `hold` is 0.

Each stage has `count`, `sum-ns`, `max-ns` and 40 `buckets`. Bucket i holds
the commands that took 2^i to 2^(i+1) - 1 ns. Bucket 0 also holds 0 ns,
and bucket 39 also holds every longer time.

`bands` joins two of the stages. It has one entry for each non-empty
`total` bucket: `bucket`, `count`, `total-sum-ns` and `past-due-sum-ns`. The
past-due sum covers the commands in that bucket. So it shows whether the
slow commands are slow in the model, or complete after their due time.

```
 command: total 3.1 ms --> bucket 21    past-due 0.9 ms
 bands[21]: count += 1, total-sum-ns += 3.1 ms, past-due-sum-ns += 0.9 ms
 past-due share of a band = past-due-sum-ns / total-sum-ns
```

Past-due time is relative to the model. It also grows when the guest does
not consume its completion queue, so it does not name a cause. A query
copies the stages and bands of each poller as one, so they agree for
that poller, also during I/O. Pollers are copied one after the other.

```json
{"execute": "query-femu-stages", "arguments": {"reset": true}}
```

`reset` stops the pollers, reads and clears the counts, and starts them
again, so no command is lost between two replies. Commands that complete
without the FTL ring (NoSSD with `hiops_inline` on, CSD programs) count in
`post-delay`, `past-due` and `total` only. Commands that a namespace delete
retired are not counted, and admin commands are not timed. Without `reset`,
a reply taken during I/O can differ by the commands in flight. Without
`io_stages=on` the command fails.

With `stage_ns=on`, each poller also keeps sets for NSID 1 to 8: one for
Read, one for the write commands (Write, Write Zeroes, Zone Append, and
Copy at its destination). `nsid` adds `read` and `write` to the reply,
each with its stages, bands and `returned-after-due`.

```json
{"execute": "query-femu-stages", "arguments": {"nsid": 2, "reset": true}}
```

- Only NVM (bbssd, NoSSD) and zoned namespaces have classes. Other
  commands and command sets count only in the controller's stages, so
  the classes need not add up to them.
- `reset` with `nsid` clears only that namespace's two classes; without
  `nsid` it clears only the controller's stages.

### Wait causes: io_causes

With `io_causes=on` (and `io_stages=on`), the reply also has `causes`.
It tells what the slow Read and Write commands waited for on the media.
Each LUN and plane of the media remembers which operation booked it
last. A command that must wait for a LUN or plane adds that wait to the
cause of the last booking.

```
 LUN 3:  [ GC program ............ ]
 read:              ^ arrives        [ read ]
                    |<-- wait gc -->|
 the read command: gc = wait, on the path that sets its latency
```

| Cause | The wait came from |
| --- | --- |
| `erase` | an erase, of any origin |
| `gc` | a read or program of garbage collection |
| `host-program` | a program of host data |
| `host-read` | a read of host data |
| `other` | any other booking, such as parity or a second program pass |
| `ecc` | the ECC time of a read, from its wear and age tiers |
| `buffer` | a write-back of the write buffer that set the latency |
| `map` | `mapping=dftl`: a translation page read, a wait behind translation page work, or the HMB access |
| `retry` | `rber_ppb`: the decode retries and soft decode of a read, after its first read |
| `none` | no part above 1000 ns |

With `mapping=dftl`, a read on a CMT miss reads its translation page
(TP) before the data. The waits of that TP read keep their owners. The rest of the
translation time, the TP read itself included, is `map`:

```
 LUN:  [ TP 1 program ][ TP 0 read ][ data read ]
 read:  ^ arrives
        |<- map: wait->|<- map: TP->|  (data read: no wait)
```

- A read of a TP that is still in flight counts the wait for it as `map`.
- With the HMB, the map part is the access time (`hmb_ns`) of each
  translation.
- A write runs its translation beside the program. The map part counts
  only when it ends the page, or with `hot_cold_sep` (program after it).
- Garbage collection moves TPs as TP work, so a wait behind a moved TP
  is `map`, not `gc`.
- The data read time is in no part, as for the page mapping.

With `rber_ppb`, a read whose codewords fail to decode reads the page
again, and may run a soft decode. All of that time is `retry`:

```
 read:  [ wait ][ first read ][ retry pass ][ soft senses ][ soft decode ]
                              |<------------------ retry ---------------->|
```

- A read that fails (Unrecovered Read Error) is uncovered. A strict
  read recovery level (`rrl`) fails a read also with `rber_timing_only`.
- In a read of several pages, the page that ends last sets the cause, as
  for other parts.

- A command takes the waits of the page or step that sets its latency.
  On a tie, the first one in command order wins.
- The cause with the largest part wins the command. On a tie, the first
  cause in the table wins. A part of 1000 ns or less is not a cause.
- `causes.read`, `causes.write` and `causes.flush` have one entry per
  total-time bucket.
  Each entry has `uncovered` and a list of causes with `count` (the
  commands that cause won) and `sum-ns` (all its waits in the bucket).
- Errors (also a cancel), Write Zeroes and Copy are `uncovered`. Their media work still counts as an owner for later
  commands.
- A Flush waits only for the write buffer: its own write-back, or the
  fence of earlier write-backs. While that fence is due, the Flush waits
  for the end of all booked media work. All of that wait is `buffer`. A Flush with nothing to wait for has no cause.
- With `nsid`, the `read` and `write` classes of the namespace also have
  `causes`. A namespace has no flush class. `reset` clears the causes with the stages.

`io_causes` needs a bbssd device (`femu_mode=1`) with the page, dftl,
hybrid or fast mapping.

With `mapping=hybrid` or `fast`, a write can merge log blocks before it
completes. The whole merge time of that write is `gc`, also the erase of
a switch merge. A later command that waits behind a merge op sees its
owner as for line GC: `erase` for an erase, else `gc`.

```
 write N:   [ program ][ merge: copy, copy, erase ]   --> gc (whole merge)
 read N+1:          waits behind the erase ...        --> erase
```
Realize fails for the options whose timing the rules do not follow:

- `namespace_modes`, a `femu-subsys` (FDP), a CXL link, `shared_ftl`;
- `rain_parity` and `die_parity`;
- bus phases (bus latencies, ONFI, SCA) and the `tpl*bsy` times;
- `pe_suspend`, `read_prio`, `mp_program`, `mp_read`, `onfi_cache_read`;
- `durable_at_done`, `tier_mode`, and `iu_pages` above 1.
- `nsid` must be 1 to 8 and name an attached namespace. `stage_ns` is
  refused with `ns_mgmt`, so an NSID names one namespace for the life of
  the controller.
- With `shared_ftl`, the read class of one namespace shows how long its
  reads wait while another namespace writes and collects.

## Host memory: query-femu-memory

QMP command `query-femu-memory` returns the host memory a FEMU device
holds, by owner and by category. It works in each mode, also before
the guest enables the controller. `path` is optional when there is one
device.

```
 allocation site --> charge(owner, category, bytes)   atomic add
 free site       --> release(owner, category, bytes)  atomic sub
 query-femu-memory --> read each owner's counters --> reply
```

Each owner appears once in `owners`, with an `id` that stays the same
in the reply of each controller that uses it. Each entry of
`namespaces` lists the ids of the owners that hold its memory. Add each
id once to get the total of several devices.

| Owner kind | `id` | Holds now |
|---|---|---|
| `controller` | device path | the data backend, when the device owns it; the OCSSD 1.2 OOB area; the CSD memory namespace (SLM) |
| `subsystem` | `femu-subsys` path | the backend of shared namespaces; FDP reclaim units and handles |
| `namespace` | owner path + `/ns<nsid>` | per-block bitmaps, metadata; KV value arena, key table, free-slot stack, LSM memtable, line byte counts; ZNS L2P, NAND tree, zones, write caches; OCSSD 1.2 translation and bad block tables; OCSSD 2.0 chunk state; FDP placement handles |
| `ftl` | storage owner + `/ftl<n>` | bbssd, CSD and KV FTL: L2P, reverse map, NAND tree, lines, victim heap; FDP reclaim groups, units and handles; the DFTL cache and translation pages, hybrid and FAST tables (`mapping`); the read cache (`read_cache_mb`); tier arrays; durable slots (`durable_at_done`); the RAIN tables (`rain_parity`); die statistics (`die_stats`); the NAND bus lists and suspend state at start; the namespace slices of a shared FTL |

Each owner has six categories: `backend`, `mapping`, `media`, `values`,
`index`, `other`.

A number is the bytes FEMU asked for, so a lazy allocation counts in
full before the guest touches it. Compare it with the
resident size of the QEMU process to see what the guest touched.

### Lazy tables and locked memory

The bbssd, KV and CXL FTLs map each table of 1 MiB or more on its
own (`mmap(2)`, anonymous). A host page of such a table becomes resident
at the first store. A QEMU that locks its memory changes this:

```
 QEMU option                    lazy FTL table at realize
 -----------------------------  ---------------------------------------
 none (default)                 resident only where the guest wrote
 -overcommit mem-lock=on        resident in full, and locked
 -overcommit mem-lock=on-fault  resident only where the guest wrote,
                                locked after the first touch
```

- `mem-lock=on` calls `mlockall(MCL_CURRENT | MCL_FUTURE)`. With
  `MCL_FUTURE`, Linux locks each later mapping, and a locked page is
  resident in RAM (`mlockall(2)`).
- `mem-lock=on-fault` adds `MCL_ONFAULT`. Linux locks a page at its
  first fault and does not fill the map (`mlockall(2)`).
- Use `mem-lock=on-fault` to keep the lazy tables with locked memory.
- `MAP_NORESERVE` does not help. It only skips the swap reservation
  (`mmap(2)`).
- Under `mem-lock=on`, a table map can fail past `RLIMIT_MEMLOCK`
  (`mlockall(2)`). Realize then names the table.
- FEMU's own `mlock()` of the data backend covers only the backend range
  (`mlock(2)`). It does not change the FTL tables.

The counters and `mem_limit` count the full table bytes in each case. So
they stay an upper bound, and with `mem-lock=on` they equal what is
resident.

- `backend-pinned` is true when `mlock()` took the whole backend.
- The numbers exclude allocator overhead, GLib internal storage and
  thread stacks.
- A backend that a `femu-cxl-ssd` lends counts at that device, which
  this command does not report.
- Each number is exact while the device is idle. A reply taken under
  I/O can mix numbers of different instants.

```
-> { "execute": "query-femu-memory" }
<- { "return": { "path": "/machine/peripheral/femu0", "mode": "nossd",
     "backend-pinned": false,
     "owners": [
       { "id": "/machine/peripheral/femu0", "kind": "controller",
         "backend": 67108864, "mapping": 0, "media": 0, "values": 0,
         "index": 0, "other": 0 },
       { "id": "/machine/peripheral/femu0/ns1", "kind": "namespace",
         "backend": 0, "mapping": 0, "media": 0, "values": 0,
         "index": 0, "other": 32768 } ],
     "namespaces": [ { "nsid": 1, "mode": "nossd", "attached": true,
                       "owners": [ "/machine/peripheral/femu0",
                                   "/machine/peripheral/femu0/ns1" ] } ] } }
```

## femu-save-data

`femu-save-data` writes a checkpoint of a bbssd or NoSSD device while it
runs. The file has the `persist_file` format: the data, each namespace's
slice and LBA format, the deallocated and uncorrectable blocks, and the LBA
status information. With `persist_ftl=on` the file holds the FTL state too.
A later run loads it with `-device femu,...,persist_file=FILE`. With
`persist_load_only=on` that run never saves the file, so many runs and
devices can start from one checkpoint.

A reader is a device with `persist_load_only=on`. A writer is a device
that saves the file, or a `femu-save-data` to it.

```text
 reader realize
   open FILE.lock (make it with mode 0644 if missing)
     |-- opened ----------------------------> shared lock on FILE.lock
     |-- missing, read-only directory, local file system
     |                          ------------> shared lock on FILE, warning
     |-- missing, read-only directory, network file system
     |                          ------------> realize fails: make FILE.lock
     `-- other error (no read permission) --> realize fails

 writer realize or save
   exclusive lock on FILE.lock
     |-- held by a device -----------------> fails
     `-- taken --> reader lock on FILE?
                     |-- yes ------------------> fails
                     |-- test fails (EACCES) --> fails
                     `-- no -------------------> starts
```

- On a local file system, a checkpoint in a read-only directory needs no
  lock file. The local types are ext2, ext3, ext4, xfs, btrfs, f2fs,
  tmpfs, overlayfs, squashfs and iso9660 (`statfs(2)`).
- A network file system can cache a missing FILE.lock, so a reader there
  could miss a writer. Make an empty FILE.lock with mode 0644 first.
- FEMU makes a lock file with mode 0644, so a second user can share it.
- A lock file that the reader cannot read fails realize. Give it mode 0644.
- A writer needs write access to the directory. It refuses to start while
  a reader holds FILE.lock or FILE.
- The lock is `flock(2)`. On NFS, Linux implements it with byte-range
  locks (`flock(2)`, NOTES), so the NFS server must support locks.
- The lock file is empty. FEMU does not remove it, because a removal lets
  two later users lock two different files.

```text
 {"execute": "femu-save-data", "arguments": {"file": "/vm/femu-ckpt"}}
   pollers and FTL thread pause --> write file.XXXXXX, fsync, rename --> resume
```

The write runs under QEMU's main lock, so the whole QEMU waits for it, not
only this device. Commands queued but not yet run may or may not be in the
file; a completed write is in it. The file must not be the `persist_file`
of another device (its lock file keeps the two apart), a `pel_file`, an
`io_trace`, a name that ends in `.lock`, or a link to nothing. A
`persist_load_only` device cannot save its own checkpoint. A namespace formatted to
another LBA format than `lba_index` cannot take a checkpoint, because a
later run could not load it.
