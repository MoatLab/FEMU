/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Property help text for the femu and femu-subsys devices.
 *
 * Mode names follow femu_mode: OCSSD (0), bbssd (1, black box), NoSSD (2),
 * ZNS (3), CSD (4) and KV (5). CSD builds the bbssd FTL, so the bbssd
 * geometry, timing and FTL properties apply to it; KV uses only the bbssd
 * geometry and NAND timing and runs its own placement and reclaim.
 */
#include "qemu/osdep.h"
#include "femu-props.h"

void femu_describe_class(ObjectClass *oc, const FemuPropDesc *descs)
{
    for (; descs->name; descs++) {
        g_assert(object_class_property_find(oc, descs->name));
        object_class_property_set_description(oc, descs->name, descs->desc);
    }
}

void femu_describe_object(Object *obj, const FemuPropDesc *descs)
{
    for (; descs->name; descs++) {
        g_assert(object_property_find(obj, descs->name));
        object_property_set_description(obj, descs->name, descs->desc);
    }
}

static const FemuPropDesc femu_subsys_descs[] = {
    { "ns_mgmt",
      "Keep one namespace table and one backend in the subsystem, shared by "
      "every controller that names it with subsys=; NoSSD and bbssd "
      "controllers only, and not with fdp" },
    { "nqn",
      "Subsystem name reported as nqn.2019-08.org.qemu:<nqn> by controllers "
      "that share namespaces through this subsystem; unset uses the device "
      "id" },
    { "rotational",
      "Report endurance group 1 as rotational media: the RMEDIA bit of its "
      "namespaces, log 09h EGRMEDIA, log 16h and a fixed Spinup Control "
      "feature; timing does not change; not with fdp, znssd, kvssd or "
      "ocssd namespaces" },
    { "fdp",
      "Enable Flexible Data Placement in endurance group 1 for controllers "
      "that join this subsystem; only bbssd places data by reclaim unit" },
    { "fdp.runs",
      "Reclaim unit size in bytes. BBSSD and CSD accept whole multiples "
      "of a reclaim group superblock. Zero selects one superblock there "
      "and 96 MiB otherwise" },
    { "mem_limit",
      "Startup memory limit in bytes (QEMU size syntax); realize refuses "
      "the subsystem when its FDP reclaim units and handles need more; 0 "
      "(default) sets no limit" },
    { "fdp.nrg",
      "Number of FDP reclaim groups, from 1 to 128; with bbssd a group is "
      "a set of dies (whole channels, or LUNs of one channel), nrg must "
      "divide nchs or be a multiple of it that divides nchs * luns_per_ch, "
      "a logical block must be whole NAND pages, and each group must hold "
      "the whole namespace" },
    { "fdp.nruh",
      "Number of FDP reclaim unit handles (placement handles), from 1 to "
      "fdp.nru and at most 16366; must be set when fdp=on" },
    { "fdp.nru",
      "Number of reclaim units in each reclaim group, from fdp.nruh to "
      "65536; bbssd uses at most one per superblock and needs at least 2 "
      "* fdp.nruh + 1 of them, and the namespace must fit in the units "
      "left once each handle has one open, each Persistently Isolated "
      "handle one to collect into, and forced collection its free ones" },
    { "fdp.isolation_mode",
      "0 makes every reclaim unit handle Persistently Isolated; any other "
      "value makes the last handle Initially Isolated" },
    { NULL, NULL }
};

static const FemuPropDesc femu_ctrl_descs[] = {
    /* mode, capacity and namespaces */
    { "femu_mode",
      "Emulated SSD type: 0 OCSSD (Open-Channel), 1 bbssd (black-box "
      "FTL), 2 NoSSD (no media timing), 3 ZNS, 4 CSD (computational), 5 "
      "KV; other values fail realize" },
    { "mode",
      "the emulated SSD type by name: ocssd, bbssd, nossd, zns (or znssd), "
      "csd or kv (or kvssd); it sets femu_mode, and a femu_mode other than "
      "2 must name the same type; unset (default) leaves femu_mode" },
    { "devsz_mb",
      "Size of the host memory backend in MiB, split across namespaces "
      "unless namespace_sizes is set; bbssd with op_pcent sizes from the "
      "NAND geometry instead" },
    { "memdev",
      "Optional QEMU HostMemoryBackend (memory-backend-ram, "
      "memory-backend-memfd or memory-backend-file) supplying the logical "
      "byte store of at least devsz_mb MiB (or NAND capacity with op_pcent); "
      "shared backends (share=on) are refused with power_loss, "
      "durable_at_done or persist_file; not with backend_reserve=off, "
      "numa_local_memory, cxl_ssd or pure KV namespaces; unset (default) "
      "allocates an internal DRAM backend" },
    { "backend_reserve",
      "Reserve and pin the internal DRAM backing store at realize (on, "
      "default); off maps the internal backing store demand-paged with "
      "MAP_NORESERVE without mlock and reclaims full deallocated host pages "
      "via MADV_DONTNEED; not with memdev or cxl_ssd" },
    { "backend_mode",
      "Logical payload store backend: dram (default, internal DRAM or "
      "memdev), sparse-file (host sparse file via pread/pwrite and "
      "fallocate hole punch on DSM Deallocate; requires backend_file), or "
      "metaonly (zero payload RAM for high-capacity FTL/NAND timing "
      "emulation; reads return zero bytes)" },
    { "backend_file",
      "Host file path backing the logical byte store when "
      "backend_mode=sparse-file; created and sized to devsz_mb at realize; "
      "refused for other backend_mode values" },
    { "mem_limit",
      "Startup memory limit in bytes (QEMU size syntax): realize refuses "
      "the device before an allocation that passes it; counts the retained "
      "bytes query-femu-memory reports, not memory that I/O adds later; "
      "a lazy FTL table counts in full, which is what is resident under "
      "-overcommit mem-lock=on; "
      "not with ZNS, ocssd or cxl_ssd; 0 (default) sets no limit" },
    { "namespaces",
      "Number of namespaces created at boot, 1 to 256; OCSSD supports only "
      "1, and FDP more than 1 only when all are bbssd or all nossd" },
    { "namespace_sizes",
      "Comma-separated size in bytes of each namespace (QEMU size syntax "
      "such as 4G,2G), one non-empty entry per namespace, summing to at most "
      "the backend; unset splits the backend evenly" },
    { "namespace_modes",
      "Comma-separated mode of each namespace from nossd, bbssd, znssd (or "
      "zns), ocssd, csd and kvssd (or kv), one entry per namespace; unset "
      "gives every namespace femu_mode" },
    { "namespace_phls",
      "FDP placement handle list of each namespace: comma-separated entries, "
      "one per namespace, each a ':'-separated list of reclaim unit handle "
      "IDs such as 0:1,,2 (placement handle i selects entry i); needs fdp=on, "
      "and unset gives every namespace every handle" },
    { "op_pcent",
      "Over-provisioning in percent for bbssd: back the device with the "
      "full NAND capacity and expose capacity/(1 + op_pcent/100); 0 keeps "
      "devsz_mb sizing, not with cxl_ssd" },
    { "serial",
      "the subsystem NQN, the OCP hardware component log, and with x-opal "
      "or kpio the MSID and PSID; Identify Controller reports a serial "
      "number FEMU generates" },
    { "pel_file",
      "Host file that keeps the Persistent Event Log and power cycle count "
      "across runs. FEMU locks FILE.lock beside the resolved target until "
      "unplug. Use a new path or a compatible regular file. Names ending "
      "in .lock are reserved" },
    { "persist_file",
      "bbssd, NoSSD: host file that keeps the data and the deallocated "
      "and uncorrectable blocks across runs; realize loads it, unplug or "
      "the end of QEMU saves it (not with persist_load_only). A file of "
      "another mode, size, namespace layout or LBA format fails realize, "
      "and FILE.lock keeps a second user out (readers of persist_load_only "
      "share it). FILE.lock is empty and stays after unplug. Format NVM "
      "keeps the LBA format. The FTL state is kept "
      "only with persist_ftl. Not with namespace_modes, ns_mgmt, shared "
      "namespaces, cxl_ssd, metadata or sanitize_ms" },
    { "rrl",
      "bbssd: Read Recovery Levels (Feature 12h, levels 4, 9 and 15). "
      "With rber_ppb, level 4 (default) recovers as the retry model does; "
      "9 skips soft decode and 15 (Fast Fail) makes one hard decode, and a "
      "codeword they leave uncorrected fails the read. Without rber_ppb a "
      "level changes no read. One controller per subsystem; off (default)" },
    { "io_trace_fua",
      "append FUA and Write Zeroes deallocation bits to extended traces. "
      "Requires io_trace_extended. Default off" },
    { "io_trace_extended",
      "append the placement identifier and retain single deallocation and "
      "zone reset ranges for standalone replay. Requires "
      "io_trace. Default off" },
    { "io_trace",
      "host file for an I/O trace: one CSV line per completed I/O command "
      "(t_submit_ns, t_cqe_ns, sqid, cid, nsid, opcode, slba, nlb, status), "
      "in every mode; the file must not exist; unset (default) is off" },
    { "events_file",
      "host file of timed actions, read at realize: lines '<ms> <action>' "
      "or '<ms>+<window>~<seed> <action>', the action ana=<group>:<state> "
      "(state 1 to 3, needs ana=on), power-loss (needs power_loss=on) or "
      "slow=<ch>:<lun>:<pct> (needs die_slow=on); "
      "times count from the first enable and survive resets; see "
      "query-femu-events; bbssd: lines '@<op>[,ns=N][,lba=A-B]#N <action>' "
      "or '@...%PPM~SEED <action>' select commands; each action has an "
      "effect, except ana= and slow=, which act on time lines only; not "
      "with csd_pause; unset (default) is off" },
    { "events_start",
      "with events_file: when the schedule starts, enable (default) at "
      "the first enable or qmp at the QMP command femu-events-start; "
      "femu-events-stop stops the match counts and the times, and "
      "femu-events-start resumes them; qmp needs events_file; unset "
      "(default) is enable" },
    { "events_log",
      "with command lines in events_file: host file that gets one JSON "
      "line per fault record, appended by a thread of its own; the ring "
      "then keeps the records not yet written, and a full ring drops new "
      "records and counts them; a write error stops the file, not the "
      "run; only a regular file, /dev/null or /dev/full; refused: a file "
      "another femu file uses, also by a hard link, and a file that ends "
      "in a partial line; unset (default) keeps the last "
      "events_max_faults records for query-femu-events" },
    { "events_max_faults",
      "slots of the fault record ring of events_file command lines, 1 to "
      "65536 entries of 216 bytes; allocated only with a command line; "
      "4096 (default)" },
    { "die_slow",
      "bbssd, CSD: on makes the array time of each LUN settable at run "
      "time with the die-slow property or a slow= action of events_file, "
      "for a die that turns slow; one namespace only, not with ns_mgmt, "
      "namespace_modes, subsys or cxl_ssd; query-femu lists slow LUNs; "
      "off (default) adds nothing to the media path" },
    { "die_thermal_tau_ms",
      "Time constant in ms for independent LUN heating and cooling. "
      "Needs die_stats, die_thermal_r and at least one energy price. "
      "Zero disables per-die thermal reporting" },
    { "channel_mw",
      "Per-channel NAND energy admission budget in milliwatts. Needs "
      "die_stats and operation energy costs. Zero disables pacing" },
    { "device_mw",
      "Controller-wide NAND power budget broker in milliwatts across all "
      "namespaces and FTL workers. Requires at least one of energy_read_nj, "
      "energy_prog_nj or energy_erase_nj. Zero disables device pacing" },
    { "channel_hot_k",
      "With channel_mw and die thermal modeling, halve channel power "
      "for a booking on a die at or above this temperature in kelvin" },
    { "die_thermal_r",
      "Die thermal resistance in mK per mW above the configured ambient "
      "temperature. Set with die_thermal_tau_ms" },
    { "die_stats",
      "bbssd: count, per LUN, the array bookings, the ones that waited for "
      "a busy LUN, the wait and the array time, for query-femu kind dies; "
      "not with plane_reads, pe_suspend, read priority, cache reads or bus "
      "timing yet; off (default) adds nothing to the media path" },
    { "persist_load_only",
      "with persist_file: the file is a checkpoint that realize loads and "
      "nothing saves, so each run starts from it. The file must exist. "
      "FILE.lock is made if missing and held shared, so other devices "
      "and QEMU processes can "
      "load the same file, and a device that saves it cannot start. With "
      "no FILE.lock in a read-only directory of a local file system the "
      "device holds the file itself, shared, and warns. The "
      "guest still writes the device; femu-save-data can write another "
      "file. off (default)" },
    { "persist_incremental",
      "with persist_ftl or ZNS, append changed chunks to persist_file "
      "and recover from the last committed index. Exports stay flat" },
    { "persist_ftl",
      "bbssd with mapping=page: persist_file keeps the FTL state too "
      "(mapping, page and block state, lines, write pointer, counters, "
      "and the wear, retention, read reclaim, levelling and RBER state), "
      "so a restarted drive continues as it was; a file of other geometry, "
      "mapping, GC, NAND timing or aging properties fails realize, and so "
      "does a file without FTL state on a device with an aging model. Not "
      "with "
      "FDP or the FTL features whose state it does not keep (realize "
      "names the property); off (default)" },
    { "subsys",
      "ID of a femu-subsys device to join, created before this controller; "
      "needed for FDP, shared namespaces and the Endurance Group log" },
    { "cxl_ssd",
      "ID of a femu-cxl-ssd, listed before this controller, whose memory "
      "and FTL this bbssd controller serves as its one namespace" },

    /* queues, pollers and interrupts */
    { "queues",
      "Number of I/O submission and completion queue pairs, 1 to 2047; "
      "MSI-X vectors are queues + 1" },
    { "entries",
      "Value reported as CAP.MQES (0's based), 1 to 65534; the controller "
      "accepts queues of up to entries + 1 entries" },
    { "max_sqes",
      "Submission queue entry size as a power of two (Identify SQES); "
      "must be 6, 64-byte entries" },
    { "max_cqes",
      "Completion queue entry size as a power of two (Identify CQES); "
      "must be 4, 16-byte entries" },
    { "stride",
      "Doorbell stride (CAP.DSTRD): doorbells are 4 << stride bytes apart, "
      "0 to 12" },
    { "adaptive_batch",
      "Adapt round-robin submission and completion ring bursts to load, "
      "within the host arbitration limit for submissions" },
    { "idle_backoff",
      "After 256 idle sweeps request progressively longer sleeps up to "
      "32 us. Host scheduling can add further wakeup latency" },
    { "poll_mode",
      "Dataplane polling mode: busy (default) spins unconditionally; "
      "adaptive parks idle pollers and the FTL thread on a monotonic "
      "futex/event wait with SQ/CQ EventIdx echo and deadline-aware "
      "wakeups; not with events_file, idle_backoff or x-replay-clock" },
    { "ftl_workers",
      "Number of parallel FTL domain workers (1 to 16; default 1 is "
      "single-threaded). Above 1 partitions static multi-namespace bbssd "
      "domains across persistent worker threads while keeping ring ownership "
      "in the coordinator" },
    { "ftl_shards",
      "Number of parallel stripe-interleaved FTL shards for a single bbssd "
      "namespace (power of two from 1 to 16; default 1 is unsharded). Above "
      "1 partitions channels or LUNs and LBA stripes across independent FTL "
      "worker threads with lock-free single-shard hot-path routing" },
    { "ftl_shard_stripe_kb",
      "Stripe granularity in KiB across FTL shards when ftl_shards > 1 "
      "(power of two from 4 to 4096, multiple of NAND page size; default 64)" },
    { "ftl_inline",
      "Let pollers time eligible reads (default off). Multiple FTL "
      "workers use namespace locks. A single private BBSSD, FDP or ZNS "
      "namespace can time mapped single-page reads on independent "
      "LUNs. Mixed loads may slow down" },
    { "numa_local_memory",
      "Bind the private backend and large anonymous FTL tables to "
      "io_numa_node before first touch. Requires a host NUMA node" },
    { "io_numa_node",
      "Host NUMA node for FTL and poller threads. -1 keeps inherited CPU "
      "affinity. Otherwise assign workers round robin across allowed CPUs "
      "on that node, starting with the FTL thread when present" },
    { "multipoller_enabled",
      "0 runs one poller thread for all I/O queues; 1 runs ceil(queues / "
      "poller_ratio) pollers, each owning a round-robin share of the "
      "queues; other values fail realize" },
    { "poller_ratio",
      "I/O queues per poller thread when multipoller_enabled=1; 0 is "
      "treated as 1, one poller per queue" },
    { "wrr",
      "weighted round robin with an urgent class: CAP.AMS offers it and "
      "the host may set CC.AMS 001b; needs one poller (multipoller_enabled=0, "
      "or poller_ratio of at least queues); off (default) is round robin "
      "only" },
    { "hiops_inline",
      "NoSSD only: performance option, on by default; set off only when "
      "debugging" },
    { "hiops_rawmap",
      "Cache guest-RAM GPA-to-HVA sections at dataplane start for direct "
      "1-or-2 PRP DMA copies (on by default; automatically bypassed under "
      "migratable=on, TCG, vIOMMU, or fuzzing)" },
    { "hiops_dsa",
      "Offload qualifying BBSSD read payload copies asynchronously to Intel "
      "DSA (/dev/dsa/wq* or FEMU_DSA_PCI vfio); falls back cleanly to CPU "
      "memcpy when unavailable (off by default)" },
    { "dsa_min_copy",
      "Minimum read transfer size in bytes eligible for Intel DSA offload "
      "when hiops_dsa=on (default 4096; 0 offloads all sizes)" },
    { "aerl",
      "Asynchronous Event Request Limit (Identify AERL, 0's based): the "
      "controller holds up to aerl + 1 outstanding requests" },
    { "elpe",
      "Error Log Page Entries (Identify ELPE, 0's based): the Error "
      "Information log keeps the newest elpe + 1 entries" },
    { "mdts",
      "Maximum Data Transfer Size as a power of two of the minimum memory "
      "page size (2^(12 + mpsmin + mdts) bytes); 0 means no limit. With "
      "nlbaf 8 or more, 0 or a limit of 4 GiB or more becomes "
      "19 - mpsmin (2 GiB), with a warning" },
    { "io_stages",
      "Time each I/O command in five stages (submit, ftl, hold, "
      "post-delay, total) for the QMP command query-femu-stages; off by "
      "default" },
    { "stage_ns",
      "with io_stages: also time the Read and the write commands of each "
      "NVM or zoned namespace, NSID 1 to 8, apart, in ns; "
      "query-femu-stages returns them with nsid; not with ns_mgmt; off "
      "(default)" },
    { "io_causes",
      "with io_stages: name what each Read or Write waited for on the "
      "media (erase, GC, host program or read, ECC, write buffer, "
      "translation, decode retry); query-femu-stages returns it as causes; bbssd with "
      "the page, dftl, hybrid or fast mapping only; off (default)" },
    { "io_causes_detail",
      "with io_causes: record per-command critical-path and overlapping "
      "dependency edges in a 4096-entry ring returned by "
      "query-femu-stages as dependencies; off (default)" },
    { "intc",
      "Initial Coalescing Disable bit (0 or 1) of the Interrupt Vector "
      "Configuration feature for every vector" },
    { "intc_thresh",
      "Initial aggregation threshold (0's based entries) of the Interrupt "
      "Coalescing feature; coalescing runs when it and intc_time are "
      "non-zero" },
    { "intc_time",
      "Initial aggregation time, in 100 microsecond units, of the Interrupt "
      "Coalescing feature; coalescing runs when it and intc_thresh are "
      "non-zero" },

    /* controller identity and capabilities */
    { "vid",
      "PCI vendor ID, also reported as the Identify Controller PCI Vendor "
      "ID" },
    { "did",
      "PCI device ID of the controller function" },
    { "acl",
      "Abort Command Limit reported in Identify Controller (0's based); "
      "an Abort run with more than acl others queued behind it fails" },
    { "cqr",
      "CAP.CQR: 1 requires physically contiguous queues, 0 allows "
      "PRP-list queues" },
    { "vwc",
      "1 advertises a volatile write cache, which the host can turn off "
      "with feature 06h to stop bbssd buffering writes; 0 advertises none "
      "and refuses feature 06h. Flush drains the bbssd write buffer either "
      "way. On KV with 1, Flush programs the open page of packed values, "
      "and with the cache off each Store programs it; 0 or 1" },
    { "temperature",
      "Composite temperature in kelvin reported by the SMART log and "
      "compared with the temperature threshold feature; default 323 (50 C)" },
    { "mpsmin",
      "CAP.MPSMIN: smallest host memory page size as 2^(12 + mpsmin) bytes; "
      "must not exceed mpsmax" },
    { "mpsmax",
      "CAP.MPSMAX: largest host memory page size as 2^(12 + mpsmax) bytes, "
      "from mpsmin to 15" },
    { "oacs",
      "Optional Admin Command Support; only bit 1 (Format NVM, 0x2) may be "
      "set, and clearing it refuses Format NVM" },
    { "oncs",
      "Optional NVM Command Support bit mask: 0x1 Compare, 0x2 Write "
      "Uncorrectable, 0x4 Dataset Management, 0x8 Write Zeroes, 0x10 "
      "Save/Select, 0x80 Verify, 0x100 Copy; the default 0x19d sets all but "
      "Write Uncorrectable; Timestamp is always added" },
    { "sgl",
      "Advertise and accept address scatter gather lists for data transfer; "
      "OCSSD ignores it" },
    { "cmbsz",
      "Controller Memory Buffer size register; 0 means no buffer, otherwise "
      "the size field times the unit must be a non-zero power of two" },
    { "cmbloc",
      "Controller Memory Buffer location register; with cmbsz set, its BAR "
      "field must be 2 and its offset field 0" },

    /* namespace format and metadata */
    { "nlbaf",
      "Number of LBA formats, 1 to 16 (at most 8 with meta): 512-byte "
      "blocks doubling with each format" },
    { "awupf_lbas",
      "with power_loss: a Write, Write Zeroes or Copy of at most N blocks "
      "that spans pages runs as one transaction, so a cut or a failed "
      "placement finds it all old or all new; AWUN and AWUPF become N - 1; "
      "a power of two from 2 to 65536 that fits MDTS; not with "
      "durable_at_done or err_write_fail_ppm; 0 (default) is one block" },
    { "atomic_write_lbas",
      "Namespace atomic write unit in blocks: NAWUN and the boundary "
      "NABSN become N - 1, from block 0. 0 (default) keeps one block; "
      "else a power of two from 2 to 65536 that fits MDTS at the largest "
      "block size. The power-fail unit stays one block. bbssd and NoSSD "
      "only; refused with power_loss, ns_mgmt, namespace_modes and a "
      "subsystem" },
    { "ps_max_watts",
      "Maximum Power of power state 0 in watts, 1 to 127 (default 25); with "
      "ocp, the lowest valid DSSD power state of C4h and C7h; FEMU does not "
      "cap its modelled power at it" },
    { "fw_slots",
      "number of firmware slots, 1 to 7; 0 (default) means 1, or 3 with ocp; "
      "slot 1 is read only; with 2 or more, Firmware Image Download and "
      "Firmware Commit work and activation needs no reset; not with a "
      "femu-subsys or a CXL device" },
    { "sanitize_ms",
      "bbssd, NoSSD: a Sanitize runs in the background for this many ms; "
      "while it runs, I/O and most admin commands fail with Sanitize In "
      "Progress, and its end sends Sanitize Operation Completed; up to "
      "3600000; not with a femu-subsys or power_loss; 0 (default) finishes "
      "before the command completes" },
    { "sanitize_ops",
      "with Sanitize: also Crypto Erase and Overwrite (SANICAP CES, OWS); not "
      "with power_loss; off (default) offers Block Erase only" },
    { "ana",
      "ANA reporting (Base 2.3, 8.1.1): one ANA group per namespace, log 0Ch, "
      "CMIC bit 3 and the ANA Change notice; the runtime property ana-state "
      "sets a group's state through this controller; must match on every "
      "controller of a femu-subsys; off (default)" },
    { "nvme_mi",
      "NVMe-MI 2.1 over the in-band tunnel: admin NVMe-MI Send (1Dh) and "
      "Receive (1Eh) with Read NVMe-MI Data Structure (00h), health polls "
      "(01h, 02h), Configuration Set and "
      "Get for the health change flags and a 256 byte FRU (VPD Read); "
      "NVMSR 01h and OACS bit 6; not with OC-SSD; must match on every "
      "controller of a femu-subsys ([NVMe-MI](../features/nvme-mi.md)); "
      "off (default)" },
    { "power_limit",
      "with power_states: Power Limit (feature 23h, Base 2.3 8.1.18.6); a "
      "host limit in watts prohibits the power states whose MP is above "
      "it and renumbers the rest; not with persist_file; off (default)" },
    { "ns_wp",
      "bbssd, NoSSD: Namespace Write Protection (feature 84h, Base 2.3 "
      "8.1.17), the No Write Protect and Write Protect states; writes to a "
      "protected namespace fail with Namespace Is Write Protected; not with "
      "FDP, ns_mgmt, shared namespaces, cxl_ssd or persist_file; off "
      "(default)" },
    { "plm",
      "bbssd with rrl and a femu-subsys: NVM Sets for Predictable Latency "
      "Mode (Base 2.3 3.2.2), one set (NVMSETID 1) in Endurance Group 1 "
      "over one namespace; CNS 04h lists it, and Feature 12h takes "
      "NVMSETID 1 only; Features 13h and 14h and logs 0Ah and 0Bh give "
      "host-selected windows; in a Deterministic Window the FTL holds "
      "background work and a forced GC ends the window first (DEAT), and in "
      "a Non-Deterministic Window it collects up to plm_ndwin_lines; needs "
      "femu_mode=1 and mapping=page; not with "
      "namespace_modes, FDP, ocp, gc_pace, streams, tier_mode, cxl_ssd, "
      "power_loss, persist_file or ns_mgmt; "
      "off (default)" },
    { "plm_dtwin_ms",
      "plm: DTWIN Time Maximum (DTWTM) of log 0Ah, in ms, 1 to 3600000; "
      "1000 (default)" },
    { "plm_dtwin_reads",
      "plm: DTWIN Reads Typical (DTWRT) of log 0Ah, in 4 KiB reads, 1 to "
      "2^40; 1048576 (default)" },
    { "plm_dtwin_writes",
      "plm: DTWIN Writes Typical (DTWWT) of log 0Ah, in OWS units (a flash "
      "page without NOWS), 1 to the room of a full NDWIN; a DTWIN ends "
      "(MVEAT) when the writes pass it, or the reads pass plm_dtwin_reads, "
      "or plm_dtwin_ms passes; 0 (default): that room" },
    { "plm_ndwin_ms",
      "plm: NDWIN Time Minimum High (NTWTMH) of log 0Ah, in ms, 0 to "
      "3600000; FEMU reports it as given; 1000 (default)" },
    { "plm_ndwin_min_ms",
      "plm: NDWIN Time Minimum Low (NTWTML) of log 0Ah, in ms, 0 to "
      "plm_ndwin_ms; a Set Features 14h DTWIN completes no earlier than "
      "this after the NDWIN starts, but with plm_ndwin_gc_us above 0 the "
      "30 s hold cap ends the wait first; 0 (default)" },
    { "plm_ndwin_lines",
      "plm: free lines that the NDWIN preparation GC collects up to, from "
      "one above the gc_thres_pcent_high lines to what the user data "
      "leaves free; DTWWT follows it; realize refuses a value out of that "
      "range, or plm when no value fits; 0 (default): gc_thres_lines, kept "
      "in that range" },
    { "plm_ndwin_gc_us",
      "plm: the GC horizon of an NDWIN, in us, 0 to 1000000; GC copies a "
      "page only while its LUNs end within this time of now, so a read "
      "waits for this, a copy and an erase at most; a Set Features 14h "
      "DTWIN then waits for the later of the plm_ndwin_min_ms end and that "
      "GC to reach plm_ndwin_lines and end, or to stall, but never more "
      "than 30 s after the Set 14h; 0: one burst per line freed, and the "
      "Set 14h waits for all media work booked at its arrival; 1000 "
      "(default)" },
    { "sanitize_ns",
      "bbssd, NoSSD with sanitize_ops: Sanitize Namespace (8Ch, Base 2.3 "
      "5.2.23), a crypto erase of one namespace while other namespaces keep "
      "their data, one at a time; log 81h by NSID; not with a femu-subsys, "
      "ns_mgmt, cxl_ssd or persist_file; off (default)" },
    { "cancel",
      "bbssd, NoSSD: Cancel (I/O 18h, Base 2.3 7.1) aborts commands of its "
      "own submission queue, one by CID or all of a namespace; commands "
      "past the FTL step abort at once (CMDA), the others when the step "
      "ends (CEDA); needs mapping=page; not with buffer_size, cxl_ssd, "
      "ocp, power_loss or a femu-subsys; off (default)" },
    { "fused_cw",
      "bbssd, NoSSD: Fused Compare and Write (FUSES bit 0, NVM 1.2 "
      "2.1.3.1); the Write runs only on a match, atomic against other "
      "commands; ACWU from MDTS, at most 1 MiB; not with metadata, x-opal, "
      "cancel, reservations, power_loss, cxl_ssd, streams, namespace_modes, "
      "a femu-subsys, pcie_bandwidth_mbps, pcie_prop_delay_ns or oncs "
      "without Compare; off (default)" },
    { "shared_nand_bus",
      "Share channel reservations across static bbssd, CSD, KVSSD and ZNS "
      "namespaces by channel number. Requires bus timing for each mode. "
      "Off by default" },
    { "parallel_read_kib",
      "BBSSD: minimum KiB per read to run adjacent reads on separate "
      "channel groups concurrently. Zero disables the extra worker" },
    { "ns_channel_groups",
      "Static bbssd namespaces divide nchs into this many equal groups. "
      "Within a group they share channel buses and split luns_per_ch "
      "equally. Zero gives each namespace the full geometry" },
    { "shared_ftl",
      "bbssd: the namespaces share the FTL and NAND array of namespace 1, "
      "each in its own slice of the logical pages, so writes and GC of one "
      "slow the I/O of another; sizes in whole NAND pages; needs "
      "mapping=page; not with a femu-subsys, ns_mgmt, power_loss, "
      "persist_ftl, ns_wp, sanitize_ns or telemetry_da4; off (default)" },
    { "power_states",
      "bbssd, CSD: four power states (Base 2.3, 8.1.18). PS1 and PS2 stretch "
      "NAND array time by throttle_light_pct and throttle_heavy_pct; PS3 is "
      "non-operational, and an I/O command wakes it 5 ms later; Autonomous "
      "Power State Transition (0Ch); not with ocp or a femu-subsys; off "
      "(default) keeps one power state" },
    { "reservations",
      "Reservations (Base 2.3, 8.1.24): Reservation Register, Report, Acquire "
      "and Release, the Host Identifier (81h), Reservation Notification Mask "
      "(82h) and Reservation Persistence (83h) features, and log 80h; ONCS "
      "bit 5; not with Open-Channel; off (default)" },
    { "lockdown",
      "Command and Feature Lockdown: the Lockdown command (24h), log 14h "
      "and OACS bit 10; the host can prohibit most admin commands and "
      "changeable Feature Identifiers on the admin queue until QEMU stops; "
      "not with a femu-subsys; off (default)" },
    { "x-opal",
      "TCG Opal security, experimental and not yet conformant: Security Send "
      "(81h) and Receive (82h), OACS bit 0, Level 0 discovery, ComID 1000h "
      "with STACK_RESET, Admin SP sessions with MSID, SID, PSID, Activate, "
      "Revert and transactions, Block SID and TPER_RESET; the Locking SP "
      "with 8 ranges, GenKey erase, an MBR shadow and the DataStore, "
      "a cryptographic erase in Format NVM (FNA bit 2), "
      "checked on every I/O command ([TCG Opal](../features/tcg-opal.md)); "
      "MSID and PSID are FEMU-MSID- and FEMU-PSID- plus the serial; one "
      "NoSSD or page-mapped bbssd namespace without metadata, not with a "
      "femu-subsys, CXL, CSD, ns_mgmt, power_loss, sanitize_ns, ns_wp or "
      "persist_file; off (default)" },
    { "x-opal-mpa",
      "x-opal: TCG MEK Multiparty Authorization 1.00, experimental: 4 "
      "AccessConditions with InitializeAccessCondition, TestAccessKey, "
      "ChangeAccessKey, EnableAccess and DisableAccess over HPKE (X25519, "
      "HKDF-SHA256, ChaCha20-Poly1305), an ephemeral KEM certificate signed"
      " by an Ed25519 identity certificate, Active and Pending lists on "
      "each K_AES_256 row (2 per key), Level 0 feature 040Ch; emulation "
      "only, not constant time ([TCG Opal](../features/tcg-opal.md)); needs"
      " x-opal; off (default)" },
    { "kpio",
      "TCG Key Per I/O SSC 1.00 on 1 to 4 NoSSD namespaces, one KPIO row "
      "each: the KPIO SP, MEKs "
      "by KMIP 2.1 Import over Security Protocol 03h, Clear MEK, and Read, "
      "Write, Write Zeroes, Compare and Verify with a key tag (CETYPE 1h); "
      "turns off Copy and Write Uncorrectable; Sanitize fails while the "
      "KPIO SP is owned; in a femu-subsys with ns_mgmt=on, one TPer serves "
      "every controller; refused with "
      "x-opal, cxl_ssd, FDP, metadata, "
      "PI, streams or fused_cw; mem_limit counts 8 bytes of key id per block; "
      "persist_file keeps the SP tables, KEKs and key ids "
      "([Key Per I/O](../features/key-per-io.md)); off (default)" },
    { "kpio_tags",
      "kpio: the key tags of each namespace, 1 to 1024; 16 (default)" },
    { "spdm_port",
      "SPDM: messages go to an SPDM responder at this loopback TCP port, "
      "over the transport of spdm_trans; a reset sends GET_VERSION to end "
      "the responder sessions; not with x-fuzz; with spdm_trans=doe it "
      "needs a PCI Express bus and mem_limit counts 2 MiB of mailboxes "
      "([SPDM](../features/spdm.md)); 0 (default) is off" },
    { "spdm_trans",
      "spdm_port: the SPDM transport; doe (default) is PCIe DOE; nvme is "
      "NVMe Security Send and Receive, protocol E8h (DSP0286), for "
      "example with SPDM-Utils, and needs no DOE capability, no PCI "
      "Express bus and no mailboxes" },
    { "x-spdm-timeout-ms",
      "spdm_port: the deadline of one exchange with the responder, 1 to "
      "60000 ms; a late or bad reply closes the socket for good; 1000 "
      "(default)" },
    { "hmb_mb",
      "bbssd with mapping=dftl: ask the host for a Host Memory Buffer of "
      "this many MiB (Identify HMPRE and HMMIN). While the host has it "
      "enabled (Set Features 0Dh), the mapping table lives there: a lookup "
      "costs hmb_ns and reads no translation page. 0 (default) is off" },
    { "hmb_ns",
      "with hmb_mb, ns per mapping lookup in the Host Memory Buffer, the "
      "PCIe round trip; 0 or more (default 1000)" },
    { "crypto_mbps",
      "throughput in MB/s of the inline encryption engine of a "
      "self-encrypting drive; the data a command reads or programs (Read, "
      "Write, Zone Append, Open-Channel vectors, Compare, Verify, "
      "Write Zeroes that programs, "
      "twice for Copy, key-value and memory transfers) passes the one "
      "engine, after the media and the host link; a failed command pays "
      "nothing, and a reset clears the engine; not 0 also offers a "
      "cryptographic erase in Format NVM (FNA bit 2). 0 (default) is off" },
    { "telemetry_da4",
      "report Data Area 4 in the telemetry logs (07h, 08h) when the host "
      "sets ETDAS in Host Behavior Support: one 512-byte counter block per "
      "namespace after the controller block; also the Maximum Created Data "
      "Area field of log 07h; not with FDP; off (default)" },
    { "ocp",
      "bbssd, CSD: report the OCP 2.7 SMART Extended (C0h) and Error "
      "Recovery (C1h) logs behind the OCP UUID; the FEMU C0h counters move "
      "to UUID index 2; not with a femu-subsys; off (default) keeps C0h as "
      "the FEMU counters" },
    { "nand_profile",
      "bbssd, CSD, KV, ZNS: file of a versioned NAND profile (base read, "
      "program and erase times and bus phases), relative to the working "
      "directory; the timing properties it sets must keep their defaults; "
      "unset (default) uses the properties" },
    { "ocp_profile",
      "with ocp=on: 13 letters, A or B, one per OCP 2.7 device profile "
      "setting DP-CFG-1 to DP-CFG-13; unset (default) is BAABABAAAABAB, the "
      "settings FEMU meets; B for DP-CFG-7 turns on Write Uncorrectable; A "
      "for DP-CFG-1, 4, 6, 11 or 13 is refused, and ocp needs lba_index 0" },
    { "perf_hints",
      "bbssd, CSD: report the optimal write and deallocate granularity "
      "(NPWG, NPWA, NPDG, NPDA) as one flash page and NOWS as one stripe, "
      "for the format in use; off (default) reports 0 (one block). "
      "Refused with FDP and ns_mgmt" },
    { "lba_index",
      "LBA format the namespaces boot with, below nlbaf; ZNS needs a block "
      "size of 4 KiB or less" },
    { "extended",
      "1 boots with metadata interleaved with the data (extended LBAs); "
      "needs bit 0 of mc; 0 or 1" },
    { "meta",
      "Metadata bytes per logical block, NoSSD and bbssd only, not with FDP, "
      "dpc or dps; each format is then also offered with metadata" },
    { "mc",
      "Metadata Capabilities bit mask: bit 0 interleaved (extended LBAs), "
      "bit 1 separate buffer; required when meta is set" },
    { "pi",
      "Offer end-to-end protection information types 1 to 3, in the last 8 "
      "bytes of metadata, when meta is at least 8 bytes, and allow Format "
      "and Create to select them; not with power_loss or cxl_ssd" },
    { "pci_pm",
      "a PCI Power Management capability (D0, D3hot) with "
      "No_Soft_Reset: outside D0 the PCI core turns the BARs off, and "
      "back in D0 the controller keeps its state; off (default) has no "
      "PM capability" },
    { "sriov_max_vfs",
      "PCIe SR-IOV maximum Virtual Functions exposed by this PF (0 to 64); "
      "0 (default) disables SR-IOV. Requires a PCIe root port" },
    { "sriov_vq_flexible",
      "SR-IOV flexible I/O queue pool shared by the PF and VFs. PF changes "
      "take effect at function reset. 0 (default) uses sriov_max_vfs * 4" },
    { "sriov_vi_flexible",
      "SR-IOV flexible MSI-X vector pool shared by the PF and VFs. PF "
      "changes take effect at function reset. 0 (default) uses "
      "sriov_max_vfs * 2" },
    { "sriov_vf_nsids",
      "Colon-separated distinct PF namespace IDs, one per VF in order. "
      "Requires fixed namespaces without a subsystem. Omit to share all" },
    { "sriov_vf_bw_mbps",
      "SR-IOV optional per-VF bandwidth cap in MB/s; 0 (default) is "
      "unlimited" },
    { "migratable",
      "Allow QEMU VMState live migration and savevm/loadvm of this FEMU "
      "controller (transfers BAR0, queues, backing store, and BBSSD FTL "
      "state including logical maps, after a flush). Requires updated "
      "peers and a fixed LBA format. Off (default) installs a "
      "migration blocker" },
    { "mig_async_events",
      "Send event state even when empty. Pending events are automatic. Requires "
      "migratable=on and an updated receiver" },
    { "mig_stream_v3",
      "Use 64-bit FTL lengths with ordered, checksummed batches. Set on "
      "both peers for sparse sections above 64 MiB or aggregate FTL "
      "payloads of 4 GiB or larger. Requires mig_file_staging=on" },
    { "mig_file_staging",
      "Stage incoming FTL metadata in a temporary file on Linux. Enable "
      "on both peers for VMState payloads larger than 64 MiB. Requires "
      "migratable=on" },
    { "nvme_live_mig",
      "Enable NVMe 2.1/2.2 TP4159/TP4118 hardware live migration Admin "
      "opcodes: Controller Data Queue (45h, UDMQ dirty-LBA tracking), "
      "Migration Send (41h) and Migration Receive (42h)" },
    { "pif",
      "with pi: the protection information guard; 0 (default) is the "
      "16-bit CRC with 8-byte tuples, 1 is the 32-bit CRC-32C with 16-byte "
      "tuples, 2 is the 64-bit CRC with 16-byte tuples and 48-bit reference "
      "tags (CTRATT.ELBAS, CNS 05h); 1 and 2 need meta of 16 or more, and "
      "Copy is refused on those namespaces" },
    { "nvme_spec_profile",
      "NVMe Base specification version reported in VS and Identify Controller "
      "(VER); '2.3' (default, 0x00020300) or '2.4' (0x00020400); refused on "
      "OCSSD" },
    { "dpc",
      "Data Protection Capabilities reported in Identify Namespace when pi "
      "is off; must be 0 with meta, and bit 3 (first 8 bytes) is refused "
      "except on OCSSD" },
    { "dps",
      "Data Protection Type Settings reported in Identify Namespace; a "
      "non-zero value needs 8 bytes of metadata, which meta refuses, so "
      "leave it 0 and use pi" },
    { "ms",
      "No effect, kept for compatibility; meta sets the metadata size. A "
      "value other than the default warns at realize" },
    { "ms_max",
      "No effect, kept for compatibility; OCSSD 2.0 reports a single LBA "
      "format. A value other than the default warns at realize" },
    { "dlfeat",
      "No effect, kept for compatibility; Identify Namespace always reports "
      "DLFEAT 0x9 (deallocated blocks read as zeroes). A value other than "
      "the default warns at realize" },

    /* namespace management, streams and power loss */
    { "ns_mgmt",
      "Enable Namespace Management and Attachment on a standalone NoSSD "
      "or bbssd controller whose namespaces all run femu_mode with dps 0, "
      "otherwise it stays off without an error; with a shared subsystem "
      "use femu-subsys ns_mgmt" },
    { "bbssd_ns_limit",
      "Most bbssd namespaces that may be allocated with ns_mgmt, including "
      "detached ones, 1 to 256 and at least namespaces; each has its own "
      "FTL" },
    { "streams",
      "Enable the Streams directive; bbssd separates streams per FTL page "
      "(SWS) and needs page or dftl mapping, NoSSD has no placement "
      "effect; not with FDP or a shared subsystem" },
    { "streams_lru",
      "With Streams, keep recently written stream identifiers open "
      "when all eligible placement slots are in use" },
    { "fdp_wear_scan",
      "With FDP, choose the lowest sampled erase count among this many "
      "free units of the same group and media type, 0 to 64 units" },
    { "streams.max",
      "Number of stream slots with streams=on, 1 to 32; bbssd reserves "
      "streams.max + 1 lines for them" },
    { "power_loss",
      "bbssd: roll back writes still in the write buffer on a simulated "
      "power cut and enable simulate-power-loss; needs buffer_size > 0, "
      "page-aligned namespaces and whole LBAs per NAND page. "
      "Use vwc=1 for volatile buffering. "
      "Restores metadata and PI with the data. Excludes ns_mgmt, "
      "namespace_modes and cxl_ssd. A subsystem requires single-namespace "
      "FDP without durable_at_done, awupf_lbas, plp, sdc or events_file" },
    { "plp",
      "with power_loss: power-loss protection; a cut writes the buffer "
      "back, FUA and Flush complete without the media, and vwc=0 keeps the "
      "buffer; C0h reports plp_health as Capacitor Health; with ocp=on it "
      "needs vwc=0; not with durable_at_done or rain_parity; off (default)" },
    { "plp_health",
      "with plp: hold-up energy at realize in percent, 0 to 65534; below 1 "
      "the check at enable and every C6h minutes (default 15) fails the "
      "protection; 120 (default)" },
    { "plp_fail_mode",
      "with plp: what a failed protection does, rom (default, writes fail "
      "82h), wtm (write-through) or normal; sets the C2h factory value, "
      "and ocp DP-CFG-6 B needs rom; Critical Warning bit 4 and a SMART "
      "event in every mode" },
    { "sdc",
      "with power_loss: media faults that leave wrong data, drawn as each "
      "page of a write goes in (sdc_ppm, sdc_kind); a spoiled block reads "
      "back with 81h under e2e_check, else wrong data with success; not "
      "with durable_at_done, persist_file or awupf_lbas; off (default)" },
    { "sdc_ppm",
      "with sdc: faults per million page installs, drawn from sdc_seed; "
      "0 (default) injects only through x-sdc" },
    { "sdc_kind",
      "with sdc: flip (one bit), lost (the old data stays), misdirect (the "
      "data lands in the next page) or mix (default, one of the three)" },
    { "sdc_seed",
      "with sdc: seed of the fault draws, in the FTL's command order; "
      "1 (default)" },
    { "e2e_check",
      "with sdc: the internal LBA and version check (OCP E2E-5); a read of "
      "a spoiled block fails with 81h and counts in C0h Detected Errors; "
      "off returns the wrong data with success; on (default)" },
    { "durable_at_done",
      "with power_loss: a written page is durable when its NAND program "
      "ends, not when it is booked; a cut restores the pages whose program "
      "had not ended, Flush, cache disable and shutdown wait for the last "
      "program; on a namespace with metadata, Copy and Write Zeroes "
      "without Deallocate fail with Invalid Field; not with mp_program, "
      "pe_suspend, read_prio, prog_pass2_ns, die_parity, rain_parity, ns_wp "
      "or sanitize_ns; off (default)" },
    { "ready_ms",
      "time from CC.EN to CSTS.RDY in ms of guest time, below 7500; admin "
      "commands queued before ready run then; 0 (default) is ready at once" },
    { "shutdown_ms",
      "time in ms of guest time CSTS.SHST reads 01b (in progress) after a "
      "shutdown, below 5000; the shutdown work is done before it; 0 "
      "(default) is complete at once" },
    { "recovery_ms",
      "time from CC.EN to CSTS.RDY for the first start after a power cut, "
      "in ms, 0 or ready_ms to 7499; 0 (default) uses ready_ms" },

    /* geometry: bbssd, CSD and KV */
    { "secsz",
      "bbssd, CSD, KV: sector size in bytes, greater than 0" },
    { "secs_per_pg",
      "bbssd, CSD, KV: sectors per NAND page, 1 to 256" },
    { "pgs_per_blk",
      "bbssd, CSD, KV: pages per NAND block, 1 to 65536, at most 512 with "
      "nand_cell_type" },
    { "blks_per_pl",
      "bbssd, CSD, KV: blocks per plane, 1 to 65536; also the number of "
      "lines (superblocks)" },
    { "pls_per_lun",
      "bbssd, CSD, KV: planes per LUN, 1 to 16" },
    { "luns_per_ch",
      "bbssd, CSD, KV: LUNs (dies) per channel, 1 to 128" },
    { "nchs",
      "bbssd, CSD, KV: number of channels, 1 to 4096; the total sector count "
      "must fit in a signed 32-bit integer" },

    /* NAND timing: bbssd, CSD and KV */
    { "pg_rd_lat",
      "bbssd, CSD, KV: NAND page read time in ns when nand_cell_type is 0" },
    { "pg_wr_lat",
      "bbssd, CSD, KV: NAND page program time in ns when nand_cell_type is "
      "0" },
    { "blk_er_lat",
      "bbssd, CSD, KV: NAND block erase time in ns when nand_cell_type is "
      "0" },
    { "ch_xfer_lat",
      "Channel transfer time per page in ns: the data phase for bbssd, CSD "
      "and KV when pg_xfer_lat is 0, and the OCSSD transfer time with "
      "oc12_channel_timing or oc20_channel_timing" },
    { "cmd_addr_lat",
      "bbssd, CSD, KV: command and address phase on the channel bus in "
      "ns; the bus is modelled only when this, pg_xfer_lat (or "
      "ch_xfer_lat) or status_lat is non-zero" },
    { "pg_xfer_lat",
      "bbssd, CSD, KV: page data transfer phase on the channel bus in ns; "
      "0 uses ch_xfer_lat" },
    { "status_lat",
      "bbssd, CSD, KV: status read phase on the channel bus in ns" },
    { "onfi_mode",
      "bbssd, CSD, KV: ONFI 6.0 NV-LPDDR4 timing mode 0 to 26; the channel "
      "bus phases then follow the spec for that mode and pg_rd_lat, "
      "pg_wr_lat and blk_er_lat stay the array times; -1 (default) is off. "
      "Refused with cmd_addr_lat, pg_xfer_lat, ch_xfer_lat, status_lat, "
      "pe_suspend or read_prio" },
    { "onfi_mts",
      "bbssd, CSD, KV: with onfi_mode, the page payload rate in MT/s in "
      "place of the mode's own rate, 1 to 100000; 0 (default) uses the mode" },
    { "onfi_spare_bytes",
      "bbssd, CSD, KV: with onfi_mode, the spare bytes moved with each page "
      "on the bus; the page on the bus must be an even number of bytes; 0 "
      "(default) moves the data bytes only" },
    { "onfi_tccs_ns",
      "bbssd, CSD, KV: with onfi_mode, tCCS in ns from a datasheet, paid "
      "before a data out when several LUNs share a channel and per plane of "
      "a multi-plane read; ONFI 6.0 gives no value, so 0 (default) pays "
      "nothing" },
    { "onfi_sca",
      "bbssd, CSD, KV: with the ONFI profile, non-zero selects the SCA "
      "protocol (ONFI 6.0 Section 5): commands, addresses and status use a "
      "separate CA bus, and the channel bus carries only the data bursts; "
      "0 (default) is the conventional protocol" },
    { "onfi_cache_read",
      "bbssd, CSD: with the ONFI profile, non-zero reads the pages of one "
      "read command that land on one LUN as a read cache sequence "
      "(31h, 00h-addr-31h, 3Fh; ONFI 6.0 Section 6.15), or as plain reads "
      "when the sequence would end later on an idle LUN. Refused with "
      "mp_read, mapping=dftl and read_cache_mb; 0 (default) is off" },
    { "onfi_bus_guards",
      "bbssd, CSD, KV: with the ONFI profile, enforce reservation-aware "
      "target selection turnaround guards (conventional tCS 20 ns, SCA "
      "bi-directional CA_CE# 65 ns across predecessor and successor windows) "
      "and decoupled SCA 12h/SCE/DQ/SCT/10h program scheduling with flexible "
      "tSCD; off (default)" },
    { "onfi_param_page",
      "bbssd, CSD, KV: path of an ONFI 6.0 parameter page image (256 bytes "
      "per copy, CRC checked, redundant copies tried). It turns the ONFI "
      "profile on, gives the mode when onfi_mode is -1, and sets the spare "
      "bytes and address cycles. Realize refuses a page whose geometry, "
      "features or modes do not match the device; unset (default) uses none" },
    { "tplpbsy",
      "bbssd, CSD: busy time in ns between the planes of a multi-plane "
      "program; only with mp_program, and a value without it warns at "
      "realize. Negative is refused" },
    { "tplrbsy",
      "bbssd, CSD: busy time in ns between the planes of a multi-plane "
      "read; only with mp_read, and a value without it warns at realize. "
      "Negative is refused" },
    { "mp_program",
      "bbssd, CSD: non-zero charges programs of the same page on several "
      "planes of a LUN as one multi-plane command (one array time); needs "
      "pls_per_lun > 1 and no FDP, and warns at realize otherwise" },
    { "mp_read",
      "bbssd, CSD: non-zero charges host reads of the same page on several "
      "planes of a LUN as one multi-plane command (one array time); needs "
      "pls_per_lun > 1 and no FDP, and warns at realize otherwise" },
    { "plane_first",
      "bbssd, CSD: non-zero makes write pointers fill the planes of a LUN "
      "before the next channel, so consecutive pages form one multi-plane "
      "program with mp_program; needs pls_per_lun > 1 and no FDP, and "
      "warns at realize otherwise" },
    { "tplebsy",
      "bbssd, CSD, KV: busy time in ns between the planes of a "
      "multi-plane erase, which garbage collection issues when "
      "pls_per_lun > 1" },
    { "trcbsy",
      "bbssd, CSD: tRCBSY in ns, the busy time of each copy in a read "
      "cache sequence; only with onfi_cache_read, and a value without it "
      "warns at realize. 0 (default) takes 3000, the ONFI 6.0 typical "
      "value. Negative is refused with onfi_cache_read" },
    { "trim_lat_ns",
      "bbssd, CSD: time in ns charged per Dataset Management deallocate "
      "range, with or without FDP" },
    { "pe_suspend",
      "bbssd, CSD, KV: non-zero lets a read suspend a program or erase on "
      "its LUN instead of waiting for it to finish; with a tier_mode a "
      "read waits for the fold work of the pSLC tier; with buffer_size a "
      "Flush waits for the moved programs, and a read waits for the work "
      "booked before a Flush" },
    { "tsusp_ns",
      "bbssd, CSD, KV: overhead in ns added to a read that suspends a "
      "program or erase, 0 or more" },
    { "pe_suspend_max",
      "bbssd, CSD, KV: with pe_suspend, the suspensions one program or "
      "erase allows; a read past them waits for it; 0 (default) allows any" },
    { "suspend_max_shift_ns",
      "bbssd, CSD, KV: with pe_suspend, maximum cumulative shift in ns one "
      "in-flight program or erase budget may absorb before further "
      "preempting reads wait; 0 (default) sets no shift cap" },
    { "tresume_ns",
      "bbssd, CSD, KV: with pe_suspend, ns added to a suspended program or "
      "erase each time it resumes, 0 or more (default 0)" },
    { "read_prio",
      "bbssd, CSD, KV: non-zero lets a read go ahead of the programs and "
      "erases queued on its LUN; it waits only for the one that runs. "
      "Plain channel model only (no bus phases or ONFI)" },
    { "read_bypass_max",
      "bbssd, CSD, KV: with read_prio, maximum consecutive reads that may "
      "overtake queued programs or erases on a LUN before yielding to the "
      "head queued operation; 0 (default) allows any" },
    { "nand_preempt_policy",
      "bbssd, CSD, KV: pairwise preemption rule for pe_suspend and "
      "read_prio: legacy (default) lets any read suspend or bypass; host "
      "lets host reads suspend non-host P/E and bypass queued P/E while "
      "blocking non-host reads from preempting host P/E; sq-priority "
      "requires strict NVMe SQ priority > for active suspend and >= for "
      "queued bypass" },
    { "prog_mode",
      "bbssd, CSD: NAND wordline program discipline: page (default) "
      "programs one page per booking (or two-pass when prog_pass2_ns > 0); "
      "two-pass requires prog_pass2_ns > 0; oneshot-buffered assembles "
      "multi-bit wordline pages per frontier in controller SRAM before "
      "booking full-wordline data-in and one group program; oneshot-latched "
      "books per-component bus data-in plus oneshot_latch_ns into bounded "
      "die page latches and confirms group tPROG when the wordline fills or "
      "seals; pSLC lines and FDP pSLC units resolve to 1 page per wordline" },
    { "oneshot_prog_ns",
      "bbssd, CSD: with prog_mode=oneshot-buffered or oneshot-latched, "
      "explicit array program time in ns for a one-shot wordline group; "
      "0 (default) uses pg_wr_lat or the cell table's full-sequence "
      "upper-page program latency" },
    { "oneshot_latch_ns",
      "bbssd, CSD: with prog_mode=oneshot-latched, per-component internal "
      "die page-latch transfer overhead in ns after channel data-in "
      "(default 0)" },
    { "oneshot_flush_ms",
      "bbssd, CSD: with prog_mode=oneshot-buffered or oneshot-latched, "
      "quiet age in ms after which an open partial wordline is automatically "
      "sealed; 0 (default) leaves open wordlines until filled or explicitly "
      "flushed/closed" },
    { "prog_pass2_ns",
      "bbssd, CSD: time in ns of the fine program pass of a wordline; the "
      "program time is the coarse pass. The fine pass runs on the die when "
      "prog_pass2_lag later wordlines of the block are programmed, or when "
      "the block fills; until then a read of the wordline comes from the "
      "controller buffer. 0 (default) is one pass" },
    { "prog_pass2_lag",
      "bbssd, CSD: with prog_pass2_ns, the wordlines programmed after one "
      "before its fine pass, 1 to 16; 0 (default) means 1" },
    { "pass2_stage_pages",
      "bbssd, CSD: with prog_pass2_ns, maximum coarse-pass pages held in the "
      "staging buffer awaiting fine-pass completion before new programs "
      "stall; 0 (default) leaves staging unbounded" },
    { "die_parity",
      "bbssd, CSD: non-zero books one parity program per full stripe, one "
      "page per die at a plane and page index, on a die that rotates with "
      "the page; it costs die time and counts in WAF, not space. Needs two "
      "dies and mapping=page; not with mp_program, mp_read, "
      "onfi_cache_read, gc_copyback, rber_ppb, KV, namespace_modes or FDP. "
      "0 (default) is off" },
    { "rain_parity",
      "bbssd, CSD: 1 keeps one parity page in each stripe of a line (one "
      "page per die at a plane and page index), as RAIN on a datacenter "
      "drive: the parity page rotates over the dies and takes space, so "
      "the spare space drops by one die in N and WAF counts one parity "
      "program per N - 1 data pages. A failed die (failed_die) is out of "
      "every line opened after it fails, and its pages read from the other "
      "dies of their stripe. Dies fail one at a time: a new failure needs "
      "the lines from before the last one moved (rain_rebuild), and two "
      "members left. Needs two to 1024 dies (three with "
      "failed_die) and mapping=page; not with die_parity or what it "
      "refuses, prog_pass2_ns, wl_spread, pd_open_close_sec, Streams, "
      "durable_at_done, gc_pace, persist_ftl or the pSLC tier. With "
      "blk_pe_limit, a failed die takes no erase and leaves the wear "
      "counts, and Available Spare is the lower of the wear and RAIN "
      "spare. 0 (default) is off" },
    { "rain_rebuild",
      "bbssd, CSD: with rain_parity, each write moves at most one line "
      "opened before the last die failure into a line without that die, "
      "when lines are to spare; off (default): only GC moves them" },
    { "rain_read_only",
      "bbssd, CSD: with rain_parity, a die failure that leaves too little "
      "spare (Available Spare 0, or no room for GC) is accepted and the "
      "media goes read-only, as at the end of life; no new die fails after "
      "that. The end-of-life reserve is sized for a line of two dies. Needs "
      "eol_read_only=on and its mdts bound; not with "
      "buffer_size, iu_pages above 1, nand_bad_blocks, cxl_ssd or more than "
      "one namespace. Off (default): such a failure is refused" },
    { "rain_loss",
      "bbssd: with rain_read_only, a die failure is accepted while lines "
      "from before the last one still hold data. A stripe that then has two "
      "failed members loses its data pages on the failed dies: their "
      "allocated blocks read Unrecovered Read Error until a write, Get LBA "
      "Status lists them, and each failed read adds a media error. Not with "
      "persist_file. Off (default): such a failure is refused" },
    { "parity_xor_ns",
      "bbssd, CSD: with die_parity or rain_parity, controller time in ns "
      "before each "
      "parity program and added to a read of the failed die; 0 (default)" },
    { "failed_die",
      "bbssd, CSD: with die_parity or rain_parity, the die (channel * "
      "luns_per_ch + LUN) "
      "that has failed: a host read there reads the other dies of its "
      "stripe in parallel; -1 (default) is none" },
    { "inject_die",
      "bbssd, CSD: with ocp=on, the die (channel * luns_per_ch + LUN) that "
      "OCP event injection 0016h (NAND Die Offline) takes offline; with "
      "rain_parity, accepted while each live stripe keeps one lost member "
      "at most; 0 (default)" },
    { "nand_tiers",
      "bbssd physical lines by cell type in increasing density order, "
      "e.g. slc:16+tlc:80+qlc:160 totaling blks_per_pl. Hot data takes "
      "the lowest density first, cold data the highest" },
    { "nand_cell_type",
      "bbssd, CSD, KV: 0 uses the flat pg_rd_lat, pg_wr_lat and blk_er_lat; "
      "1 SLC, 2 MLC, 3 TLC or 4 QLC uses built-in per-page-type timing "
      "(other values fall back to 0)" },
    { "cell_pages",
      "bbssd, CSD, KV: bits per cell (pages per wordline) for the "
      "pgtype_lat model, 0 to 5; 0 with pgtype_lat means 3" },
    { "pgtype_lat",
      "bbssd, CSD, KV: non-zero scales the program time by page type "
      "(lower to upper) using cell_pages, when nand_cell_type is 0" },

    /* reliability and wear */
    { "ecc_step_ns",
      "bbssd, CSD, KV: extra read time in ns per ECC tier, one tier per "
      "750 erases of the block plus one per ecc_retention_sec of data "
      "age, at most 4 tiers; 0 turns the model off" },
    { "ecc_retention_sec",
      "bbssd, CSD, KV: data age in seconds that adds one ECC tier, with "
      "ecc_step_ns; 0 counts wear only" },
    { "rber_ppb",
      "bbssd: fresh raw bit error rate of host reads in parts per 10^9; "
      "it adds read-retry and soft decode time to host reads, and a "
      "codeword that no decode corrects fails the read with Unrecovered "
      "Read Error. 0 (default) turns the model off. At most 10^9; refused "
      "with bus "
      "phase or ONFI timing, pe_suspend, read_prio, mp_read, onfi_cache_read, "
      "gc_copyback, ecc_step_ns, the pSLC tier and cxl_ssd" },
    { "rber_timing_only",
      "bbssd with rber_ppb: on lets a read whose codeword no decode "
      "corrects pass, charging only the time (the earlier rule); levels 9 "
      "and 15 of rrl still fail it. Off (default): it fails with "
      "Unrecovered Read Error" },
    { "rber_pe_double",
      "bbssd with rber_ppb: block erases that double the raw bit error "
      "rate; 0 (default) leaves wear out" },
    { "rr_depth_ns",
      "With rber_ppb, extra hard decode ns per remaining codeword per "
      "retry depth, at most 10000000 ns" },
    { "rber_age_temp_k",
      "With rber_age_double_sec, kelvin above 300 K per doubling of "
      "aging rate over the last 64 temperature changes, "
      "capped at 10 doublings" },
    { "rber_age_pe",
      "With rber_age_double_sec, erases per additional unit of age "
      "acceleration from block wear" },
    { "rber_age_double_sec",
      "bbssd with rber_ppb: data age in seconds that doubles the raw "
      "bit error rate, from the line close, or the first program with "
      "pd_open_age; 0 (default) leaves age out" },
    { "rber_read_double",
      "bbssd with rber_ppb: block reads since its erase that double the "
      "raw bit error rate; 0 (default) leaves read disturb out" },
    { "rber_write_temp_c",
      "bbssd with rber_ppb: program temperature in Celsius (0 to 125) for "
      "cross-temperature Vth-shift RBER modelling with rber_read_temp_c; "
      "0 (default) disables cross-temperature shift" },
    { "rber_read_temp_c",
      "bbssd with rber_ppb: read temperature in Celsius (0 to 125) paired "
      "with rber_write_temp_c (every 15 C delta doubles RBER); 0 disables" },
    { "ldpc_soft_steps",
      "bbssd with rber_ppb: additional progressive soft-decision RVC "
      "sensing steps (0 to 8) executed on soft decode; 0 (default) off" },
    { "ldpc_soft_step_ns",
      "bbssd with rber_ppb: extra controller ns per progressive soft RVC "
      "sensing step (0 to 10000000); 0 (default) adds media pass only" },
    { "ecc_cw_bytes",
      "bbssd with rber_ppb: data bytes per ECC codeword, 256 or more; "
      "it divides the page into 16 codewords or fewer" },
    { "ecc_hard_bits",
      "bbssd with rber_ppb: bit errors per codeword that hard decode "
      "corrects, 1 to 1024" },
    { "ecc_soft_bits",
      "bbssd with rber_ppb: bit errors per codeword that soft decode "
      "corrects, ecc_hard_bits to 1024; 0 turns soft decode off" },
    { "rr_steps",
      "bbssd with rber_ppb: read-retry steps before soft decode, 0 to "
      "16; each step is one more page read" },
    { "rr_gain",
      "bbssd with rber_ppb: each retry step divides the reducible part "
      "of the error mean by this, 2 to 16" },
    { "rr_floor_pct",
      "bbssd with rber_ppb: percent of the error mean that no retry "
      "removes, 0 to 100" },
    { "rr_soft_senses",
      "bbssd with rber_ppb: page reads of one soft decode, 0 to 8" },
    { "rr_set_ns",
      "bbssd with rber_ppb: controller setup before each retry read in ns, "
      "0 to 10000000" },
    { "ecc_hard_cw_ns",
      "bbssd with rber_ppb: ns per codeword processed on each hard "
      "decode attempt, 0 to 10000000" },
    { "ecc_soft_cw_ns",
      "bbssd with rber_ppb: ns per codeword reaching soft decode in "
      "addition to rr_soft_ns per page, 0 to 10000000" },
    { "rr_soft_ns",
      "bbssd with rber_ppb: controller time in ns of one soft decode, "
      "at most 10^7; it does not hold the LUN" },
    { "rber_seed",
      "bbssd with rber_ppb: seed of the decode outcome generator; the "
      "same seed and trace give the same counts" },
    { "vth_tracker",
      "bbssd with rber_ppb: threshold-voltage read-retry tracker mode: "
      "off (default), online (per-block EMA retry step), or oracle "
      "(lower-bound zero-retry ideal)" },
    { "ldpc_decoders",
      "bbssd with rber_ppb: finite shared LDPC decoder count (0 to 64); "
      "when non-zero, retry and soft decodes queue on the earliest free "
      "decoder; 0 (default) disables decoder contention" },
    { "pd_edge_wls",
      "bbssd, CSD, KV: program disturb, bottom wordlines of each block whose "
      "reads take pd_edge_tiers more ECC tiers; set with pd_edge_tiers and "
      "ecc_step_ns; 0 (default) turns the term off. A wordline is "
      "the pages per wordline of nand_cell_type (else the effective "
      "cell_pages, 3 with pgtype_lat, else 1) contiguous pages" },
    { "pd_edge_tiers",
      "bbssd, CSD, KV: program disturb, ECC tiers added to a read of a "
      "pd_edge_wls wordline, 0 to 4, under the shared tier cap; chosen "
      "values for sensitivity studies, not fitted to error rates" },
    { "pd_open_tiers",
      "bbssd, CSD, KV: program disturb, ECC tiers added to a read of a block "
      "that is only part programmed, 0 to 4, under the shared tier cap; "
      "needs ecc_step_ns; 0 (default) turns the term off" },
    { "pd_open_age",
      "bbssd, CSD, KV: data age for the ECC age tiers counts from the first "
      "program of the line instead of the line close, so open data ages "
      "too; one time per line; needs ecc_step_ns and ecc_retention_sec; "
      "off (default)" },
    { "pd_open_read_limit",
      "bbssd, CSD, FDP: program disturb, reads of a part-programmed block "
      "that queue its line or reclaim unit; the next Write rewrites it, "
      "after it seals a frontier line or retires a frontier unit with its "
      "free pages unprogrammed; not above a non-zero "
      "read_reclaim_limit; 0 (default) turns it off" },
    { "pd_open_close_sec",
      "bbssd, CSD, FDP: program disturb, seconds of device time (age_scale) "
      "a frontier line or reclaim unit may stay open after its first "
      "program; the next request pads its free pages and closes it; under "
      "FDP the handle gets a fresh unit and event 1h; 0 (default) turns it "
      "off" },
    { "pe_cycles_rated",
      "bbssd, CSD, KV, ZNS: rated program/erase cycles used for SMART "
      "Percentage Used; 0 takes the rating of nand_cell_type (ZNS: "
      "zns_flash_type), or reports none" },
    { "nand_bad_blocks",
      "bbssd, CSD, KV: blocks marked bad at start, capped at the block "
      "count, which lowers SMART Available Spare" },
    { "blk_pe_limit",
      "bbssd, CSD, also FDP: mean program/erase cycles a block survives "
      "before it wears out; 0 (default) turns wear-out off. When no block "
      "can replace a worn-out one, the media goes read-only (eol_read_only). "
      "Under FDP a worn-out block retires its reclaim unit. With "
      "rain_parity, retirement keeps the lines the namespace needs at the "
      "line size after the last die failure" },
    { "blk_pe_spread",
      "bbssd, CSD, also FDP: how far each block's limit varies from "
      "blk_pe_limit, in percent, 0 to 90" },
    { "blk_pe_seed",
      "bbssd, CSD, also FDP: seed of the per-block erase limits; one seed "
      "gives the same limits on every run" },
    { "blk_early_ppm",
      "bbssd, CSD, also FDP: blocks per million in an early-life cohort, "
      "whose erase limit is at most blk_early_pe; needs blk_pe_limit; 0 "
      "(default) turns it off" },
    { "blk_early_pe",
      "bbssd, CSD, also FDP: erase limit bound of the early-life cohort "
      "(blk_early_ppm), 1 or more" },
    { "erase_fail_ppm",
      "bbssd, CSD: erases per million that fail and kill the block; a spare "
      "replaces it, or its line retires. Needs blk_pe_limit and "
      "eol_read_only=on; synthetic, with no measured rate behind it" },
    { "energy_read_nj",
      "bbssd, CSD, KV: energy of one plane read in nJ, for the energy total "
      "in log page C0h; 0 (default) gives no figure" },
    { "energy_prog_nj",
      "bbssd, CSD, KV: energy of one plane program in nJ, for the energy "
      "total in log page C0h; 0 (default) gives no figure" },
    { "energy_erase_nj",
      "bbssd, CSD, KV: energy of one plane erase in nJ, for the energy total "
      "in log page C0h; 0 (default) gives no figure" },
    { "nand_temp_ppm_per_k",
      "NAND array latency increase in ppm per kelvin above 300 K. "
      "Combined temperature and wear increase is capped at 100%. "
      "0 (default) disables temperature scaling" },
    { "nand_block_ppm",
      "Stable per-block manufacturing spread in array timing, 0 to "
      "1000000 parts per million either way, keyed by nand_timing_seed" },
    { "suspend_floor_ns",
      "With program or erase suspend, wait out remaining work of at "
      "most this many ns instead of opening a new suspension" },
    { "nand_jitter_ppm",
      "symmetric triangular array time spread in ppm (1000000 is 100%)" },
    { "nand_tail_ppm",
      "fraction of slow NAND pages in ppm, up to 1000000" },
    { "nand_tail_pct",
      "extra array time on slow NAND pages in percent, up to 1000" },
    { "nand_timing_seed",
      "seed for repeatable physical NAND page timing variation" },
    { "nand_wear_ppm_per_pe",
      "NAND array latency increase in ppm per block erase where the "
      "FTL supplies erase counts. Combined increase with temperature "
      "is capped at 100%. 0 (default) disables wear scaling" },
    { "thermal_tau_ms",
      "time constant of the package, ms: the composite temperature moves "
      "towards temperature + power * thermal_r at this rate, where power is "
      "idle_mw plus the energy of the NAND plane operations (energy_*_nj) per "
      "second; 0 (default) turns the model off" },
    { "thermal_r",
      "thermal resistance from the package to ambient, mK per mW (K per W); "
      "needed with thermal_tau_ms" },
    { "plane_reads",
      "bbssd, CSD: reads on different planes of one die overlap; a program or "
      "erase still holds the whole die; plain channel model only (no ONFI, bus "
      "phases, pe_suspend or read_prio); no effect with one plane per LUN" },
    { "impr_max_planes",
      "with plane_reads: maximum concurrent independent plane reads per die "
      "(0 to 8); 0 (default) allows all planes per LUN" },
    { "impr_same_pgtype",
      "with plane_reads: restrict concurrent independent plane reads on one "
      "die to matching page types (LSB/CSB/MSB/XSB); differing types stagger" },
    { "die_icc_max_ma",
      "with plane_reads and plane_read_ma: per-die peak current budget in mA "
      "limiting concurrent plane reads (Icc droop staggering); 0 disables" },
    { "plane_read_ma",
      "with plane_reads and die_icc_max_ma: current draw in mA per active "
      "plane read; 0 (default) disables Icc droop staggering" },
    { "inline_compress",
      "bbssd: inline hardware compression packing mode: off (default), fixed "
      "(uses compress_ratio_pct), or lz4 (fast payload compressibility packing "
      "reducing physical NAND page writes)" },
    { "compress_ratio_pct",
      "with inline_compress: target compressed page size percentage (10 to "
      "100, default 100; e.g. 50 models 2:1 packing)" },
    { "inline_dedup",
      "bbssd: enable inline content-hash deduplication across 4 KiB pages "
      "to avoid duplicate NAND page programs while preserving data integrity" },
    { "throttle",
      "bbssd, CSD: thermal throttling on the thermal model (needs "
      "thermal_tau_ms); enables feature 10h (HCTM) and stretches NAND "
      "array time at the light or heavy level" },
    { "throttle_light_pct",
      "with throttle: NAND array time at the light level, in percent of "
      "nominal, 100 to throttle_heavy_pct" },
    { "throttle_heavy_pct",
      "with throttle: NAND array time at the heavy level, in percent of "
      "nominal, up to 1000" },
    { "hot_k",
      "with throttle and ocp=off: autonomous protection enters the heavy "
      "level at this temperature in kelvin and leaves 2 K below; 0 "
      "(default) is off; ocp=on uses 350 K and 348 K" },
    { "idle_mw",
      "power with no NAND operations, mW, for the thermal model and "
      "power_meas" },
    { "power_meas",
      "Power Measurement (Base 2.3, 8.1.19.1): log page 25h and feature 25h, "
      "estimated from idle_mw and energy_*_nj; one controller, not with "
      "persist_file, ns_mgmt or shared namespaces; off (default)" },
    { "thermal_step_ms",
      "how often the thermal model updates the temperature, ms, 1 to 60000; "
      "100 (default)" },
    { "spare_lines",
      "bbssd, CSD: lines held back, needs blk_pe_limit; their blocks "
      "replace worn-out blocks of the same plane, and SMART Available Spare "
      "is the spare blocks the emptiest plane has left, in percent" },
    { "eol_read_only",
      "bbssd, CSD, with blk_pe_limit: on (default) puts the media in "
      "read-only mode when no block can replace a worn-out one, with "
      "reserve lines for the writes in flight; needs mdts 1 or more and "
      "limits Write Zeroes (WZSL) to mdts and Copy (MCL) to mdts or one "
      "block. off keeps a worn-out block in service with the SMART "
      "reliability warning. Under FDP each reclaim group holds reserve "
      "units" },
    { "err_read_unc_ppm",
      "bbssd, CSD: reads per million that fail as Unrecovered Read Error, "
      "injected at a fixed period; 0 disables" },
    { "err_write_fail_ppm",
      "bbssd, CSD and ZNS: writes per million that fail, injected at a "
      "fixed period (a ZNS zone then goes read-only); 0 disables" },
    { "read_reclaim_limit",
      "bbssd, CSD: when a host read finds its block has taken this many "
      "reads since its erase, that line is queued and rewritten on a "
      "following write, one line at a time (under FDP, its reclaim unit); "
      "0 disables" },
    { "retention_limit_sec",
      "bbssd, CSD: when a host read hits a line filled at least this many "
      "seconds earlier, the line is queued and rewritten on a following "
      "write (under FDP, its reclaim unit); 0 disables" },
    { "wl_spread",
      "bbssd, CSD: static wear levelling starts when the erases of lines in "
      "service differ by more than this and stops at half of it; it moves "
      "the least worn full line into the most worn free line and copies at "
      "most a quarter of the host pages; 0 (default) turns it off" },
    { "gc_adaptive",
      "As free space approaches the forced GC threshold, reduce the "
      "gc_idle_ms quiet interval to as little as one eighth or increase "
      "gc_pace copy credit up to twofold. Off by default" },
    { "gc_pace",
      "bbssd, CSD: collect the victim line a few pages per host page "
      "written, in proportion to its valid pages, instead of in one pass; "
      "the forced pass stays as the last resort; off (default)" },
    { "gc_copyback",
      "bbssd, CSD, FDP: collection moves a page on its die (copyback) when "
      "the destination is on the same channel, LUN and plane; collection "
      "takes victim pages in the order of the destination dies. A copyback "
      "skips ECC: the data never reaches the controller, so a real SSD "
      "does not correct its bit errors, and they can add up over repeated "
      "copybacks. FEMU models no bit errors, so here only the timing "
      "changes. For that reason a page whose read has extra ECC time, and "
      "every read reclaim or retention refresh, moves off-chip. Not for "
      "KV. Refused with gc_pace, pe_suspend, read_prio, cxl_ssd, "
      "namespace_modes, ns_mgmt, shared namespaces and the hybrid and fast mappings; off "
      "(default)" },
    { "gc_erase_order",
      "bbssd, CSD, FDP: collection and hybrid or fast merges program a "
      "copy when its read ends and erase a victim line after the latest "
      "copy program of its pages ends, as a real SSD must; with pe_suspend "
      "or read_prio the LUN of each copy is sealed before its read and "
      "after its program, so a read does not move either past the erase. "
      "KV books this order always. on (default); off restores the old "
      "timing of each path: each collection read, program and erase "
      "starts at the time collection runs, and a DFTL translation page "
      "copy still programs after its read" },
    { "age_scale",
      "bbssd, CSD: data ages this many times faster than wall time, for "
      "retention_limit_sec, ecc_retention_sec and rber_age_double_sec "
      "only; 1 (default) or more. "
      "I/O timing and garbage collection order do not change" },

    /* garbage collection, mapping and caches */
    { "gc_thres_pcent",
      "bbssd, CSD: percent of lines in use at which background garbage "
      "collection starts, 1 to 100, of the lines gc_thres_base counts; one "
      "attempt follows each command and "
      "takes a victim with 1/8 or more of its pages invalid (by default, "
      "see gc_bg_invalid_pcent); KV uses it "
      "only as the fraction of NAND usable for values" },
    { "gc_thres_pcent_high",
      "bbssd, CSD: percent of lines in use at which garbage collection is "
      "forced, from gc_thres_pcent to 100, of the lines gc_thres_base "
      "counts; a forced pass has no 1/8 test; "
      "under FDP it keeps at least one reclaim unit free unless it is 100" },
    { "gc_thres_base",
      "bbssd, CSD: the lines gc_thres_pcent and gc_thres_pcent_high count. "
      "raw: every line. spare: the lines left once the namespaces are "
      "full. The forced level is then at least one line per open write "
      "pointer, and realize refuses fewer than 2 more spare lines. "
      "Under FDP it counts the reclaim units of each group, and the forced "
      "level is at least fdp.nruh. "
      "auto (unset, the default): spare with op_pcent, else raw; where "
      "spare would refuse, auto keeps raw and warns" },
    { "gc_policy",
      "bbssd, CSD: victim policy, one of greedy, random, cost-benefit, fifo "
      "or d-choice; unset is greedy. Under FDP it picks the reclaim unit "
      "strategy, and a name other than greedy needs gc_strategy=0" },
    { "policy_plugin",
      "Path to a compiled FemuPolicyOps v1 shared library (.so) exporting "
      "femu_plugin_init() to override GC victim selection, write "
      "classification, read-cache admission, and custom NVMe vendor I/O "
      "opcodes (0xc0..0xff); unset (default) uses built-in policies" },
    { "policy_plugin_arg",
      "Optional configuration string passed to the loaded policy_plugin's "
      "init() callback; requires policy_plugin" },
    { "gc_seed",
      "bbssd, CSD: seed for the victims the random and d-choice gc_policy "
      "and the FDP random gc_strategy pick; the same seed and workload pick "
      "the same victims, so vary it to vary runs" },
    { "precon_fill_pct",
      "bbssd: at realize, write this percent of the namespace's logical "
      "pages once through the FTL write and collection path with no host "
      "time, so the device starts aged; the write counters then start at "
      "zero and the wear stays. One namespace with page or coarse-iu "
      "mapping only, and not with knobs whose decisions read the clock or "
      "data age (realize names them); a saved FTL (persist_ftl) wins. 0 "
      "(default) is off" },
    { "precon_fill_pattern",
      "bbssd with precon_fill_pct: LPN order of the initial fill phase, "
      "seq (0 to fill - 1 in order, default) or permuted (duplicate-free "
      "bijective permutation scattered across the whole namespace)" },
    { "precon_overwrite_pct",
      "bbssd with precon_fill_pct: page writes after the fill, in percent "
      "of the filled pages, 0 to 1000; 0 (default) writes none" },
    { "precon_pattern",
      "bbssd with precon_fill_pct: order of the writes after the fill, "
      "rand (uniform over the filled pages, default), seq (in order, "
      "round again) or hotcold (skewed hot/cold split)" },
    { "precon_hot_pct",
      "bbssd with precon_pattern=hotcold: percent of the filled pages in "
      "the hot subset, 1 to 99; 0 (default) is unset" },
    { "precon_hot_write_pct",
      "bbssd with precon_pattern=hotcold: percent of phase-2 overwrites "
      "directed to the hot subset, 1 to 99; 0 (default) is unset" },
    { "precon_seed",
      "bbssd with precon_fill_pct: seed of the permuted fill and rand or "
      "hotcold overwrite order (splitmix64); the same seed gives the same "
      "pages" },
    { "gc_strategy",
      "bbssd with FDP: reclaim unit victim strategy, 0 greedy, 1 "
      "cost-benefit, 2 random, 4 per-handle or 7 placement-aware. "
      "A gc_policy other than greedy picks it instead" },
    { "sparse_maps",
      "BBSSD and CSD reclaim empty 64 KiB leaves of large forward "
      "and reverse mapping tables on Linux" },
    { "mapping",
      "bbssd, CSD: logical-to-physical mapping scheme, one of page, dftl, "
      "hybrid, fast or coarse-iu; unset is page, and FDP takes page or "
      "dftl; coarse-iu maps power-of-two iu_pages (2 to 64) per L2P and "
      "reverse-map entry with write-buffer sub-IU coalescing" },
    { "mapping_cache_mb",
      "BBSSD and CSD cached mapping table in MiB. Zero selects 4 MiB "
      "with dftl or disables demand caching with hybrid" },
    { "read_cache_mb",
      "bbssd, CSD: size of the DRAM read cache in MiB; 0 disables it" },
    { "cache_evict",
      "bbssd, CSD: read cache eviction policy, one of clock, random, lru "
      "or arc; unset is clock" },
    { "hot_window_lines",
      "With hot_cold_sep, classify overwrites as hot only for open lines "
      "and this many recently closed lines. Zero keeps every overwrite hot" },
    { "hot_cold_sep",
      "bbssd, CSD with mapping page or dftl: write overwrites of mapped "
      "pages to separate hot lines; refused with FDP" },
    { "gc_frontier",
      "bbssd, CSD: write the pages garbage collection copies to lines of "
      "their own, apart from host writes; refused with FDP, cxl_ssd, "
      "gc_pace, Streams, and retention_limit_sec without pd_open_close_sec" },
    { "gc_idle_ms",
      "bbssd with one namespace and page mapping: quiet time in ms after "
      "which the device collects lines in the background, one victim at a "
      "time; 0 (default) collects only on the write path" },
    { "coordinated_idle",
      "With gc_idle_ms, schedule one of collection, buffer drain or "
      "tier folding per idle turn. Allows idle GC with the pSLC tier" },
    { "maint_idle",
      "bbssd with gc_idle_ms: idle steps also run the queued read reclaim "
      "and scan closed lines for retention age, 16 line ids a step, in turns "
      "with idle collection; a reclaim that waits for free lines lets "
      "collection run first; off (default) leaves both to the write path" },
    { "gc_idle_pcent",
      "bbssd with gc_idle_ms: idle collection runs while the line fill is "
      "above this percent, as gc_thres_pcent counts it; 0 (default) takes "
      "gc_thres_pcent, else 1 to 99" },
    { "gc_bg_invalid_pcent",
      "bbssd, CSD, FDP: least percent of invalid pages in the victim of a "
      "background garbage collection pass, 1 to 100; FDP counts every "
      "page an erase gives back, unwritten ones too; a victim with no "
      "valid page always passes; 0 (default) keeps the 1/8 rule, rounded "
      "down; forced collection does not use it" },
    { "buffer_size",
      "bbssd, CSD: DRAM write buffer capacity in NAND pages, not bytes; 0 "
      "programs every write directly" },
    { "l2p_dram_ns",
      "bbssd, CSD: controller DRAM time in ns of each logical-to-physical "
      "lookup, added to the mapping cost of every host page read and "
      "written, 0 or more; not with onfi_cache_read or FDP; 0 (default) "
      "charges none" },
    { "dram_hit_ns",
      "bbssd, CSD: controller DRAM time in ns of one page that the write "
      "buffer or the read cache answers, 0 or more; a read takes the most "
      "of its pages, and a buffered write pays it once; 0 (default) is "
      "pg_rd_lat / 16 (1 ns at least), or 1000 ns when pg_rd_lat is 0" },
    { "fw_gc_page_ns",
      "bbssd, CSD, KV: controller firmware time in ns of each page that "
      "garbage collection, read reclaim, refresh, wear levelling, a hybrid "
      "or FAST merge, a pSLC tier fold or KV collection moves, on one GC "
      "firmware line per FTL; the program of a move starts after its read "
      "and its slot; 0 or more; needs gc_erase_order; not with pe_suspend, "
      "cxl_ssd, shared namespaces, or read_prio in KV mode; 0 (default) "
      "charges none" },
    { "iu_pages",
      "bbssd, CSD: the indirection unit in pages, 0 to 64; above 1, a write "
      "that covers part of a unit reads the unit's other mapped pages and "
      "programs them again (read-modify-write) on the write path, and with "
      "mapping=coarse-iu allocates L2P/rmap per IU and coalesces buffered "
      "sub-IU writes; not with buffer_size (unless mapping=coarse-iu), "
      "streams, mp_program, end-of-life read-only or FDP; 0 or 1 (default) "
      "maps each page" },
    { "buffer_reuse",
      "Give rewritten pages a second chance during bounded write-back "
      "to model workload-dependent write coalescing" },
    { "shared_data_cache",
      "Use read_cache_mb as the combined data budget for read cache and "
      "buffered writes. Requires LRU or ARC and a nonzero buffer" },
    { "buffer_adaptive",
      "bbssd, CSD: scale idle write-back batches with buffer occupancy "
      "and net refill since the previous batch. Requires buffer_low_pcent. "
      "Off by default" },
    { "buffer_low_pcent",
      "bbssd, CSD: with buffer_size, an idle FTL thread writes buffered "
      "pages back, one per die once all dies are free, until the fill "
      "level falls to this percent; below buffer_thres_pcent; not with "
      "shared namespaces or power_loss; 0 (default) writes back only when "
      "the buffer reaches buffer_thres_pcent" },
    { "buffer_thres_pcent",
      "bbssd, CSD: buffer fill level in percent at which buffered pages "
      "are written to NAND, 1 to 100 when buffer_size > 0" },

    /* pSLC tier */
    { "tier_mode",
      "bbssd: off (unset), static or dynamic; static keeps a pool of lines "
      "in pSLC mode in front of the dense lines, and host writes go there "
      "first. dynamic also borrows free dense lines for the pool while the "
      "device has room. Needs nand_cell_type 2, 3 or 4 and page or dftl "
      "mapping; under FDP only static with the direct policy; refused with "
      "more than one namespace, Streams and the wear, refresh and pd_* "
      "features" },
    { "tier_full_policy",
      "bbssd with a tier_mode: what a host page does when the pool "
      "has no free page; direct (unset) writes it to the dense lines, "
      "through folds the oldest pool line first and writes it to the pool" },
    { "tier_static_mb",
      "bbssd with a tier_mode: host data in MiB the static pSLC pool holds; "
      "the pool takes enough whole lines out of the over-provisioning, and "
      "realize refuses a pool that leaves the namespace too little room. "
      "Above 0 for static and for through; with dynamic it is the floor "
      "the pool keeps" },
    { "tier_pslc_read_ns",
      "bbssd with a tier_mode: time in ns of one pSLC page read, at "
      "most 10 s" },
    { "tier_pslc_prog_ns",
      "bbssd with a tier_mode: time in ns of one pSLC page program, "
      "at most 10 s" },
    { "tier_pslc_erase_ns",
      "bbssd with a tier_mode: time in ns of one pSLC block erase, at "
      "most 10 s" },
    { "tier_pslc_pe_cycles",
      "bbssd with a tier_mode: rated erase cycles of a block in pSLC "
      "mode, for the tier wear figure; 0 (default) takes 30 times the "
      "dense rating" },
    { "tier_max_mb",
      "bbssd with tier_mode=dynamic: host data in MiB the borrowed lines may "
      "hold at most; 0 (default) sets no cap, and the free space alone "
      "limits the pool" },
    { "tier_adaptive",
      "adapt dynamic pSLC borrowing to recent overwrite and trim activity" },
    { "tier_shrink_pct",
      "bbssd with tier_mode=dynamic: logical fill in percent at which the "
      "pool starts to give borrowed lines back, 0 to 99; above it the "
      "allowance falls in a line to 0 at a full device" },
    { "tier_idle_ms",
      "bbssd with a tier_mode: quiet time in ms after which the device folds "
      "pool lines in the background, one bounded step at a time; 0 "
      "(default) folds only when a write needs room" },
    { "tier_lazy_pct",
      "bbssd with tier_idle_ms: 0 (default) folds every closed pool line at "
      "idle; 1 to 99 folds only while the pool lines in use are above this "
      "percent of the pool" },
    { "fdp_trim_erase_all",
      "bbssd with FDP: non-zero makes a deallocate reset every reclaim unit "
      "instead of the given ranges" },
    { "debug_ftl",
      "bbssd, CSD, KV: print a message when a page is programmed while "
      "not free or invalidated while not valid, and print merge counts "
      "for hybrid and fast mapping" },

    /* host link and controller firmware */
    { "dram_mbps",
      "Aggregate controller buffer bandwidth in MB/s (10^6 bytes/s) "
      "shared by both directions and all queues. Host data passes through "
      "the buffer twice. 0 (default) disables contention" },
    { "dram_banks",
      "Optional bank-level controller DRAM contention model: power-of-two "
      "bank count from 1 to 64 interleaving consecutive dram_row_bytes rows "
      "across frontend staging, write buffer, read cache, and DFTL CMT "
      "lookups; 0 (default) disables bank-level row-buffer tracking" },
    { "dram_row_bytes",
      "With dram_banks > 0, open-page row-buffer size per controller DRAM "
      "bank in bytes, a power of two from 512 to 65536 (default 4096)" },
    { "dram_trp_ns",
      "With dram_banks > 0, row precharge time tRP in ns charged on a "
      "per-bank open-row conflict (default 15)" },
    { "dram_trcd_ns",
      "With dram_banks > 0, row activate-to-column delay tRCD in ns charged "
      "on a closed-row or row-conflict access (default 15)" },
    { "dram_tcl_ns",
      "With dram_banks > 0, column CAS latency tCL in ns charged on every "
      "bank access including open-row hits (default 15)" },
    { "pcie_fabric_mbps",
      "Shared uplink MB/s after enabling pcie_fabric. Nonzero adds a "
      "separate private endpoint stage at pcie_bandwidth_mbps" },
    { "pcie_fabric",
      "Nonzero ID shares a full-duplex link with controllers of the same "
      "ID and shared rate. Zero keeps a private link" },
    { "pcie_bandwidth_mbps",
      "Host link bandwidth in MB/s (10^6 bytes); each Read, Write, "
      "Open-Channel vector transfer or Zone Append is "
      "charged its transfer time on a per-direction link queue; 0 "
      "disables the bandwidth charge" },
    { "pcie_prop_delay_ns",
      "Host link propagation delay in ns added to each Read, Write, "
      "Open-Channel vector transfer or Zone Append "
      "after its link transfer; 0 disables it" },
    { "pcie_write_first",
      "with the host link model: on (default) books a write's transfer "
      "before its media, as on a real drive; off charges it after the "
      "programs, the order before this option" },
    { "fw_cpu_ns",
      "Controller firmware time in ns charged to each Read, Write and "
      "Zone Append, including Open-Channel vector reads and writes, "
      "serialized on a modelled core. 0 disables it" },
    { "fw_read_ns",
      "Controller firmware time in ns for each Read or vector read. "
      "0 (default) takes "
      "fw_cpu_ns" },
    { "fw_write_ns",
      "Controller firmware time in ns for Write, vector write and Zone "
      "Append. 0 "
      "(default) takes fw_cpu_ns" },
    { "fw_other_ns",
      "Controller firmware time in ns for each I/O command other than Read, "
      "Write, vector read or write and Zone Append. 0 charges none" },
    { "rw_mbps_limit",
      "Controller-wide Read/Write limit in MB/s (0 = unlimited)" },
    { "controller_iops_limit",
      "With rate_per_ns, aggregate Read/Write commands per second across "
      "namespace budgets. "
      "Zero disables the aggregate limit" },
    { "controller_mbps_limit",
      "With rate_per_ns, aggregate Read/Write MB/s across namespace budgets. "
      "Zero disables the aggregate limit" },
    { "rate_per_ns",
      "apply MB/s and IOPS limits independently per namespace "
      "instead of sharing controller credit" },
    { "rw_iops_limit",
      "Controller-wide Read/Write commands per second (0 = unlimited)" },
    { "write_mbps_limit",
      "Controller-wide Write limit in MB/s (0 = unlimited)" },
    { "write_iops_limit",
      "Controller-wide Write commands per second (0 = unlimited)" },
    { "fw_cores",
      "Controller firmware cores, 1 (default) to 64; each command takes the "
      "core that is free soonest" },
    { "fw_stage",
      "When controller firmware CPU time is booked: complete (after media "
      "and link, default), submit (upstream of FTL and media booking), or "
      "split (fw_submit_ns plus per-unit work at submit, fw_complete_ns at "
      "completion)" },
    { "fw_submit_ns",
      "Base controller firmware time in ns booked at SQ fetch when "
      "fw_stage is submit or split; 0 uses the per-opcode cost in submit "
      "mode or charges only per-unit work in split mode" },
    { "fw_complete_ns",
      "Base controller firmware time in ns booked before CQE posting; 0 "
      "uses the per-opcode cost in complete or split mode and charges none "
      "in submit mode" },
    { "fw_page_ns",
      "Additional controller firmware time in ns per touched 4 KiB logical "
      "mapping unit of a data command; 0 (default) charges none" },
    { "fw_desc_ns",
      "Additional controller firmware time in ns per host PRP page or "
      "descriptor table crossed by a command; 0 (default) charges none" },
    { "fw_range_ns",
      "Additional controller firmware time in ns per range entry of a "
      "Dataset Management or Copy command; 0 (default) charges none" },
    { "fw_gc_mode",
      "Controller firmware pool used by fw_gc_page_ns moves: dedicated "
      "(separate GC firmware line, default) or shared (contends for the "
      "controller's fw_cores pool with host I/O)" },
    { "fabric_mtu_bytes",
      "Maximum payload bytes per packet for analytical host-link and "
      "pcie_fabric wire framing (at least 64, e.g. 256 for PCIe TLP MPS or "
      "4096 for RoCEv2); 0 (default) transfers unframed payload bytes" },
    { "fabric_hdr_bytes",
      "Per-packet protocol header bytes (0 to 256) added to each "
      "fabric_mtu_bytes frame on the host link and pcie_fabric; 0 (default) "
      "adds none" },
    { "fabric_cmd_framing",
      "Book 64-byte SQE plus DSM/Copy descriptor ingress at submission and "
      "16-byte CQE egress at completion on the host link and pcie_fabric "
      "with ceiling-rounded service time (default off)" },
    { "fabric_dpu_cores",
      "Shared DPU or storage-target CPU cores (1 to 64) attached to a "
      "pcie_fabric ID and shared across its controllers; 0 (default) disables "
      "fabric DPU processing" },
    { "fabric_dpu_page_ns",
      "Service time in ns per touched 4 KiB unit on the shared "
      "fabric_dpu_cores pool of pcie_fabric; 0 (default) charges none" },

    /* ZNS */
    { "zns_num_ch",
      "ZNS: number of channels, 1 to 128" },
    { "zns_num_lun",
      "ZNS: LUNs (dies) per channel, 1 or more" },
    { "zns_num_plane",
      "ZNS: planes per LUN, 1 to 8; the program unit grows with it" },
    { "zns_num_blk",
      "ZNS: blocks per plane, 1 or more; the zone count is zns_num_blk "
      "times zns_num_ch times zns_num_lun, divided by the zone width, the "
      "zone LUNs and zns_num_plane" },
    { "zns_flash_type",
      "ZNS: cell type, 1 SLC, 2 MLC, 3 TLC, 4 QLC or 5 PLC; MLC and PLC "
      "have no built-in timing and need zns_pg_rd_lat, zns_pg_wr_lat and "
      "zns_blk_er_lat" },
    { "zns_pg_rd_lat",
      "ZNS: page read time in ns, 0 or more; 0 uses the built-in time of "
      "zns_flash_type" },
    { "zns_pg_wr_lat",
      "ZNS: page program time in ns, 0 or more; 0 uses the built-in time "
      "of zns_flash_type" },
    { "zns_blk_er_lat",
      "ZNS: block erase time in ns, 0 or more; 0 uses the built-in time of "
      "zns_flash_type" },
    { "zns_cmd_addr_lat",
      "ZNS: command and address phase on the channel bus in ns, 0 or more" },
    { "zns_pg_xfer_lat",
      "ZNS: page data transfer phase on the channel bus in ns, 0 or more" },
    { "zns_status_lat",
      "ZNS: status read phase on the channel bus in ns, 0 or more" },
    { "zns_pe_suspend",
      "ZNS: non-zero lets a read suspend a program or erase on its plane" },
    { "zns_lun_contention",
      "ZNS: non-zero makes the planes of one LUN share the die, so their "
      "operations run one at a time; a zone reset erases each LUN's planes "
      "in one multi-plane operation" },
    { "zns_reset_by_fill",
      "ZNS: non-zero makes a zone reset erase only the blocks that hold "
      "programmed pages, so its time and wear follow the zone's fill" },
    { "zns_wl_align",
      "ZNS: pad partial write-cache flushes to the next flash_type wordline "
      "boundary on each programmed plane and account the padded bytes in "
      "query-femu padding-bytes (default off)" },
    { "zns_async_reset",
      "ZNS: complete Zone Reset after zns_reset_cmd_ns while the zone's "
      "block erases continue asynchronously on the NAND media timelines and "
      "gate subsequent writes to that zone (default off)" },
    { "zns_reset_cmd_ns",
      "ZNS with zns_async_reset: controller command latency in ns charged "
      "to a Zone Reset CQE before background block erases finish (default 0)" },
    { "zns_wear_level",
      "ZNS: decouple logical zones from physical superblock units within "
      "each physical die-group using dual ready (lowest-wear) and erasing "
      "(earliest-ready) heaps so rewritten zones bind fresh ready blocks "
      "without waiting on background erases and level wear across blocks "
      "(default off)" },
    { "zns_fzr_sec",
      "ZNS: seconds a zone may stay written but not finished before the "
      "controller sets Finish Zone Recommended and reports the zone as "
      "changed; 0 disables" },
    { "zns_frl_sec",
      "ZNS: Finish Recommended Limit in seconds: after it, the controller "
      "finishes a zone with Finish Zone Recommended itself (a Zone Active "
      "Excursion); 0 means no excursion; needs zns_fzr_sec" },
    { "zns_rzr_sec",
      "ZNS: seconds a zone may stay Full before the controller sets Reset "
      "Zone Recommended and reports the zone as changed; 0 disables" },
    { "zns_rotate_planes",
      "ZNS: rotate each zone's plane allocation on reset and migrate its "
      "pages during media refresh. Requires at least two planes" },
    { "zns_refresh_media",
      "ZNS: charge NAND reads, erases and programs on controller refresh, "
      "needs zns_rrl_sec" },
    { "zns_rrl_sec",
      "ZNS: Reset Recommended Limit in seconds: after it, the controller "
      "refreshes a zone with Reset Zone Recommended itself and clears it; "
      "0 means no refresh; needs zns_rzr_sec" },
    { "zns_page_types",
      "ZNS: non-zero gives each read the latency of its page type (lower "
      "to upper page), spread around the read latency of the flash type; "
      "programs keep one latency per wordline" },
    { "zns_ecc_retention_sec",
      "virtual seconds since first block program per ECC step, needs "
      "zns_ecc_step_ns, 0 disables retention" },
    { "zns_ecc_disturb_reads",
      "prior NAND reads per block per ECC step, needs zns_ecc_step_ns, "
      "0 disables read disturb" },
    { "zns_ecc_step_ns",
      "ZNS: ECC read time in ns added per 750 erases of the block, up to 4 "
      "steps, as bbssd ecc_step_ns; 0 or more" },
    { "zns_tsusp_ns",
      "ZNS: overhead in ns added to a read that suspends a program or "
      "erase, 0 or more" },
    { "zns_max_active",
      "ZNS: Maximum Active Resources (zones), at most the zone count; 0 "
      "means no limit" },
    { "zns_open_lru",
      "ZNS: at zns_max_open close the least recently written implicitly "
      "open zone. Off by default, which closes the earliest opened zone" },
    { "zns_max_open",
      "ZNS: Maximum Open Resources (zones), at most the zone count and "
      "zns_max_active; 0 means no limit" },
    { "zns_num_wc",
      "ZNS: number of zone write caches; 0 uses zns_max_open, or 3 when "
      "that is 0" },
    { "zns_slc_zones",
      "ZNS: the first N sequential zones of each zoned namespace run their "
      "blocks in SLC mode: one bit per storage element, the SLC read, "
      "program and erase times and the SLC P/E rating. Their Zone Capacity "
      "is what the blocks hold in SLC mode (num_page / zns_flash_type pages "
      "a block), at most zns_zone_cap. An SLC time is never above the "
      "native time that zns_pg_rd_lat, zns_pg_wr_lat or zns_blk_er_lat "
      "sets. Needs a zoned namespace, not with "
      "zns_flash_type 1; 0 (default) is off" },
    { "zns_zd_ext_size",
      "ZNS: zone descriptor extension size in bytes, a multiple of 64 up to "
      "16320; 0 means none" },
    { "zns_num_conv_zones",
      "ZNS: number of leading conventional zones, which take random writes; "
      "capped at the zone count" },
    { "zns_zone_cap",
      "ZNS: zone capacity in bytes, at least one logical block and at most "
      "the zone size. FEMU rounds down to whole logical blocks. "
      "0 means the zone size" },
    { "zns_chnls_per_zone",
      "ZNS: channels one zone spans (zone width), dividing zns_num_ch; 0 "
      "means all channels" },
    { "zns_luns_per_zone",
      "ZNS: LUNs one zone spans on each of its channels, dividing "
      "zns_num_lun; 0 means all LUNs" },
    { "zns_zone_order",
      "ZNS: ch (default) fills a zone channel first, then LUN; lun fills "
      "it LUN first, so consecutive programs share a channel" },
    { "zns_zrwa_size",
      "ZNS: Zone Random Write Area size in logical blocks, at most 65535 "
      "and a multiple of zns_zrwafg_size; 0 disables ZRWA" },
    { "zns_zrwafg_size",
      "ZNS: ZRWA flush granularity in logical blocks, 1 to 65535 with "
      "ZRWA and 0 without; the zone capacity must be a multiple of it" },
    { "zns_zrwa_num",
      "ZNS: number of zones that may hold a ZRWA at once, 1 or more with "
      "ZRWA and 0 without" },
    { "zns_cross_zone_read",
      "ZNS: allow reads that cross zone boundaries (Read Across Zone "
      "Boundaries)" },
    { "zns_zasl_bs",
      "ZNS: Zone Append size limit in bytes, a power-of-two multiple of 4 "
      "KiB. A nonzero mdts also caps this limit. 0 or 4096 follows mdts" },

    /* OCSSD */
    { "lver",
      "OCSSD: Open-Channel version, 1 for 1.2 or 2 for 2.0; other values "
      "fail realize" },
    { "flash_type",
      "OCSSD: cell type for the built-in timing tables, 1 SLC, 2 MLC, 3 "
      "TLC or 4 QLC; other values fail realize" },
    { "oc20_channel_timing",
      "OCSSD 2.0: model channel contention for reads and programs. "
      "Charge ch_xfer_lat ns per lsecs_per_pg sectors, using the "
      "flash_type table when ch_xfer_lat is 0. Off by default" },
    { "oc20_page_types",
      "OCSSD 2.0: charge each read and program the time of its page type "
      "(lower to upper page) from the flash_type tables, as OCSSD 1.2 "
      "does; off, every page takes the lower page time" },
    { "oc12_write_once",
      "Open-Channel 1.2: allow one program per physical sector between "
      "erases, starting with blank media" },
    { "oc12_channel_timing",
      "OCSSD 1.2: charge channel transfer time for each page accessed, "
      "scaled by the sectors used out of lsecs_per_pg; ch_xfer_lat sets "
      "ns per page and 0 uses the flash_type value; off, transfers take "
      "no time" },
    { "lsec_size",
      "OCSSD 1.2: sector size in bytes reported in the geometry, greater "
      "than 0 in both versions; data moves at the namespace block size, "
      "and OCSSD 2.0 always uses 4096" },
    { "lsecs_per_pg",
      "OCSSD: sectors per page, greater than 0" },
    { "lpgs_per_blk",
      "OCSSD: pages per block, greater than 0 and at most 512 for OCSSD "
      "1.2" },
    { "lmax_sec_per_rq",
      "OCSSD 1.2: most sectors in one vector command; OCSSD 2.0 uses 64" },
    { "lnum_ch",
      "OCSSD: channels (2.0 groups), 1 to 32, with lnum_ch * lnum_lun at "
      "most 128" },
    { "lnum_lun",
      "OCSSD: LUNs (2.0 parallel units) per channel, 1 or more, with "
      "lnum_ch * lnum_lun at most 128" },
    { "lnum_pln",
      "OCSSD: planes per LUN, greater than 0; OCSSD 1.2 accepts 1, 2 or 4" },
    { "lmetasize",
      "OCSSD 1.2: out-of-band metadata bytes per sector; OCSSD 2.0 uses 16" },
    { "learly_reset",
      "OCSSD 2.0: non-zero reports the early reset capability, so the host "
      "may reset a chunk it has not filled" },

    /* CSD */
    { "fdm_size",
      "CSD: functional data memory size in MiB; required, greater than 0" },
    { "nr_cu",
      "CSD: number of compute units, 1 to 64; programs wait for the first "
      "free unit" },
    { "nr_thread",
      "No effect, kept for CEMU compatibility; CSD still refuses 0. A "
      "value other than the default warns at realize" },
    { "time_slice",
      "CSD: time-slice quantum in nanoseconds used when csd_preempt=on; "
      "without csd_preempt it warns at realize if non-default" },
    { "context_switch_time",
      "CSD: context-switch overhead in nanoseconds charged on CU preemption "
      "when csd_preempt=on; without csd_preempt it warns if non-default" },
    { "csf_runtime_scale",
      "CSD: non-zero multiplier applied to the host run time of a program "
      "that sets neither a runtime nor its own scale" },
    { "csd_program_dir",
      "CSD: host directory that shared-object and uBPF programs are "
      "loaded from, named by a file name with no slash that must resolve "
      "inside it; unset allows only the built-in phantom program type" },
    { "csd_slm_size",
      "CSD: MiB of a memory namespace (NVMe SLM 1.2, CSI 03h) added after "
      "the configured namespaces, 1 to 1024; 0 adds none" },
    { "csd_cp",
      "CSD: add a compute namespace (NVMe CP 1.2, CSI 04h) after the memory "
      "namespace; needs csd_slm_size" },
    { "csd_legacy_opcodes",
      "CSD: take the old CEMU admin opcodes 21h, 22h, 23h and 25h instead "
      "of the vendor specific C5h, C8h, C9h and CDh; needs a CSD namespace" },
    { "csd_preempt",
      "CSD: enable time-sliced compute-unit preemption using time_slice and "
      "context_switch_time so short jobs do not block behind long ones" },
    { "csd_stage_mbps",
      "CSD: shared memory-range staging bandwidth in decimal MB/s. "
      "Overlap transfer and compute in page-sized slices. Zero disables" },
    { "csd_pause",
      "CSD: stop the guest, its vCPUs and clocks, while the host runs a "
      "program, so the guest sees only the modelled run time; needs KVM on "
      "x86 (host Linux 6.0 or later), the guest TSC at the host rate, and "
      "only bbssd and CSD namespaces, none shared" },
    { "csd_pause_max_ms",
      "CSD with csd_pause: the longest stop, 1 to 60000 ms; past it the "
      "guest runs again and sees the rest of the host run" },
    { "kv_timing",
      "KV: media (default) times every command on the NAND model; model "
      "times Store and Retrieve from the workload mix of the last 16 of "
      "them, with the Samsung KVSSD emulator fit" },
    { "kv_model_coeffs",
      "KV with kv_timing=model: 36 comma-separated numbers, the intercept "
      "then the 35 polynomial coefficients; unset uses the Samsung fit" },
    { "kv_index",
      "KV: the key index; hash (default) is an open-addressed hash in "
      "device DRAM, lsm a PinK-style LSM tree whose unpinned levels cost "
      "flash reads on lookup and flash reads and programs on compaction" },
    { "kv_lsm_memtable_keys",
      "KV with kv_index=lsm: keys the DRAM memtable holds before it "
      "flushes to level 1, 16 to 65536" },
    { "kv_lsm_size_ratio",
      "KV with kv_index=lsm: how many times more entries a level holds "
      "than the one above, 2 to 64; level i holds memtable keys times "
      "ratio^i entries" },
    { "kv_lsm_admit",
      "KV with kv_lsm_paced: delay mutations under flush or level pressure "
      "until previously issued merges finish" },
    { "kv_lsm_bloom",
      "KV with kv_index=lsm: use eight Bloom bits per flash record to "
      "skip negative point probes" },
    { "kv_lsm_cache",
      "KV with kv_index=lsm: admit repeatedly probed index pages into a "
      "64-page DRAM cache" },
    { "kv_lsm_paced",
      "KV with kv_index=lsm: schedule one overfull level per Store, Delete "
      "or kv_gc_idle_ms interval. Off by default for immediate cascades" },
    { "kv_lsm_pinned_levels",
      "KV with kv_index=lsm: top levels held whole in DRAM, with no flash "
      "I/O, 0 to 24" },
    { "kv_gc_idle_ms",
      "KVSSD: quiet milliseconds before collecting a victim at the free "
      "line threshold. Zero keeps collection in the foreground" },
    { "kv_pack",
      "KV: on (default) packs values below a page into shared NAND pages "
      "through an open page in controller DRAM; off gives each value whole "
      "pages, the model before packing" },
    { "kv_max_keys",
      "KV: the key limit of each KV namespace, reported as MNK; 0 "
      "(default) sizes it from the flash: with kv_pack the 1-byte values "
      "it holds, at most 4194303, else the old two index slots per 4 KiB; "
      "1 to 1610612735 sets it, at 85 bytes of hash index DRAM a key" },
    { NULL, NULL }
};

static const FemuPropDesc femu_ctrl_runtime_descs[] = {
    { "ana-state",
      "with ana=on: \"g:s\" sets the ANA state of group g (the namespace "
      "ID) through this controller: 1 Optimized, 2 Non-Optimized, 3 "
      "Inaccessible, 4 Persistent Loss; reading lists every group" },
    { "simulate-power-loss",
      "Write-only: setting true on a realized controller with power_loss=on "
      "drops the write buffer and resets the controller as a power cut "
      "would" },
    { "grant-bytes",
      "End each submission queue grant after at least this many payload "
      "bytes, subject to the command burst and credits. Zero disables" },
    { "die-slow",
      "with die_slow=on: \"<ch>:<lun>:<pct>\" sets the array time of one "
      "LUN to pct percent of nominal (100 to 10000), for ops booked from "
      "then on; reading lists the LUNs not at 100" },
    { "plp-health",
      "with plp=on: the hold-up energy now, 0 to 65534 percent; the next "
      "check (at enable and every C6h minutes) fails the protection below "
      "1, and a cut below 1 keeps nothing" },
    { "io-trace-active",
      "with io_trace=FILE: true captures completions; setting false pauses "
      "capture and flushes buffered CSV lines to disk without unplugging" },
    { NULL, NULL }
};

void femu_subsys_describe_props(ObjectClass *oc)
{
    femu_describe_class(oc, femu_subsys_descs);
}

void femu_ctrl_describe_props(ObjectClass *oc)
{
    femu_describe_class(oc, femu_ctrl_descs);
}

void femu_ctrl_describe_runtime(Object *obj)
{
    femu_describe_object(obj, femu_ctrl_runtime_descs);
}
