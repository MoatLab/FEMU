/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "nand.h"

/* Single definition of the shared NAND physics state (declared extern in nand.h). */
struct NandFlashTiming nand_flash_timing;
int slc_tbl[MAX_SUPPORTED_PAGES_PER_BLOCK];
int mlc_tbl[MAX_SUPPORTED_PAGES_PER_BLOCK];
int tlc_tbl[MAX_SUPPORTED_PAGES_PER_BLOCK];
int qlc_tbl[MAX_SUPPORTED_PAGES_PER_BLOCK];

uint8_t get_page_type(int flash_type, int pg)
{
    if (pg < 0) {
        pg = 0;
    }

    if (pg >= MAX_SUPPORTED_PAGES_PER_BLOCK) {
        switch (flash_type) {
        case SLC:
            return SLC_PAGE;
        case MLC:
            return ((pg / 2) & 1) ? MLC_UPPER_PAGE : MLC_LOWER_PAGE;
        case TLC:
            return (uint8_t)(((pg - 8) / 2) % 3);
        case QLC:
            return (uint8_t)(((pg - 8) / 2) % 4);
        case PLC:
            return (uint8_t)(((pg - 8) / 2) % 5);
        default:
            return SLC_PAGE;
        }
    }

    switch (flash_type) {
    case SLC:
        return slc_tbl[pg];
    case MLC:
        return mlc_tbl[pg];
    case TLC:
        return tlc_tbl[pg];
    case QLC:
        return qlc_tbl[pg];
    case PLC:
        return (uint8_t)(pg >= 8 ? (((pg - 8) / 2) % 5) : (pg % 5));
    default:
        return SLC_PAGE;
    }
}

int64_t get_page_read_latency(int flash_type, int page_type)
{
    return nand_flash_timing.pg_rd_lat[flash_type][page_type];
}

int64_t get_page_write_latency(int flash_type, int page_type)
{
    return nand_flash_timing.pg_wr_lat[flash_type][page_type];
}

int64_t get_blk_erase_latency(int flash_type)
{
    return nand_flash_timing.blk_er_lat[flash_type];
}

/*
 * Endurance the cell type is rated for. Zero for a device that was not told
 * what its media is, which is how the caller knows it has no life estimate to
 * report rather than an estimate of zero.
 */
uint32_t get_rated_pe_cycles(int flash_type)
{
    switch (flash_type) {
    case SLC:
        return SLC_RATED_PE_CYCLES;
    case MLC:
        return MLC_RATED_PE_CYCLES;
    case TLC:
        return TLC_RATED_PE_CYCLES;
    case QLC:
        return QLC_RATED_PE_CYCLES;
    case PLC:
        return PLC_RATED_PE_CYCLES;
    default:
        return 0;
    }
}

/*
 * Lower/Upper page pairing in one block
 * Shadow page programming sequence to reduce cell-to-cell interference
 */
static void init_mlc_page_pairing(void)
{
    int i;
    int lowp[] = {0, 1, 2, 3, 4, 5, 7, 8, 502, 503, 506, 507, 509, 510};
    int uppp[] = {6, 9, 504, 505, 508, 511};
    int lpflag = MLC_LOWER_PAGE;

    for (i = 0; i < (int)(sizeof(lowp) / sizeof(lowp[0])); i++) {
        mlc_tbl[lowp[i]] = MLC_LOWER_PAGE;
    }

    for (i = 0; i < (int)(sizeof(uppp) / sizeof(uppp[0])); i++) {
        mlc_tbl[uppp[i]] = MLC_UPPER_PAGE;
    }

    for (i = 10; i <= MAX_SUPPORTED_PAGES_PER_BLOCK - 12; i += 2) {
        mlc_tbl[i] = mlc_tbl[i + 1] = lpflag;
        lpflag = (lpflag == MLC_LOWER_PAGE) ? MLC_UPPER_PAGE : MLC_LOWER_PAGE;
    }
}

/*
 * TLC Layout as described in the paper: "Characterization and Error-Correcting
 * Codes for TLC Flash Memories ICNC'2012" by Yaakobi et. al.
 */
static void init_tlc_page_pairing(void)
{
    int i, j;
    int rows = (MAX_SUPPORTED_PAGES_PER_BLOCK + 5) / 6;
    int lpflag = TLC_LOWER_PAGE;
    int page_per_row = 6;

    int lowp[] = {0, 1, 2, 3, 4, 5};
    int centerp[] = {6, 7};

    for (i = 0; i < (int)(sizeof(lowp) / sizeof(lowp[0])); i++) {
        tlc_tbl[lowp[i]] = TLC_LOWER_PAGE;
    }

    for (i = 0; i < (int)(sizeof(centerp) / sizeof(centerp[0])); i++) {
        tlc_tbl[centerp[i]] = TLC_CENTER_PAGE;
    }

    for (i = 0; i < rows - 2; i++) {
        for (j = 0; j < page_per_row; j += 2) {
            int idx = 8 + (i * page_per_row) + j;
            tlc_tbl[idx] = tlc_tbl[idx + 1] = lpflag;
            lpflag = (lpflag == TLC_UPPER_PAGE) ? TLC_LOWER_PAGE : lpflag + 1;
        }
    }
}

/* QLC-NAND Flash Mapping with Shadow-Page programming Sequence */
static void init_qlc_page_pairing(void)
{
    int i, j;
    int lpflag = QLC_LOWER_PAGE;
    int page_per_row = 8;

    /* Head shadow-page preamble (pages 0..13) */
    static const int lowp[] = {0, 1, 2, 3, 4, 5, 8, 9};
    static const int centerlp[] = {6, 7, 10, 11};
    static const int centerup[] = {12, 13};
    /* Tail shadow-page epilogue (last 16 pages of the block table) */
    const int tail = MAX_SUPPORTED_PAGES_PER_BLOCK - 16;
    static const int tail_centerlp[] = {0, 1, 6, 7};
    static const int tail_centerup[] = {2, 3, 8, 9, 12, 13};
    static const int tail_uppp[] = {4, 5, 10, 11, 14, 15};

    /* Fill full table with repeating 4-level paired rows first. */
    for (i = 0; i < MAX_SUPPORTED_PAGES_PER_BLOCK; i += page_per_row) {
        for (j = 0; j < page_per_row &&
                    i + j + 1 < MAX_SUPPORTED_PAGES_PER_BLOCK; j += 2) {
            qlc_tbl[i + j] = lpflag;
            qlc_tbl[i + j + 1] = lpflag;
            lpflag = (lpflag == QLC_UPPER_PAGE) ? QLC_LOWER_PAGE : lpflag + 1;
        }
    }

    for (i = 0; i < (int)(sizeof(lowp) / sizeof(lowp[0])); i++) {
        qlc_tbl[lowp[i]] = QLC_LOWER_PAGE;
    }
    for (i = 0; i < (int)(sizeof(centerlp) / sizeof(centerlp[0])); i++) {
        qlc_tbl[centerlp[i]] = QLC_LOWER_CENTER_PAGE;
    }
    for (i = 0; i < (int)(sizeof(centerup) / sizeof(centerup[0])); i++) {
        qlc_tbl[centerup[i]] = QLC_UPPER_CENTER_PAGE;
    }

    if (tail >= 14) {
        for (i = 0; i < (int)(sizeof(tail_centerlp) / sizeof(tail_centerlp[0]));
             i++) {
            qlc_tbl[tail + tail_centerlp[i]] = QLC_LOWER_CENTER_PAGE;
        }
        for (i = 0; i < (int)(sizeof(tail_centerup) / sizeof(tail_centerup[0]));
             i++) {
            qlc_tbl[tail + tail_centerup[i]] = QLC_UPPER_CENTER_PAGE;
        }
        for (i = 0; i < (int)(sizeof(tail_uppp) / sizeof(tail_uppp[0])); i++) {
            qlc_tbl[tail + tail_uppp[i]] = QLC_UPPER_PAGE;
        }
    }
}

static void init_nand_flash_timing(void)
{
    nand_flash_timing = (NandFlashTiming) {
        /* From low pages to high/upper pages */

        /* Nand Page Read */
        .pg_rd_lat[SLC] = {
            [SLC_PAGE] = SLC_PAGE_READ_LATENCY_NS,
        },
        .pg_rd_lat[MLC] = {
            [MLC_LOWER_PAGE] = MLC_LOWER_PAGE_READ_LATENCY_NS,
            [MLC_UPPER_PAGE] = MLC_UPPER_PAGE_READ_LATENCY_NS
        },
        .pg_rd_lat[TLC] = {
            [TLC_LOWER_PAGE]  = TLC_LOWER_PAGE_READ_LATENCY_NS,
            [TLC_CENTER_PAGE] = TLC_CENTER_PAGE_READ_LATENCY_NS,
            [TLC_UPPER_PAGE]  = TLC_UPPER_PAGE_READ_LATENCY_NS,
        },
        .pg_rd_lat[QLC] = {
            [QLC_LOWER_PAGE]        = QLC_LOWER_PAGE_READ_LATENCY_NS,
            [QLC_LOWER_CENTER_PAGE] = QLC_CENTER_LOWER_PAGE_READ_LATENCY_NS,
            [QLC_UPPER_CENTER_PAGE] = QLC_CENTER_UPPER_PAGE_READ_LATENCY_NS,
            [QLC_UPPER_PAGE]        = QLC_UPPER_PAGE_READ_LATENCY_NS,
        },

        /* Nand Page Write */
        .pg_wr_lat[SLC] = {
            [SLC_PAGE] = SLC_PAGE_WRITE_LATENCY_NS,
        },
        .pg_wr_lat[MLC] = {
            [MLC_LOWER_PAGE] = MLC_LOWER_PAGE_WRITE_LATENCY_NS,
            [MLC_UPPER_PAGE] = MLC_UPPER_PAGE_WRITE_LATENCY_NS
        },
        .pg_wr_lat[TLC] = {
            [TLC_LOWER_PAGE]  = TLC_LOWER_PAGE_WRITE_LATENCY_NS,
            [TLC_CENTER_PAGE] = TLC_CENTER_PAGE_WRITE_LATENCY_NS,
            [TLC_UPPER_PAGE]  = TLC_UPPER_PAGE_WRITE_LATENCY_NS,
        },
        .pg_wr_lat[QLC] = {
            [QLC_LOWER_PAGE]        = QLC_LOWER_PAGE_WRITE_LATENCY_NS,
            [QLC_LOWER_CENTER_PAGE] = QLC_CENTER_LOWER_PAGE_WRITE_LATENCY_NS,
            [QLC_UPPER_CENTER_PAGE] = QLC_CENTER_UPPER_PAGE_WRITE_LATENCY_NS,
            [QLC_UPPER_PAGE]        = QLC_UPPER_PAGE_WRITE_LATENCY_NS,
        },

        /* Nand Block Erase */
        .blk_er_lat = {
            [SLC] = SLC_BLOCK_ERASE_LATENCY_NS,
            [MLC] = MLC_BLOCK_ERASE_LATENCY_NS,
            [TLC] = TLC_BLOCK_ERASE_LATENCY_NS,
            [QLC] = QLC_BLOCK_ERASE_LATENCY_NS,
        },

        /* Nand Page Channel Transfer */
        .chnl_pg_xfer_lat = {
            [SLC] = SLC_CHNL_PAGE_TRANSFER_LATENCY_NS,
            [MLC] = MLC_CHNL_PAGE_TRANSFER_LATENCY_NS,
            [TLC] = TLC_CHNL_PAGE_TRANSFER_LATENCY_NS,
            [QLC] = QLC_CHNL_PAGE_TRANSFER_LATENCY_NS,
        },
    };
}

/*
 * The tables do not depend on the device. Fill them once: a later device's
 * realize must not write them while an earlier device's FTL thread reads them.
 */
int init_nand_flash(void *opaque)
{
    static gsize filled;

    (void)opaque;
    if (g_once_init_enter(&filled)) {
        init_mlc_page_pairing();
        init_tlc_page_pairing();
        init_qlc_page_pairing();
        init_nand_flash_timing();
        g_once_init_leave(&filled, 1);
    }

    return 0;
}
