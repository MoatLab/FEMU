#ifndef __FEMU_NAND_PROFILE_H
#define __FEMU_NAND_PROFILE_H

/*
 * NAND profile files (nand_profile=FILE): the base timing of one chip, in a
 * versioned key file that bbssd and ZNS read the same way. Version 1 holds
 * scalars only; the device maps them onto its own timing properties.
 */

#define NAND_PROFILE_NAME_MAX   64
/* the value keys, nand_type to status_ns, in nand_profile_value_key order */
#define NAND_PROFILE_VALUES     7
/* a source text: 1 to 255 bytes */
#define NAND_PROFILE_SOURCE_MAX 256

/* where one value of a profile comes from in its file */
typedef struct NandProfileValue {
    int     line;               /* 1-based line of the value */
    int     source_line;        /* 1-based line of its source, or 0 */
    char    source[NAND_PROFILE_SOURCE_MAX];
} NandProfileValue;

/* provenance class of a profile (version 2 optional key profile_class) */
typedef enum NandProfileClass {
    NAND_PROFILE_SYNTHETIC = 0,
    NAND_PROFILE_LITERATURE = 1,
    NAND_PROFILE_CALIBRATED = 2,
    NAND_PROFILE_VALIDATED = 3,
} NandProfileClass;

typedef struct NandProfile {
    int     version;        /* 1 or 2 */
    char    name[NAND_PROFILE_NAME_MAX];
    int     nand_type;      /* 0 none, else SLC (1) to QLC (4) */
    int     profile_class;  /* NandProfileClass; default SYNTHETIC (0) */
    int64_t read_ns;
    int64_t program_ns;     /* one page */
    int64_t erase_ns;
    int64_t cmd_addr_ns;
    int64_t xfer_ns;        /* one NAND page of the mode */
    int64_t status_ns;
    bool    has_page_lat;   /* version 2: per-page-type timing overrides */
    int64_t read_page_ns[4];    /* lower, center, upper, top (0 = unset) */
    int64_t prog_page_ns[4];    /* lower, center, upper, top (0 = unset) */
    int     onfi_mode;      /* version 2: -1 = unset, else 0..26 */
    int64_t pe_cycles_rated;/* version 2: 0 = unset, else rated P/E cycles */
    NandProfileValue val[NAND_PROFILE_VALUES];
} NandProfile;

/*
 * Parse the profile text @buf of file @path into @p. Returns false and sets
 * @err (a g_strdup'd message naming the file and line) on any problem.
 */
bool nand_profile_parse(const char *path, const char *buf, NandProfile *p,
                        char **err);

/* the key of value @i (0 to NAND_PROFILE_VALUES - 1), as in the file */
const char *nand_profile_value_key(int i);

/* value @i of @p in canonical form: decimal ns, or the nand_type name */
char *nand_profile_value_text(const NandProfile *p, int i);

/* canonical lowercase name of a NandProfileClass */
const char *nand_profile_class_name(int cls);

#endif
