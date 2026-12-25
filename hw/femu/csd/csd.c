#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "csd-int.h"
#include "../bbssd/ftl-internal.h"
#include "../bbssd/ftl-qemu.h"

static void *csd_worker(void *opaque);
static void csd_dequeue_locked(FemuCsdState *csd, FemuCsdJob *job);
static void csd_job_free_locked(FemuCsdJob *job);

static void csd_check_size(void)
{
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdAllocFdmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdDeallocAfdmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdNvmToAfdmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdExecCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdMemoryRange) != 32);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdReadAfdmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdWriteAfdmCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdCreateGroupCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdSetQosCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdDeleteGroupCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdLoadProgramCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdProgramActivationCmd) != 64);
    QEMU_BUILD_BUG_ON(sizeof(NvmeCsdMrsMgmtCmd) != 64);
    QEMU_BUILD_BUG_ON(CSD_MAX_MRS > UINT16_MAX - 1);
}

/* callers hold csd->lock, the tables included */
static void csd_afdm_unref(gpointer opaque)
{
    FemuCsdAfdm *afdm = opaque;

    if (!afdm || --afdm->refs) {
        return;
    }

    afdm->csd->fdm_used -= afdm->size;
    g_free(afdm->data);
    g_free(afdm);
}

static void csd_program_unload(FemuCsdProgram *program)
{
    if (program->module) {
        g_module_close(program->module);
        program->module = NULL;
        program->shared_lib_fn = NULL;
    }

#ifdef CONFIG_FEMU_CSD_UBPF
    if (program->ubpf_vm) {
        ubpf_destroy(program->ubpf_vm);
        program->ubpf_vm = NULL;
        program->ubpf_jit_fn = NULL;
    }
#endif
}

static void csd_program_destroy(FemuCsdProgram *program)
{
    g_clear_pointer(&program->waiting, g_sequence_free);
    csd_program_unload(program);
    g_free(program->loaded);
    g_free(program->data);
    g_free(program);
}

/*
 * Closing a library runs its destructors, which may take any time, so the
 * last reference only queues the program; a worker closes it unlocked.
 */
void csd_program_unref(gpointer opaque)
{
    FemuCsdProgram *program = opaque;
    FemuCsdState *csd;

    if (!program || --program->refs) {
        return;
    }

    csd = program->csd;
    if (program->cp) {
        csd->cp_prog_used -= program->size;
    } else {
        csd->prog_used -= program->size;
    }
    QSLIST_INSERT_HEAD(&csd->dead, program, dead);
    qemu_cond_signal(&csd->job_cond);
}

static void csd_mrs_free(gpointer opaque)
{
    FemuCsdMrs *mrs = opaque;

    if (!mrs) {
        return;
    }

    g_free(mrs->ranges);
    g_free(mrs);
}

static void csd_init_ctrl_str(FemuCtrl *n, NvmeNamespace *ns)
{
    static int csd_id;
    const char *mn = "FEMU Computational Storage Controller";
    const char *sn = "vCSD";

    nvme_set_ctrl_name(n, ns, mn, sn, &csd_id);
}

static void csd_init(FemuCtrl *n, NvmeNamespace *ns, Error **errp)
{

    FemuCsdState *csd;
    struct ssd *ssd;
    uint8_t *slm = NULL;
    uint32_t i;

    csd_check_size();

    /* CSD builds a bbssd ssd from the shared geometry, so it needs the same
     * bounds check bbssd does; without it an oversized axis aliases in the PPA. */
    if (bb_check_geometry(n, errp)) {
        return;
    }

    /*
     * And the same capacity check. This mode runs the black-box FTL verbatim
     * -- the request router sends both through it -- so it needs the reserve
     * that check enforces just as much. Without it a namespace exposing the
     * whole of the media was accepted here while black box refused it, and
     * the collector then had nowhere to relocate to.
     */
    if (bb_check_gc_frontier(n, "csd", errp) ||
        bb_check_gc_idle(n, "csd", errp) ||
        bb_check_rber(n, "csd", errp) ||
        bb_check_capacity(n, ns, errp)) {
        return;
    }
    bb_warn_gc_levels(n, ns);

    /* It also takes the black-box FDP write path, so the same refusals. */
    if (bb_init_fdp(n, ns, "csd", errp)) {
        return;
    }

    if (n->csd_params.fdm_size_mb == 0) {
        error_setg(errp, "CSD mode requires fdm_size to be non-zero");
        return;
    }

    if (n->csd_params.fdm_size_mb > UINT64_MAX / MiB) {
        error_setg(errp, "CSD fdm_size is too large");
        return;
    }

    if (n->csd_params.nr_cu == 0 || n->csd_params.nr_cu > 64) {
        error_setg(errp, "CSD nr_cu must be in range [1, 64]");
        return;
    }

    if (n->csd_params.nr_thread == 0) {
        error_setg(errp, "CSD nr_thread must be non-zero");
        return;
    }

    if (n->csd_params.csf_runtime_scale == 0) {
        error_setg(errp, "CSD csf_runtime_scale must be non-zero");
        return;
    }


    bool create_ctrl = !n->csd_ctrl_state;
    uint64_t slm_bytes = 0;

    if (create_ctrl && CSD_SLM(n)) {
        slm_bytes = (uint64_t)n->csd_params.slm_size_mb * MiB;
        if (!femu_mem_take(&n->budget, slm_bytes,
                           "CSD subsystem local memory")) {
            femu_mem_budget_error(&n->budget, errp);
            return;
        }
        slm = g_try_malloc0(slm_bytes);
        if (!slm) {
            femu_mem_give(&n->budget, slm_bytes);
            error_setg(errp, "CSD: cannot allocate csd_slm_size");
            return;
        }
    }

    if (!n->ns_mgmt) {
        csd_init_ctrl_str(n, ns);
    }

    ssd = ns->ssd = g_malloc0(sizeof(*ssd));
    if (!n->ssd) {
        n->ssd = ssd;
    }
    ssd->dataplane_started_ptr = &n->dataplane_started;
    ssd->ssdname = (char *)n->devname;
    if (!ssd_init(n, ns, errp)) {
        if (n->ssd == ssd) {
            n->ssd = NULL;
        }
        ns->ssd = NULL;
        g_free(ssd);
        if (slm) {
            femu_mem_give(&n->budget, slm_bytes);
            g_free(slm);
        }
        return;
    }

    /* Controller-scoped CSD state and worker threads are created once. */
    if (!create_ctrl) {
        return;
    }

    csd = g_new0(FemuCsdState, 1);
    csd->params = n->csd_params;
    csd->fdm_capacity = n->csd_params.fdm_size_mb * MiB;
    csd->next_afdm_id = 1;
    csd->next_group_id = 1;
    csd->next_rsid = 1;
    csd->afdms = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                       csd_afdm_unref);
    csd->programs = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                          csd_program_unref);
    csd->groups = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                        g_free);
    csd->mrs = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                     csd_mrs_free);
    csd->cu_next_avail = g_new0(uint64_t, csd->params.nr_cu);
    csd->cu_slice_avail = g_new0(uint64_t, csd->params.nr_cu);
    qemu_mutex_init(&csd->lock);
    csd->n = n;
    qemu_cond_init(&csd->job_cond);
    csd->ready = g_sequence_new(NULL);
    QTAILQ_INIT(&csd->pending);
    QTAILQ_INIT(&csd->running);
    QSLIST_INIT(&csd->dead);
    csd_cp_slm_init(n, csd, ns, slm);
    csd->workers = g_new0(QemuThread, csd->params.nr_cu);
    for (i = 0; i < csd->params.nr_cu; i++) {
        qemu_thread_create(&csd->workers[i], "femu-csd-cu", csd_worker, csd,
                           QEMU_THREAD_JOINABLE);
    }
    n->csd_ctrl_state = csd;

    femu_log("%s,CSD mode initialized: fdm=%" PRIu64 "MB, "
             "nr_cu=%u, nr_thread=%u\n",
             n->devname, csd->params.fdm_size_mb, csd->params.nr_cu,
             csd->params.nr_thread);
}

static void csd_exit(FemuCtrl *n)
{
    FemuCsdState *csd = csd_state(n);
    int i;

    /*
     * A computational namespace runs the black-box FTL through its own
     * ns->ssd, allocated here rather than by bbssd, so this mode releases it.
     * A controller with no black-box namespace never dispatches bb_exit(), so
     * leaving it to that one leaked the whole FTL.
     */
    for (i = 0; i < n->num_namespaces; i++) {
        NvmeNamespace *ns = &n->namespaces[i];

        if (!NS_CSD(ns) || !ns->ssd) {
            continue;
        }
        if (n->ssd == ns->ssd) {
            n->ssd = NULL;
        }
        ssd_free(ns->ssd);
        g_free(ns->ssd);
        ns->ssd = NULL;
    }

    if (!csd) {
        return;
    }

    /* a program still running holds up teardown until it returns */
    qemu_mutex_lock(&csd->lock);
    qatomic_set(&csd->stopping, true);
    qemu_cond_broadcast(&csd->job_cond);
    qemu_mutex_unlock(&csd->lock);
    /* a worker that waits for the guest to stop would wait on this thread */
    femu_freeze_kick();
    for (i = 0; i < csd->params.nr_cu; i++) {
        qemu_thread_join(&csd->workers[i]);
    }
    qemu_mutex_lock(&csd->lock);
    while (!QTAILQ_EMPTY(&csd->pending)) {
        FemuCsdJob *job = QTAILQ_FIRST(&csd->pending);

        csd_dequeue_locked(csd, job);
        csd_job_free_locked(job);
    }
    qemu_mutex_unlock(&csd->lock);

    g_sequence_free(csd->ready);
    g_hash_table_destroy(csd->afdms);
    g_hash_table_destroy(csd->programs);
    g_hash_table_destroy(csd->groups);
    g_hash_table_destroy(csd->mrs);
    csd_cp_slm_exit(csd);
    while (!QSLIST_EMPTY(&csd->dead)) {
        FemuCsdProgram *program = QSLIST_FIRST(&csd->dead);

        QSLIST_REMOVE_HEAD(&csd->dead, dead);
        csd_program_destroy(program);
    }
    qemu_mutex_destroy(&csd->lock);
    qemu_cond_destroy(&csd->job_cond);
    g_free(csd->workers);
    g_free(csd->cu_next_avail);
    g_free(csd->cu_slice_avail);
    g_free(csd);
    n->csd_ctrl_state = NULL;
}

static FemuCsdProgram *csd_get_program_locked(FemuCsdState *csd, uint32_t id)
{
    if (id == 0) {
        return NULL;
    }

    return g_hash_table_lookup(csd->programs, GUINT_TO_POINTER(id));
}

static FemuCsdAfdm *csd_get_afdm_locked(FemuCsdState *csd, uint32_t id)
{
    if (id == 0) {
        return NULL;
    }

    return g_hash_table_lookup(csd->afdms, GUINT_TO_POINTER(id));
}

static FemuCsdGroup *csd_get_group_locked(FemuCsdState *csd, uint32_t id)
{
    if (id == 0) {
        return NULL;
    }

    return g_hash_table_lookup(csd->groups, GUINT_TO_POINTER(id));
}

static FemuCsdMrs *csd_get_mrs_locked(FemuCsdState *csd, uint16_t id)
{
    if (id == 0 || id == UINT16_MAX) {
        return NULL;
    }

    return g_hash_table_lookup(csd->mrs, GUINT_TO_POINTER((uint32_t)id));
}

static uint16_t csd_check_afdm_range(FemuCsdAfdm *afdm, uint64_t offset,
                                     uint64_t size)
{
    if (!afdm || size == 0 || offset > afdm->size ||
        size > afdm->size - offset) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (size > UINT32_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return NVME_SUCCESS;
}

static uint16_t csd_parse_program(FemuCsdProgram *program, const char **path,
                                  const char **symbol)
{
    char *name;
    size_t path_len;
    size_t symbol_len;

    if (!program->data || program->size < 3) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    name = memchr(program->data, '\0', program->size);
    if (!name || name == (char *)program->data) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    path_len = name - (char *)program->data;
    if (path_len + 1 >= program->size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    *path = (const char *)program->data;
    *symbol = name + 1;
    symbol_len = strnlen(*symbol, program->size - path_len - 1);
    if (symbol_len == 0 || path_len + symbol_len + 2 > program->size) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return NVME_SUCCESS;
}

/*
 * The name in a program comes from the guest, and loading one means the host
 * process opens that file and calls a symbol out of it. A guest must not be
 * able to name any file on the host, so the operator says where programs live
 * and the guest may only name one of the files in it: no separator, no parent
 * directory, no symbolic link out. With no directory configured the device
 * accepts only the program type that runs nothing.
 */
static uint16_t csd_program_path(FemuCtrl *n, const char *name, char **path)
{
    const char *dir = n->csd_params.program_dir;
    g_autofree char *joined = NULL;
    g_autofree char *real = NULL;
    g_autofree char *realdir = NULL;

    if (!dir || !dir[0]) {
        femu_err("CSD: loading a program needs csd_program_dir to be set\n");
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (!name[0] || strchr(name, '/') || !strcmp(name, ".") ||
        !strcmp(name, "..")) {
        femu_err("CSD: a program name must be a file in csd_program_dir, "
                 "got \"%s\"\n", name);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    joined = g_build_filename(dir, name, NULL);
    real = realpath(joined, NULL);
    realdir = realpath(dir, NULL);
    if (!real || !realdir || !g_str_has_prefix(real, realdir) ||
        real[strlen(realdir)] != '/') {
        femu_err("CSD: %s does not resolve inside csd_program_dir\n", joined);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    *path = g_steal_pointer(&real);

    return NVME_SUCCESS;
}

static uint16_t csd_load_shared_lib(FemuCtrl *n, FemuCsdProgram *program)
{
    const char *name;
    const char *symbol;
    g_autofree char *path = NULL;
    gpointer fn = NULL;
    uint16_t status;

    status = csd_parse_program(program, &name, &symbol);
    if (status) {
        return status;
    }

    status = csd_program_path(n, name, &path);
    if (status) {
        return status;
    }

    program->module = g_module_open(path, G_MODULE_BIND_LOCAL);
    if (!program->module) {
        femu_err("CSD: failed to load shared library %s: %s\n", path,
                 g_module_error());
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (!g_module_symbol(program->module, symbol, &fn) || !fn) {
        femu_err("CSD: failed to find shared library symbol %s: %s\n", symbol,
                 g_module_error());
        csd_program_unload(program);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    program->shared_lib_fn = (FemuCsdSharedLibFn)fn;
    return NVME_SUCCESS;
}

static uint16_t csd_load_ubpf(FemuCtrl *n, FemuCsdProgram *program, bool jit)
{
#ifdef CONFIG_FEMU_CSD_UBPF
    const char *name;
    const char *symbol;
    g_autofree char *path = NULL;
    g_autofree char *elf = NULL;
    gsize elf_size = 0;
    g_autoptr(GError) err = NULL;
    char *errmsg = NULL;
    uint16_t status;

    status = csd_parse_program(program, &name, &symbol);
    if (status) {
        return status;
    }

    status = csd_program_path(n, name, &path);
    if (status) {
        return status;
    }

    if (!g_file_get_contents(path, &elf, &elf_size, &err)) {
        femu_err("CSD: failed to read uBPF program %s: %s\n", path,
                 err ? err->message : "unknown error");
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    program->ubpf_vm = ubpf_create();
    if (!program->ubpf_vm) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (ubpf_load_elf_ex(program->ubpf_vm, elf, elf_size, symbol, &errmsg) < 0) {
        femu_err("CSD: failed to load uBPF ELF %s:%s: %s\n", path, symbol,
                 errmsg ? errmsg : "unknown error");
        free(errmsg);
        csd_program_unload(program);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (jit) {
        program->ubpf_jit_fn = ubpf_compile(program->ubpf_vm, &errmsg);
        if (!program->ubpf_jit_fn) {
            femu_err("CSD: failed to JIT uBPF ELF %s:%s: %s\n", path, symbol,
                     errmsg ? errmsg : "unknown error");
            free(errmsg);
            csd_program_unload(program);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    return NVME_SUCCESS;
#else
    (void)n;
    return NVME_INVALID_FIELD | NVME_DNR;
#endif
}

uint16_t csd_load_program_data(FemuCtrl *n, FemuCsdProgram *program, bool jit)
{
    switch (program->type) {
    case NVME_CSD_CSF_TYPE_PHANTOM:
        return NVME_SUCCESS;
    case NVME_CSD_CSF_TYPE_SHARED_LIB:
        return csd_load_shared_lib(n, program);
    case NVME_CSD_CSF_TYPE_EBPF:
        return csd_load_ubpf(n, program, jit);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

static uint16_t csd_compute_load(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdLoadProgramCmd *load = (NvmeCsdLoadProgramCmd *)cmd;
    uint16_t pind = le16_to_cpu(load->pind);
    uint32_t psize = le32_to_cpu(load->psize);
    uint32_t numb = le32_to_cpu(load->numb);
    uint32_t loff = le32_to_cpu(load->loff);
    uint64_t pid = le64_to_cpu(load->pid);
    uint64_t prp1 = le64_to_cpu(load->prp1);
    uint64_t prp2 = le64_to_cpu(load->prp2);
    FemuCsdProgram *program;
    uint16_t status = NVME_SUCCESS;

    if (pind == 0 || psize > CSD_PROGRAM_MAX || loff > psize ||
        numb > psize - loff) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    qemu_mutex_lock(&csd->lock);

    if (load->sel) {
        program = csd_get_program_locked(csd, pind);
        if (!program) {
            qemu_mutex_unlock(&csd->lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (program->active) {
            qemu_mutex_unlock(&csd->lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        g_hash_table_remove(csd->programs, GUINT_TO_POINTER((uint32_t)pind));
        qemu_mutex_unlock(&csd->lock);
        return NVME_SUCCESS;
    }

    if (loff == 0) {
        FemuCsdProgram *held = csd_get_program_locked(csd, pind);
        uint64_t used = csd->prog_used;

        /*
         * The replace below frees whatever this index already held, unless an
         * Execute still holds it, in which case it counts until that returns.
         */
        if (held && held->refs == 1) {
            used -= held->size;
        }
        if (psize > CSD_PROGRAM_TOTAL_MAX - used) {
            qemu_mutex_unlock(&csd->lock);
            return NVME_CAP_EXCEEDED | NVME_DNR;
        }
        csd->prog_used += psize;

        program = g_new0(FemuCsdProgram, 1);
        program->id = pind;
        program->refs = 1;
        program->csd = csd;
        program->type = load->ptype;
        program->runtime = le32_to_cpu(load->runtime);
        program->runtime_scale = le16_to_cpu(load->runtime_scale);
        program->size = psize;
        program->pid = pid;
        program->indirect = load->indirect;
        program->loading = true;
        if (psize) {
            program->data = g_malloc0(psize);
        }
        g_hash_table_replace(csd->programs, GUINT_TO_POINTER((uint32_t)pind),
                             program);
    } else {
        /* a loaded program is immutable: Execute may be running it */
        program = csd_get_program_locked(csd, pind);
        if (!program || !program->loading || program->size != psize ||
            (load->pit == 1 && program->pid != pid) ||
            program->type != load->ptype) {
            qemu_mutex_unlock(&csd->lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
    }

    if (numb) {
        status = dma_write_prp(n, program->data + loff, numb, prp1, prp2);
        if (status) {
            qemu_mutex_unlock(&csd->lock);
            return status | NVME_DNR;
        }
        program->load_size += numb;
    }

    if (program->load_size == program->size) {
        /*
         * Opening a library runs its constructors, which may take any time.
         * Keep the lock free for the pollers meanwhile; the program is still
         * loading, so nothing runs it, and admin commands, the only ones that
         * change programs, are serialized by the BQL.
         */
        program->refs++;
        qemu_mutex_unlock(&csd->lock);
        status = csd_load_program_data(n, program, load->jit);
        qemu_mutex_lock(&csd->lock);
        if (!status) {
            program->loading = false;
            program->active = false;
        }
        csd_program_unref(program);
    }

    qemu_mutex_unlock(&csd->lock);
    return status;
}

static uint16_t csd_compute_activate(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdProgramActivationCmd *activation =
        (NvmeCsdProgramActivationCmd *)cmd;
    uint16_t pind = le16_to_cpu(activation->pind);
    uint8_t sel = activation->sel;
    FemuCsdProgram *program;

    if (pind == 0) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    qemu_mutex_lock(&csd->lock);
    program = csd_get_program_locked(csd, pind);
    if (!program || program->loading) {
        qemu_mutex_unlock(&csd->lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    switch (sel) {
    case 0:
        program->active = false;
        break;
    case 1:
        program->active = true;
        break;
    default:
        qemu_mutex_unlock(&csd->lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    qemu_mutex_unlock(&csd->lock);
    return NVME_SUCCESS;
}

static uint16_t csd_mrs_mgmt(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdMrsMgmtCmd *manage = (NvmeCsdMrsMgmtCmd *)cmd;
    uint16_t rsid = le16_to_cpu(manage->rsid);
    uint32_t sel = manage->sel;
    uint32_t numr = manage->numr;
    uint64_t prp1 = le64_to_cpu(manage->prp1);
    uint64_t prp2 = le64_to_cpu(manage->prp2);
    NvmeCsdMemoryRange *ranges = NULL;
    FemuCsdMrs *mrs;
    uint16_t id;
    uint16_t status = NVME_SUCCESS;

    switch (sel) {
    case 0:
        if (rsid != 0 || numr == 0 ||
            numr > CSD_EXEC_DATA_MAX / sizeof(NvmeCsdMemoryRange)) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }

        ranges = g_new0(NvmeCsdMemoryRange, numr);
        status = dma_write_prp(n, (uint8_t *)ranges,
                               numr * sizeof(*ranges), prp1, prp2);
        if (status) {
            g_free(ranges);
            return status;
        }

        qemu_mutex_lock(&csd->lock);
        if (g_hash_table_size(csd->mrs) >= CSD_MAX_MRS) {
            qemu_mutex_unlock(&csd->lock);
            g_free(ranges);
            return NVME_CAP_EXCEEDED | NVME_DNR;
        }
        while (csd->next_rsid == 0 || csd->next_rsid == UINT16_MAX ||
               csd_get_mrs_locked(csd, csd->next_rsid)) {
            csd->next_rsid++;
        }
        id = csd->next_rsid++;

        mrs = g_new0(FemuCsdMrs, 1);
        mrs->rsid = id;
        mrs->numr = numr;
        mrs->ranges = ranges;
        g_hash_table_insert(csd->mrs, GUINT_TO_POINTER((uint32_t)id), mrs);
        qemu_mutex_unlock(&csd->lock);

        cqe->n.result = cpu_to_le32(id);
        return NVME_SUCCESS;

    case 1:
        if (rsid == 0 || rsid == UINT16_MAX) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }

        qemu_mutex_lock(&csd->lock);
        if (!csd_get_mrs_locked(csd, rsid)) {
            qemu_mutex_unlock(&csd->lock);
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        g_hash_table_remove(csd->mrs, GUINT_TO_POINTER((uint32_t)rsid));
        qemu_mutex_unlock(&csd->lock);
        cqe->n.result = 0;
        return NVME_SUCCESS;

    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/* map each range to its AFDM, holding a reference on each for the job */
static uint16_t csd_build_exec_args_locked(FemuCsdState *csd,
                                           NvmeCsdMemoryRange *ranges,
                                           uint32_t numr, FemuCsdJob *job)
{
    void **mr_addr = g_new0(void *, numr);
    long long *mr_len = g_new0(long long, numr);
    FemuCsdAfdm **afdms = g_new0(FemuCsdAfdm *, numr);
    uint64_t bytes = 0;
    uint32_t i;

    for (i = 0; i < numr; i++) {
        uint32_t nsid = le32_to_cpu(ranges[i].nsid);
        uint32_t len = le32_to_cpu(ranges[i].len);
        uint64_t sb = le64_to_cpu(ranges[i].sb);
        FemuCsdAfdm *afdm;

        if (nsid != NVME_CSD_MR_AFDM_NSID) {
            goto invalid;
        }

        afdm = csd_get_afdm_locked(csd, sb);
        if (!afdm) {
            goto invalid;
        }
        if (len == 0) {
            len = afdm->size > UINT32_MAX ? UINT32_MAX : afdm->size;
        }
        if (len > afdm->size) {
            goto invalid;
        }

        mr_addr[i] = afdm->data;
        mr_len[i] = len;
        afdms[i] = afdm;
        bytes += len;
    }

    for (i = 0; i < numr; i++) {
        afdms[i]->refs++;
    }
    job->saved_numr = numr;
    job->saved_mr_addr = mr_addr;
    job->saved_mr_len = mr_len;
    job->saved_bytes = bytes;
    job->args.numr = numr;
    job->args.mr_addr = mr_addr;
    job->args.mr_len = mr_len;
    job->afdms = afdms;

    return NVME_SUCCESS;

invalid:
    g_free(mr_addr);
    g_free(mr_len);
    g_free(afdms);
    return NVME_INVALID_FIELD | NVME_DNR;
}

static void csd_job_free_locked(FemuCsdJob *job)
{
    uint32_t i;

    for (i = 0; job->afdms && i < job->saved_numr; i++) {
        csd_afdm_unref(job->afdms[i]);
    }
    csd_program_unref(job->program);
    g_free(job->cp_sb);
    g_free(job->cp_len);
    g_free(job->cp_scratch);
    g_free(job->afdms);
    g_free(job->saved_mr_addr);
    g_free(job->saved_mr_len);
    g_free(job->data);
    g_free(job);
}

static uint16_t csd_run_program(FemuCsdProgram *program, FemuCsdArgs *args,
                                int64_t *result)
{
    uint64_t copy_size;

    switch (program->type) {
    case NVME_CSD_CSF_TYPE_PHANTOM:
        if (args->numr >= 2) {
            copy_size = MIN(args->mr_len[0], args->mr_len[1]);
            memcpy(args->mr_addr[0], args->mr_addr[1], copy_size);
            *result = copy_size > INT64_MAX ? INT64_MAX : copy_size;
        }
        return NVME_SUCCESS;
    case NVME_CSD_CSF_TYPE_SHARED_LIB:
        if (!program->shared_lib_fn) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        *result = program->shared_lib_fn(args);
        return NVME_SUCCESS;
    case NVME_CSD_CSF_TYPE_EBPF:
#ifdef CONFIG_FEMU_CSD_UBPF
        if (!program->ubpf_vm) {
            return NVME_INVALID_FIELD | NVME_DNR;
        }
        if (program->ubpf_jit_fn) {
            *result = program->ubpf_jit_fn((struct ubpf_jit_args *)args);
        } else {
            uint64_t ubpf_result;

            if (ubpf_exec(program->ubpf_vm, (struct ubpf_jit_args *)args,
                          &ubpf_result) < 0) {
                return NVME_INVALID_FIELD | NVME_DNR;
            }
            *result = ubpf_result;
        }
        return NVME_SUCCESS;
#else
        return NVME_INVALID_FIELD | NVME_DNR;
#endif
    case CSD_KIND_CP_COPY:
    case CSD_KIND_CP_FNV64:
        return csd_cp_run_builtin(program, args, result);
    default:
        return NVME_INVALID_FIELD | NVME_DNR;
    }
}

/*
 * Hold the compute unit that frees up first for runtime from start, and
 * return when the hold ends; nr_cu bounds how many programs run at once.
 */
static int64_t csd_hold_cu_locked(FemuCsdState *csd, FemuCsdJob *job,
                                  uint64_t runtime)
{
    uint64_t start = job->arrival;
    uint64_t bytes = job->saved_bytes;
    uint64_t floor = 0;
    uint32_t cu = 0;
    uint32_t i;

    runtime = MIN(runtime, INT64_MAX);
    if (csd->params.preempt && csd->params.time_slice) {
        bool idle = false;

        for (i = 0; i < csd->params.nr_cu; i++) {
            if (csd->cu_next_avail[i] <= start) {
                if (!idle || csd->cu_next_avail[i] < csd->cu_next_avail[cu]) {
                    cu = i;
                    idle = true;
                }
            } else if (!idle &&
                       csd->cu_slice_avail[i] < csd->cu_slice_avail[cu]) {
                cu = i;
            }
        }
    } else {
        for (i = 1; i < csd->params.nr_cu; i++) {
            if (csd->cu_next_avail[i] < csd->cu_next_avail[cu]) {
                cu = i;
            }
        }
    }
    if (csd->params.stage_mbps && bytes) {
        uint64_t slice_bytes = job->chunk_bytes ? job->chunk_bytes : 4096;
        uint64_t slices = DIV_ROUND_UP(bytes, slice_bytes);
        uint64_t xfer = DIV_ROUND_UP(bytes * 1000, csd->params.stage_mbps);
        uint64_t tail = runtime / slices + !!(runtime % slices);

        /*
         * Equal slices: await the first input, then overlap the rest.
         * Even a fast unit must process the last slice after its DMA.
         */
        start = MAX(start, csd->stage_ready);
        csd->stage_ready = MIN(start, INT64_MAX - xfer) + xfer;
        start += DIV_ROUND_UP(xfer, slices);
        floor = csd->stage_ready + tail;
    }
    if (csd->params.preempt && csd->params.time_slice) {
        uint64_t q = csd->params.time_slice;
        uint64_t ctx = csd->params.context_switch_time;
        uint64_t job_end;

        if (start >= csd->cu_next_avail[cu]) {
            job_end = MIN(MAX(start + runtime, floor), (uint64_t)INT64_MAX);
            csd->cu_next_avail[cu] = job_end;
            csd->cu_slice_avail[cu] = MIN(start + MIN(runtime, q),
                                          (uint64_t)INT64_MAX);
        } else {
            uint64_t slot = MAX(start, csd->cu_slice_avail[cu]);
            uint64_t rem = csd->cu_next_avail[cu] > slot ?
                           csd->cu_next_avail[cu] - slot : 0;
            uint64_t job_slices = DIV_ROUND_UP(runtime, q);
            uint64_t other_slices = rem / q;
            uint64_t inter = MIN(job_slices > 0 ? job_slices - 1 : 0,
                                 other_slices);
            uint64_t extra = inter * (q + ctx);
            uint64_t total_ctx = (inter + 1) * 2 * ctx;

            job_end = slot + ctx + runtime + extra;
            job_end = MIN(MAX(job_end, floor), (uint64_t)INT64_MAX);
            csd->cu_next_avail[cu] = MIN(csd->cu_next_avail[cu] +
                                         runtime + total_ctx,
                                         (uint64_t)INT64_MAX);
            csd->cu_slice_avail[cu] = MIN(slot + ctx + MIN(runtime, q),
                                          (uint64_t)INT64_MAX);
        }
        return job_end;
    }
    start = MAX(start, csd->cu_next_avail[cu]);
    csd->cu_next_avail[cu] = MIN(MAX(start + runtime, floor), INT64_MAX);
    return csd->cu_next_avail[cu];
}

/* Set the result and completion time of a run. */
static void csd_finish_locked(FemuCsdState *csd, FemuCsdJob *job,
                              uint16_t status, int64_t result, int64_t host_ns)
{
    NvmeRequest *req = job->req;
    uint64_t runtime = job->runtime;

    req->status = status;
    /* CP returns the whole 64-bit value (CP Figure 23); CEMU saturates it */
    if (!status && job->cp) {
        req->cqe.res64 = cpu_to_le64(result);
    } else if (!status) {
        req->cqe.n.result = result > UINT32_MAX ? UINT32_MAX : result;
    }

    if (job->reserved_end) {
        /* A known runtime booked a unit before host execution. */
        req->expire_time = job->reserved_end;
    } else if (!status) {
        /*
         * A program that names no runtime is charged the time it took the
         * host to run it, scaled: by the program's own factor (tenths) when
         * it gave one, else by the device's csf_runtime_scale. Its unit is
         * known only now.
         */
        uint64_t scale10 = job->program->runtime_scale ?
                           job->program->runtime_scale :
                           (uint64_t)csd->params.csf_runtime_scale * 10;

        runtime = host_ns > 0 ? host_ns * scale10 / 10 : 0;
        if (runtime || csd->params.stage_mbps) {
            req->expire_time = csd_hold_cu_locked(csd, job, runtime);
        }
    }
    req->expire_time = MAX(req->expire_time, job->bandwidth_end);
    req->reqlat = req->expire_time - job->arrival;

    /*
     * The completion carries the program's result, so it cannot go out
     * before the host has run the program: a runtime shorter than the host's
     * own is not reached, unless csd_pause hides the host run.
     */
    if (!status && !csd->params.pause && !csd->overrun_warned &&
        host_ns > 0 && runtime < (uint64_t)host_ns) {
        csd->overrun_warned = true;
        warn_report("femu-csd: a program took longer on the host than its "
                    "modelled run time; its completions follow host time");
    }
}

static gint csd_job_cmp(gconstpointer a, gconstpointer b, gpointer opaque)
{
    const FemuCsdJob *x = a, *y = b;

    if (x->priority_delta != y->priority_delta) {
        return y->priority_delta - x->priority_delta;
    }
    if (x->deadline != y->deadline) {
        return x->deadline < y->deadline ? -1 : 1;
    }
    return (x->enqueue_id > y->enqueue_id) - (x->enqueue_id < y->enqueue_id);
}

static FemuCsdJob *csd_next_job_locked(FemuCsdState *csd)
{
    return g_sequence_is_empty(csd->ready) ? NULL :
           g_sequence_get(g_sequence_get_begin_iter(csd->ready));
}

/* Only the best job of each idle program competes for a compute unit. */
static void csd_refresh_ready_locked(FemuCsdState *csd, FemuCsdProgram *program)
{
    FemuCsdJob *head = NULL;

    if (!program->busy && !g_sequence_is_empty(program->waiting)) {
        head = g_sequence_get(g_sequence_get_begin_iter(program->waiting));
    }
    if (program->ready_iter) {
        if (g_sequence_get(program->ready_iter) == head) {
            return;
        }
        g_sequence_remove(program->ready_iter);
        program->ready_iter = NULL;
    }
    if (head) {
        program->ready_iter = g_sequence_insert_sorted(csd->ready, head,
                                                       csd_job_cmp, NULL);
        qemu_cond_signal(&csd->job_cond);
    }
}

/* Remove an admitted job, including one cancelled before dispatch. */
static void csd_dequeue_locked(FemuCsdState *csd, FemuCsdJob *job)
{
    g_sequence_remove(job->waiting_iter);
    job->waiting_iter = NULL;
    csd_refresh_ready_locked(csd, job->program);
    QTAILQ_REMOVE(&csd->pending, job, entry);
    if (job->runtime && !job->reserved_end) {
        csd->deferred_holds--;
    }
}

/*
 * One thread per compute unit runs the programs, so a long one holds neither
 * a poller nor any lock the pollers or the admin queue take.
 */
static void *csd_worker(void *opaque)
{
    FemuCsdState *csd = opaque;
    FemuCtrl *n = csd->n;
    FemuCsdProgram *dead;
    FemuCsdJob *job;
    struct rte_ring *ring;
    int64_t result, host_ns;
    uint16_t status;

    qemu_mutex_lock(&csd->lock);
    while (!csd->stopping) {
        dead = QSLIST_FIRST(&csd->dead);
        if (dead) {
            QSLIST_REMOVE_HEAD(&csd->dead, dead);
            qemu_mutex_unlock(&csd->lock);
            csd_program_destroy(dead);
            qemu_mutex_lock(&csd->lock);
            continue;
        }

        job = csd_next_job_locked(csd);
        if (!job) {
            qemu_cond_wait(&csd->job_cond, &csd->lock);
            continue;
        }
        job->program->busy = job->req != NULL;
        csd_dequeue_locked(csd, job);
        if (!job->req) {
            csd_job_free_locked(job);
            continue;
        }

        if (job->runtime && !job->reserved_end) {
            job->reserved_end = csd_hold_cu_locked(csd, job, job->runtime);
        }
        QTAILQ_INSERT_TAIL(&csd->running, job, entry);
        qemu_mutex_unlock(&csd->lock);

        /*
         * With csd_pause the guest and the device clock stop for the run. A
         * teardown that cancels the wait fails the job instead of running it.
         */
        result = 0;
        status = NVME_SUCCESS;
        if (csd->params.pause &&
            !femu_freeze_begin(&csd->stopping, csd->params.pause_max_ms)) {
            status = NVME_CMD_ABORT_REQ;
        }
        host_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        if (!status && job->cp) {
            status = csd_cp_job_prepare(csd, job);
        }
        if (!status) {
            FemuCsdArgs args = job->args;

            status = csd_run_program(job->program, &args, &result);
        }
        host_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - host_ns;
        if (csd->params.pause) {
            femu_freeze_end();
            nvme_wake_all_workers(n, false);
        }

        qemu_mutex_lock(&csd->lock);
        if (job->cp && !status) {
            csd_cp_job_commit_locked(csd, job);
        }
        job->program->busy = false;
        csd_refresh_ready_locked(csd, job->program);
        if (job->req) {
            csd_finish_locked(csd, job, status, result, host_ns);
        }

        /*
         * Hand the request to the poller that fetched it. Its ring is shared
         * with the FTL thread and may be full for a moment; keep the job on
         * the running list meanwhile, so a queue deletion can still drop it.
         */
        ring = n->use_ftl_thread ? n->to_poller[job->poller] :
                                   n->to_ftl[job->poller];
        while (job->req && !csd->stopping &&
               femu_ring_enqueue(ring, (void *)&job->req, 1) != 1) {
            qemu_mutex_unlock(&csd->lock);
            g_usleep(100);
            qemu_mutex_lock(&csd->lock);
        }
        if (job->req && !csd->stopping) {
            nvme_wake_poller(n, job->poller);
        }
        QTAILQ_REMOVE(&csd->running, job, entry);
        csd_job_free_locked(job);
    }
    qemu_mutex_unlock(&csd->lock);

    return NULL;
}

/* called by the poller once it has finished with the request */
void csd_exec_defer(FemuCtrl *n, NvmeRequest *req, int poller)
{
    FemuCsdState *csd = csd_state(n);
    FemuCsdJob *job = req->opaque;
    FemuCsdProgram *program = job->program;

    req->opaque = NULL;
    job->poller = poller;
    qemu_mutex_lock(&csd->lock);
    if (!job->deadline) {
        job->deadline = INT64_MAX;
    }
    if (!program->waiting) {
        program->waiting = g_sequence_new(NULL);
    }
    job->enqueue_id = ++csd->enqueue_id;
    job->waiting_iter = g_sequence_insert_sorted(program->waiting, job,
                                                 csd_job_cmp, NULL);
    QTAILQ_INSERT_TAIL(&csd->pending, job, entry);
    csd_refresh_ready_locked(csd, program);
    qemu_mutex_unlock(&csd->lock);
}

/*
 * Freeing one SQ or all of them (sq == NULL), with pollers paused. Forget
 * its requests held by Execute jobs, so a program that returns later does not
 * complete into freed memory; the caller then drains the rings, which covers
 * any completion posted before this.
 */
void femu_csd_drain_sq(FemuCtrl *n, NvmeSQueue *sq)
{
    FemuCsdState *csd = csd_state(n);
    FemuCsdJob *job, *next;

    if (!csd) {
        return;
    }

    qemu_mutex_lock(&csd->lock);
    QTAILQ_FOREACH_SAFE(job, &csd->pending, entry, next) {
        if (job->req && (!sq || job->req->sq == sq)) {
            csd_dequeue_locked(csd, job);
            csd_job_free_locked(job);
        }
    }
    QTAILQ_FOREACH(job, &csd->running, entry) {
        if (job->req && (!sq || job->req->sq == sq)) {
            job->req = NULL;
        }
    }
    qemu_mutex_unlock(&csd->lock);
}

/* Snapshot the policy so Set QoS and Delete never invalidate queued work. */
static void csd_group_charge(FemuCsdGroup *group, FemuCsdJob *job,
                             int64_t arrival)
{
    job->priority_delta = group->prio - 5;
    if ((group->qos_flags & 2) && group->deadline) {
        job->deadline = MIN(arrival, INT64_MAX - group->deadline) +
                        group->deadline;
    }
    if ((group->qos_flags & 1) && group->bandwidth) {
        uint64_t bytes = job->saved_bytes;
        int64_t duration;

        /* At most 32768 ranges of UINT32_MAX bytes, in decimal MB/s. */
        duration = DIV_ROUND_UP(bytes * 1000, group->bandwidth);
        group->bandwidth_end = MIN(MAX(arrival, group->bandwidth_end),
                                   INT64_MAX - duration) + duration;
        job->bandwidth_end = group->bandwidth_end;
    }
}

/*
 * Check the command and take what the program needs here on the poller, then
 * leave the run itself to a compute unit thread.
 */
static uint16_t csd_exec(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdExecCmd *exec = (NvmeCsdExecCmd *)cmd;
    uint16_t pind = le16_to_cpu(exec->pind);
    uint16_t rsid = le16_to_cpu(exec->rsid);
    uint32_t numr = le32_to_cpu(exec->numr);
    uint32_t dlen = le32_to_cpu(exec->dlen);
    uint32_t group_id = exec->group;
    uint32_t chunk_nlb = le32_to_cpu(cmd->cdw14) >> 8;
    FemuCsdGroup *group;
    uint64_t runtime = le32_to_cpu(exec->runtime);
    FemuCsdProgram *program;
    FemuCsdMrs *mrs;
    uint8_t *data = NULL;
    NvmeCsdMemoryRange *ranges = NULL;
    FemuCsdJob *job;
    uint16_t status;

    if (dlen == 0 && numr > 0) {
        dlen = numr * sizeof(NvmeCsdMemoryRange);
    }

    if (pind == 0 || (rsid == 0 && numr == 0) ||
        numr > CSD_EXEC_DATA_MAX / sizeof(NvmeCsdMemoryRange)) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (rsid != 0 && numr != 0) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    if (dlen < numr * sizeof(NvmeCsdMemoryRange) || dlen > CSD_EXEC_DATA_MAX) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    if (numr) {
        data = g_malloc0(dlen);
        status = dma_write_cmd(n, cmd, data, dlen);
        if (status) {
            g_free(data);
            return status;
        }
        ranges = (NvmeCsdMemoryRange *)data;
    }

    job = g_new0(FemuCsdJob, 1);
    qemu_mutex_lock(&csd->lock);
    program = csd_get_program_locked(csd, pind);
    group = csd_get_group_locked(csd, group_id);
    if (!program || !program->active || (group_id && !group)) {
        status = NVME_INVALID_FIELD | NVME_DNR;
        goto fail;
    }

    if (runtime == 0) {
        runtime = program->runtime;
    }

    if (rsid) {
        mrs = csd_get_mrs_locked(csd, rsid);
        if (!mrs) {
            status = NVME_INVALID_FIELD | NVME_DNR;
            goto fail;
        }
        ranges = mrs->ranges;
        numr = mrs->numr;
        dlen = 0;
    }

    status = csd_build_exec_args_locked(csd, ranges, numr, job);
    if (status) {
        goto fail;
    }
    job->arrival = req->expire_time;
    job->chunk_bytes = chunk_nlb ?
                       ((uint64_t)chunk_nlb << req->ns->lbaf.lbads) : 4096;
    program->refs++;
    if (group) {
        csd_group_charge(group, job, req->expire_time);
    }
    /*
     * With QoS, reserve in dispatch order so a queued lower-priority
     * job cannot take the next modeled unit before its turn. Include
     * ungrouped work and drain all such reservations after group deletion.
     */
    if (runtime) {
        if (csd->deferred_holds || g_hash_table_size(csd->groups)) {
            csd->deferred_holds++;
        } else {
            job->reserved_end = csd_hold_cu_locked(csd, job, runtime);
        }
    }
    qemu_mutex_unlock(&csd->lock);

    job->program = program;
    job->args.cparam1 = le64_to_cpu(exec->cparam1);
    job->args.cparam2 = le64_to_cpu(exec->cparam2);
    job->args.data_buffer = data && dlen > numr * sizeof(NvmeCsdMemoryRange) ?
                            data + numr * sizeof(NvmeCsdMemoryRange) : NULL;
    job->args.buffer_len = job->args.data_buffer ?
                           dlen - numr * sizeof(NvmeCsdMemoryRange) : 0;
    job->data = data;
    job->runtime = runtime;
    job->req = req;
    req->opaque = job;
    req->defer = csd_exec_defer;

    return NVME_SUCCESS;

fail:
    qemu_mutex_unlock(&csd->lock);
    g_free(job);
    g_free(data);
    return status;
}

static uint16_t csd_normalize_prio(int8_t *prio)
{
    if (*prio == 0) {
        *prio = 5;
    }

    if (*prio < 1 || *prio > 9) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    return NVME_SUCCESS;
}

static uint16_t csd_create_group(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdCreateGroupCmd *create = (NvmeCsdCreateGroupCmd *)cmd;
    FemuCsdGroup *group;
    uint32_t id;
    int8_t prio = create->prio;
    uint16_t status;

    status = csd_normalize_prio(&prio);
    if (status) {
        return status;
    }

    group = g_new0(FemuCsdGroup, 1);
    group->prio = prio;
    group->qos_flags = create->qos_flags;
    group->bandwidth = le32_to_cpu(create->bandwidth);
    group->deadline = le32_to_cpu(create->deadline);

    qemu_mutex_lock(&csd->lock);
    if (g_hash_table_size(csd->groups) == UINT8_MAX) {
        qemu_mutex_unlock(&csd->lock);
        g_free(group);
        return NVME_INVALID_FIELD | NVME_DNR;
    }
    do {
        id = csd->next_group_id;
        csd->next_group_id = id == UINT8_MAX ? 1 : id + 1;
    } while (csd_get_group_locked(csd, id));
    group->id = id;
    g_hash_table_insert(csd->groups, GUINT_TO_POINTER(id), group);
    qemu_mutex_unlock(&csd->lock);

    req->cqe.n.result = cpu_to_le32(id);
    return NVME_SUCCESS;
}

static uint16_t csd_set_qos(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdSetQosCmd *set = (NvmeCsdSetQosCmd *)cmd;
    uint32_t id = le32_to_cpu(set->id);
    int8_t prio = set->prio;
    FemuCsdGroup *group;
    uint16_t status;

    status = csd_normalize_prio(&prio);
    if (status) {
        return status;
    }

    qemu_mutex_lock(&csd->lock);
    group = csd_get_group_locked(csd, id);
    if (!group) {
        qemu_mutex_unlock(&csd->lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    group->prio = prio;
    group->qos_flags = set->qos_flags;
    group->bandwidth = le32_to_cpu(set->bandwidth);
    group->deadline = le32_to_cpu(set->deadline);
    qemu_mutex_unlock(&csd->lock);

    return NVME_SUCCESS;
}

static uint16_t csd_delete_group(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdDeleteGroupCmd *delete = (NvmeCsdDeleteGroupCmd *)cmd;
    uint32_t id = le32_to_cpu(delete->id);

    qemu_mutex_lock(&csd->lock);
    if (!csd_get_group_locked(csd, id)) {
        qemu_mutex_unlock(&csd->lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    g_hash_table_remove(csd->groups, GUINT_TO_POINTER(id));
    qemu_mutex_unlock(&csd->lock);

    return NVME_SUCCESS;
}

static uint16_t csd_alloc_fdm(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdAllocFdmCmd *alloc = (NvmeCsdAllocFdmCmd *)cmd;
    FemuCsdAfdm *afdm;
    uint64_t size = le64_to_cpu(alloc->size);
    uint32_t id;

    if (alloc->type != NVME_CSD_FDM_TYPE_HOST || size == 0) {
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    qemu_mutex_lock(&csd->lock);
    if (size > csd->fdm_capacity - csd->fdm_used) {
        qemu_mutex_unlock(&csd->lock);
        return NVME_CAP_EXCEEDED | NVME_DNR;
    }

    afdm = g_try_new0(FemuCsdAfdm, 1);
    if (!afdm) {
        qemu_mutex_unlock(&csd->lock);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    afdm->data = g_try_malloc0(size);
    if (!afdm->data) {
        g_free(afdm);
        qemu_mutex_unlock(&csd->lock);
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }

    id = csd->next_afdm_id++;
    if (id == 0) {
        csd->next_afdm_id = 1;
        id = csd->next_afdm_id++;
    }

    afdm->id = id;
    afdm->refs = 1;
    afdm->csd = csd;
    afdm->size = size;

    g_hash_table_insert(csd->afdms, GUINT_TO_POINTER(id), afdm);
    csd->fdm_used += size;
    qemu_mutex_unlock(&csd->lock);

    req->cqe.n.result = cpu_to_le32(id);
    return NVME_SUCCESS;
}

static uint16_t csd_dealloc_afdm(FemuCtrl *n, NvmeCmd *cmd)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdDeallocAfdmCmd *dealloc = (NvmeCsdDeallocAfdmCmd *)cmd;
    uint32_t id = le32_to_cpu(dealloc->id);
    FemuCsdAfdm *afdm;

    qemu_mutex_lock(&csd->lock);
    afdm = csd_get_afdm_locked(csd, id);
    if (!afdm) {
        qemu_mutex_unlock(&csd->lock);
        return NVME_INVALID_FIELD | NVME_DNR;
    }

    g_hash_table_remove(csd->afdms, GUINT_TO_POINTER(id));
    qemu_mutex_unlock(&csd->lock);

    return NVME_SUCCESS;
}

static uint16_t csd_read_afdm(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdReadAfdmCmd *read = (NvmeCsdReadAfdmCmd *)cmd;
    uint32_t id = le32_to_cpu(read->id);
    uint64_t offset = le64_to_cpu(read->offset);
    uint64_t size = le64_to_cpu(read->size);
    FemuCsdAfdm *afdm;
    uint16_t status;

    status = nvme_check_mdts(n, size);
    if (status) {
        return status;
    }

    qemu_mutex_lock(&csd->lock);
    afdm = csd_get_afdm_locked(csd, id);
    status = csd_check_afdm_range(afdm, offset, size);
    if (!status) {
        afdm->refs++;
    }
    qemu_mutex_unlock(&csd->lock);

    if (!status) {
        status = dma_read_cmd(n, cmd, afdm->data + offset, size);
        qemu_mutex_lock(&csd->lock);
        csd_afdm_unref(afdm);
        qemu_mutex_unlock(&csd->lock);
    }

    if (status) {
        return status | NVME_DNR;
    }

    req->cqe.n.result = cpu_to_le32((uint32_t)size);
    return NVME_SUCCESS;
}

static uint16_t csd_write_afdm(FemuCtrl *n, NvmeCmd *cmd, NvmeRequest *req)
{
    FemuCsdState *csd = csd_state(n);
    NvmeCsdWriteAfdmCmd *write = (NvmeCsdWriteAfdmCmd *)cmd;
    uint32_t id = le32_to_cpu(write->id);
    uint64_t offset = le64_to_cpu(write->offset);
    uint64_t size = le64_to_cpu(write->size);
    FemuCsdAfdm *afdm;
    uint16_t status;

    status = nvme_check_mdts(n, size);
    if (status) {
        return status;
    }

    qemu_mutex_lock(&csd->lock);
    afdm = csd_get_afdm_locked(csd, id);
    status = csd_check_afdm_range(afdm, offset, size);
    if (!status) {
        afdm->refs++;
    }
    qemu_mutex_unlock(&csd->lock);

    if (!status) {
        status = dma_write_cmd(n, cmd, afdm->data + offset, size);
        qemu_mutex_lock(&csd->lock);
        csd_afdm_unref(afdm);
        qemu_mutex_unlock(&csd->lock);
    }

    if (status) {
        return status | NVME_DNR;
    }

    req->cqe.n.result = cpu_to_le32((uint32_t)size);
    return NVME_SUCCESS;
}

/*
 * The FTL thread owns mapping lookups and NAND reservations. Hold the
 * allocation stable through the read and publish bytes only on success.
 */
uint64_t csd_ftl_nvm_to_afdm(FemuCtrl *n, NvmeRequest *req)
{
    NvmeNamespace *ns = req->ns;
    const NvmeCsdNvmToAfdmCmd *copy = (const void *)&req->cmd;
    FemuCsdState *csd = csd_state(n);
    uint64_t offset = le64_to_cpu(copy->offset);
    uint64_t size = (uint64_t)req->nlb << ns->lbaf.lbads;
    uint64_t src = ns->backend_offset + (req->slba << ns->lbaf.lbads);
    FemuCsdAfdm *afdm;
    uint64_t lat;

    QEMU_LOCK_GUARD(&csd->lock);
    afdm = csd_get_afdm_locked(csd, le32_to_cpu(copy->id));
    req->status = csd_check_afdm_range(afdm, offset, size);
    if (req->status) {
        return 0;
    }
    lat = ssd_read(ns->ssd, req);
    if (req->status == NVME_SUCCESS) {
        backend_lock_range(n->mbe, src, size);
        memcpy(afdm->data + offset, (uint8_t *)n->mbe->logical_space + src,
               size);
        backend_unlock_range(n->mbe, src, size);
        req->cqe.n.result = cpu_to_le32(size);
    }
    return lat;
}

static uint16_t csd_prepare_copy(NvmeNamespace *ns, NvmeCmd *cmd,
                                 NvmeRequest *req)
{
    const NvmeCsdNvmToAfdmCmd *copy = (const void *)cmd;
    uint64_t slba = le64_to_cpu(copy->slba);
    uint32_t nlb = le16_to_cpu(copy->nlb) + 1;
    uint64_t limit = MIN(le64_to_cpu(ns->id_ns.nsze),
                         ns->size >> ns->lbaf.lbads);

    if (!ns->ssd || !ssd_has_l2p(ns->ssd)) {
        return NVME_INTERNAL_DEV_ERROR | NVME_DNR;
    }
    if (slba >= limit || nlb > limit - slba) {
        return NVME_LBA_RANGE | NVME_DNR;
    }
    req->slba = slba;
    req->nlb = nlb;
    return NVME_SUCCESS;
}

/*
 * Map an admin opcode of the legacy CEMU layout to the current one; -1
 * refuses an opcode that the active layout does not have. Each layout
 * answers only its own opcodes, as one firmware would.
 */
static int csd_admin_opcode(FemuCtrl *n, uint8_t opc)
{
    bool legacy = n->csd_params.legacy_opcodes;

    switch (opc) {
    case NVME_ADM_CMD_CSD_MRS_MGMT:
    case NVME_ADM_CMD_CSD_COMPUTE_LOAD:
    case NVME_ADM_CMD_CSD_COMPUTE_ACTIVATE:
    case NVME_ADM_CMD_CSD_COMPUTE_LOAD_DATA:
        return legacy ? -1 : opc;
    case NVME_ADM_CMD_CSD_LEGACY_MRS_MGMT:
        return legacy ? NVME_ADM_CMD_CSD_MRS_MGMT : -1;
    case NVME_ADM_CMD_CSD_LEGACY_LOAD:
        return legacy ? NVME_ADM_CMD_CSD_COMPUTE_LOAD : -1;
    case NVME_ADM_CMD_CSD_LEGACY_ACTIVATE:
        return legacy ? NVME_ADM_CMD_CSD_COMPUTE_ACTIVATE : -1;
    case NVME_ADM_CMD_CSD_LEGACY_LOAD_DATA:
        return legacy ? NVME_ADM_CMD_CSD_COMPUTE_LOAD_DATA : -1;
    default:
        return opc;
    }
}

static uint16_t csd_io_cmd(FemuCtrl *n, NvmeNamespace *ns, NvmeCmd *cmd,
                           NvmeRequest *req)
{
    if (NS_SLM(ns)) {
        return csd_slm_io_cmd(n, ns, cmd, req);
    }
    if (NS_CP(ns)) {
        return csd_cp_io_cmd(n, ns, cmd, req);
    }
    switch (cmd->opcode) {
    case NVME_CMD_READ:
    case NVME_CMD_WRITE:
        return nvme_rw(n, ns, cmd, req);
    case NVME_CMD_CSD_ALLOC_FDM:
        return csd_alloc_fdm(n, cmd, req);
    case NVME_CMD_CSD_DEALLOC_AFDM:
        return csd_dealloc_afdm(n, cmd);
    case NVME_CMD_CSD_NVM_TO_AFDM:
        return csd_prepare_copy(ns, cmd, req);
    case NVME_CMD_CSD_EXEC:
        return csd_exec(n, cmd, req);
    case NVME_CMD_CSD_READ_AFDM:
        return csd_read_afdm(n, cmd, req);
    case NVME_CMD_CSD_WRITE_AFDM:
        return csd_write_afdm(n, cmd, req);
    case NVME_CMD_CSD_CREATE_GROUP:
        return csd_create_group(n, cmd, req);
    case NVME_CMD_CSD_SET_QOS:
        return csd_set_qos(n, cmd);
    case NVME_CMD_CSD_DELETE_GROUP:
        return csd_delete_group(n, cmd);
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

static uint16_t csd_admin_cmd(FemuCtrl *n, NvmeCmd *cmd, NvmeCqe *cqe)
{
    /*
     * csd_init() of the CSD namespace builds the program and range set
     * tables. A controller with no CSD namespace has none, and csd_cp
     * already needs one.
     */
    if (!csd_state(n)) {
        return NVME_INVALID_OPCODE | NVME_DNR;
    }

    switch (csd_admin_opcode(n, cmd->opcode)) {
    case NVME_ADM_CMD_CSD_MRS_MGMT:
        return csd_mrs_mgmt(n, cmd, cqe);
    case NVME_ADM_CMD_CSD_COMPUTE_LOAD:
    case NVME_ADM_CMD_CSD_COMPUTE_LOAD_DATA:
        return csd_compute_load(n, cmd);
    case NVME_ADM_CMD_CSD_COMPUTE_ACTIVATE:
        return csd_compute_activate(n, cmd);
    case NVME_ADM_CMD_CP_LOAD_PROGRAM:
    case NVME_ADM_CMD_CP_PROGRAM_ACT:
    case NVME_ADM_CMD_CP_MRS_MGMT:
        if (CSD_CP(n)) {
            return csd_cp_admin_cmd(n, cmd, cqe);
        }
        return NVME_INVALID_OPCODE | NVME_DNR;
    default:
        return NVME_INVALID_OPCODE | NVME_DNR;
    }
}

const FemuExtCtrlOps femu_csd_ext_ops = {
    .name           = "csd",
    .init_ctrl_name = csd_init_ctrl_str,
    .init           = csd_init,
    .exit           = csd_exit,
    .admin_cmd_cqe  = csd_admin_cmd,
    .io_cmd         = csd_io_cmd,
    .get_log        = csd_cp_get_log,
};
