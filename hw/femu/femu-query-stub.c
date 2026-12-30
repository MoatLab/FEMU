/* SPDX-License-Identifier: GPL-2.0-or-later */
/* query-femu for a build without the femu device. */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-femu.h"

FemuInfo *coroutine_fn qmp_query_femu(const char *path, bool has_nsid,
                                      uint32_t nsid, bool has_kind,
                                      FemuQueryKind kind, bool has_offset,
                                      uint32_t offset, bool has_limit,
                                      uint32_t limit, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
    return NULL;
}

FemuIoStages *qmp_query_femu_stages(const char *path, bool has_nsid,
                                    uint32_t nsid, bool has_reset,
                                    bool reset, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
    return NULL;
}

FemuEvents *qmp_query_femu_events(const char *path, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
    return NULL;
}

void qmp_femu_events_start(const char *path, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
}

void qmp_femu_events_stop(const char *path, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
}

void qmp_femu_save_data(const char *path, const char *file,
                        bool has_background, bool background, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
}

FemuMemory *qmp_query_femu_memory(const char *path, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
    return NULL;
}

FemuMigrationInfo *qmp_query_femu_migration(const char *path, Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
    return NULL;
}

FemuMigrationInfo *qmp_femu_set_migration_peer(const char *path,
                                                FemuMigrationCaps *peer,
                                                Error **errp)
{
    error_setg(errp, "this QEMU is built without the femu device");
    return NULL;
}
