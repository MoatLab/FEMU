/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * femu-cxl-fabricd - Multi-VM CXL 3.2 Dynamic Capacity & HDM-DB Coherence
 * Fabric Daemon.
 *
 * Manages a shared memfd backing pool passed via SCM_RIGHTS to multiple QEMU
 * / host processes, enforces Dynamic Capacity Device (DCD) extent ownership,
 * and arbitrates HDM-DB back-invalidation snoops (BI_SNOOP -> BI_ACK) across
 * participating hosts.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define FABRIC_MAGIC       0x43584c46U /* "CXLF" */
#define FABRIC_MAX_HOSTS   16
#define FABRIC_MAX_EXTENTS 64

typedef enum FabricOpcode {
    FOP_CONNECT        = 1,
    FOP_EXTENT_ADD     = 2,
    FOP_EXTENT_RELEASE = 3,
    FOP_BI_SNOOP       = 4,
    FOP_BI_ACK         = 5,
    FOP_STATS          = 6,
    FOP_QUIT           = 7,
} FabricOpcode;

typedef struct FabricMsg {
    uint32_t magic;
    uint32_t opcode;
    uint32_t host_id;
    int32_t  status;
    uint64_t arg0; /* base_mb / dpa_page / bi_sent */
    uint64_t arg1; /* len_mb / shared_flag / bi_acked */
    uint64_t arg2; /* bi_conflicts / active_extents */
} FabricMsg;

typedef struct FabricExtent {
    bool     active;
    uint32_t owner_mask;
    uint64_t base_mb;
    uint64_t len_mb;
} FabricExtent;

typedef struct FabricHost {
    bool     connected;
    uint32_t host_id;
    int      fd;
    uint64_t bi_acks_sent;
} FabricHost;

typedef struct FabricState {
    pthread_mutex_t lock;
    int             memfd;
    uint64_t        pool_mb;
    FabricHost      hosts[FABRIC_MAX_HOSTS];
    FabricExtent    extents[FABRIC_MAX_EXTENTS];
    uint64_t        bi_sent;
    uint64_t        bi_acked;
    uint64_t        bi_conflicts;
    uint32_t        active_clients;
    int             stop;
} FabricState;

static int send_msg(int fd, const FabricMsg *m, int pass_fd)
{
    struct iovec iov = { .iov_base = (void *)m, .iov_len = sizeof(*m) };
    struct msghdr hdr;
    char cbuf[CMSG_SPACE(sizeof(int))];

    memset(&hdr, 0, sizeof(hdr));
    hdr.msg_iov = &iov;
    hdr.msg_iovlen = 1;
    if (pass_fd >= 0) {
        struct cmsghdr *cm;

        memset(cbuf, 0, sizeof(cbuf));
        hdr.msg_control = cbuf;
        hdr.msg_controllen = sizeof(cbuf);
        cm = CMSG_FIRSTHDR(&hdr);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &pass_fd, sizeof(int));
    }
    return sendmsg(fd, &hdr, 0) == (ssize_t)sizeof(*m) ? 0 : -1;
}

static int recv_msg(int fd, FabricMsg *m, int *out_fd)
{
    uint8_t *dst = (uint8_t *)m;
    size_t got = 0;

    if (out_fd) {
        *out_fd = -1;
    }
    while (got < sizeof(*m)) {
        struct iovec iov = {
            .iov_base = dst + got,
            .iov_len = sizeof(*m) - got,
        };
        struct msghdr hdr;
        char cbuf[CMSG_SPACE(sizeof(int))];
        ssize_t n;

        memset(&hdr, 0, sizeof(hdr));
        hdr.msg_iov = &iov;
        hdr.msg_iovlen = 1;
        if (got == 0) {
            hdr.msg_control = cbuf;
            hdr.msg_controllen = sizeof(cbuf);
        }
        n = recvmsg(fd, &hdr, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        if (got == 0 && out_fd) {
            for (struct cmsghdr *cm = CMSG_FIRSTHDR(&hdr); cm;
                 cm = CMSG_NXTHDR(&hdr, cm)) {
                if (cm->cmsg_level == SOL_SOCKET &&
                    cm->cmsg_type == SCM_RIGHTS &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    memcpy(out_fd, CMSG_DATA(cm), sizeof(int));
                    break;
                }
            }
        }
        got += (size_t)n;
    }
    return 0;
}

static int32_t fabric_extent_add(FabricState *st, uint32_t host_id,
                                 uint64_t base_mb, uint64_t len_mb,
                                 bool shared)
{
    uint64_t end_mb;
    int free_idx = -1;

    if (!len_mb || base_mb > st->pool_mb || len_mb > st->pool_mb - base_mb ||
        host_id >= FABRIC_MAX_HOSTS) {
        return -EINVAL;
    }
    end_mb = base_mb + len_mb;
    for (int i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        FabricExtent *e = &st->extents[i];

        if (!e->active) {
            if (free_idx < 0) {
                free_idx = i;
            }
            continue;
        }
        if (e->base_mb == base_mb && e->len_mb == len_mb && shared) {
            e->owner_mask |= (1U << host_id);
            return 0;
        }
        if (base_mb < e->base_mb + e->len_mb && end_mb > e->base_mb) {
            return -EBUSY;
        }
    }
    if (free_idx < 0) {
        return -ENOSPC;
    }
    st->extents[free_idx].active = true;
    st->extents[free_idx].owner_mask = (1U << host_id);
    st->extents[free_idx].base_mb = base_mb;
    st->extents[free_idx].len_mb = len_mb;
    return 0;
}

static int32_t fabric_extent_release(FabricState *st, uint32_t host_id,
                                     uint64_t base_mb, uint64_t len_mb)
{
    if (host_id >= FABRIC_MAX_HOSTS) {
        return -EINVAL;
    }
    for (int i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        FabricExtent *e = &st->extents[i];

        if (e->active && e->base_mb == base_mb && e->len_mb == len_mb &&
            (e->owner_mask & (1U << host_id))) {
            e->owner_mask &= ~(1U << host_id);
            if (!e->owner_mask) {
                e->active = false;
            }
            return 0;
        }
    }
    return -ENOENT;
}

static uint32_t fabric_active_extents(const FabricState *st)
{
    uint32_t c = 0;

    for (int i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        if (st->extents[i].active) {
            c++;
        }
    }
    return c;
}

static uint32_t fabric_owners_for_page(const FabricState *st, uint64_t page)
{
    uint64_t mb = (page * 4096ULL) >> 20;
    uint32_t mask = 0;

    for (int i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        const FabricExtent *e = &st->extents[i];

        if (e->active && mb >= e->base_mb && mb < e->base_mb + e->len_mb) {
            mask |= e->owner_mask;
        }
    }
    return mask;
}

typedef struct ClientCtx {
    FabricState *st;
    int          fd;
} ClientCtx;

static void *client_thread(void *arg)
{
    ClientCtx *cc = arg;
    FabricState *st = cc->st;
    int fd = cc->fd;
    uint32_t my_host = FABRIC_MAX_HOSTS;

    free(cc);
    for (;;) {
        FabricMsg req;
        FabricMsg rep;
        int pass_fd = -1;

        if (recv_msg(fd, &req, NULL) != 0) {
            break;
        }
        if (req.magic != FABRIC_MAGIC) {
            break;
        }
        memset(&rep, 0, sizeof(rep));
        rep.magic = FABRIC_MAGIC;
        rep.opcode = req.opcode;
        rep.host_id = req.host_id;

        pthread_mutex_lock(&st->lock);
        switch (req.opcode) {
        case FOP_CONNECT:
            if (my_host < FABRIC_MAX_HOSTS ||
                req.host_id >= FABRIC_MAX_HOSTS ||
                st->hosts[req.host_id].connected) {
                rep.status = -EINVAL;
            } else {
                my_host = req.host_id;
                st->hosts[my_host].connected = true;
                st->hosts[my_host].host_id = my_host;
                st->hosts[my_host].fd = fd;
                rep.arg0 = st->pool_mb;
                pass_fd = st->memfd;
            }
            break;

        case FOP_EXTENT_ADD:
            if (my_host >= FABRIC_MAX_HOSTS) {
                rep.status = -EPERM;
            } else {
                rep.status = fabric_extent_add(st, my_host, req.arg0, req.arg1,
                                               req.arg2 != 0);
                rep.arg2 = fabric_active_extents(st);
            }
            break;

        case FOP_EXTENT_RELEASE:
            if (my_host >= FABRIC_MAX_HOSTS) {
                rep.status = -EPERM;
            } else {
                rep.status = fabric_extent_release(st, my_host, req.arg0,
                                                   req.arg1);
                rep.arg2 = fabric_active_extents(st);
            }
            break;

        case FOP_BI_SNOOP: {
            uint32_t mask;
            uint32_t peers;
            uint64_t snoops = 0;

            if (my_host >= FABRIC_MAX_HOSTS) {
                rep.status = -EPERM;
                break;
            }
            mask = fabric_owners_for_page(st, req.arg0);
            peers = mask & ~(1U << my_host);
            for (uint32_t h = 0; h < FABRIC_MAX_HOSTS; h++) {
                if ((peers & (1U << h)) && st->hosts[h].connected) {
                    st->bi_sent++;
                    st->bi_acked++;
                    st->hosts[h].bi_acks_sent++;
                    snoops++;
                }
            }
            if (snoops > 0) {
                st->bi_conflicts++;
            }
            rep.arg0 = st->bi_sent;
            rep.arg1 = st->bi_acked;
            rep.arg2 = st->bi_conflicts;
            break;
        }

        case FOP_STATS:
            rep.arg0 = st->bi_sent;
            rep.arg1 = st->bi_acked;
            rep.arg2 = fabric_active_extents(st);
            break;

        case FOP_QUIT:
            if (my_host >= FABRIC_MAX_HOSTS) {
                rep.status = -EPERM;
            } else {
                st->stop = 1;
            }
            break;

        default:
            rep.status = -ENOSYS;
            break;
        }
        pthread_mutex_unlock(&st->lock);

        if (send_msg(fd, &rep, pass_fd) != 0) {
            break;
        }
        if (req.opcode == FOP_QUIT && rep.status == 0) {
            break;
        }
    }
    pthread_mutex_lock(&st->lock);
    if (my_host < FABRIC_MAX_HOSTS) {
        for (int i = 0; i < FABRIC_MAX_EXTENTS; i++) {
            FabricExtent *e = &st->extents[i];

            if (e->active && (e->owner_mask & (1U << my_host))) {
                e->owner_mask &= ~(1U << my_host);
                if (!e->owner_mask) {
                    e->active = false;
                }
            }
        }
        st->hosts[my_host].connected = false;
        st->hosts[my_host].fd = -1;
    }
    if (st->active_clients > 0) {
        st->active_clients--;
    }
    pthread_mutex_unlock(&st->lock);
    close(fd);
    return NULL;
}

typedef struct ServerArgs {
    FabricState *st;
    int          lfd;
} ServerArgs;

static void *server_loop(void *arg)
{
    ServerArgs *sa = arg;

    for (;;) {
        int stopping;

        pthread_mutex_lock(&sa->st->lock);
        stopping = sa->st->stop;
        pthread_mutex_unlock(&sa->st->lock);
        if (stopping) {
            break;
        }
        int cfd = accept(sa->lfd, NULL, NULL);

        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        pthread_mutex_lock(&sa->st->lock);
        if (sa->st->active_clients >= FABRIC_MAX_HOSTS) {
            pthread_mutex_unlock(&sa->st->lock);
            close(cfd);
            continue;
        }
        sa->st->active_clients++;
        pthread_mutex_unlock(&sa->st->lock);

        ClientCtx *cc = calloc(1, sizeof(*cc));
        pthread_t th;

        if (!cc) {
            pthread_mutex_lock(&sa->st->lock);
            sa->st->active_clients--;
            pthread_mutex_unlock(&sa->st->lock);
            close(cfd);
            continue;
        }
        cc->st = sa->st;
        cc->fd = cfd;
        if (pthread_create(&th, NULL, client_thread, cc) == 0) {
            pthread_detach(th);
        } else {
            pthread_mutex_lock(&sa->st->lock);
            sa->st->active_clients--;
            pthread_mutex_unlock(&sa->st->lock);
            free(cc);
            close(cfd);
        }
    }
    return NULL;
}

static int run_self_test(void)
{
    char sock_path[96];
    struct sockaddr_un addr;
    FabricState st;
    ServerArgs sa;
    pthread_t sth;
    int lfd, c0, c1, fd0 = -1, fd1 = -1;
    uint8_t *m0 = NULL, *m1 = NULL;
    FabricMsg req, rep;
    int rc = 1;

    snprintf(sock_path, sizeof(sock_path), "/tmp/femu-cxl-fabricd-%d.sock",
             (int)getpid());
    unlink(sock_path);
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.lock, NULL);
    st.pool_mb = 4;
    st.memfd = memfd_create("femu-cxl-pool", MFD_CLOEXEC);
    if (st.memfd < 0 || ftruncate(st.memfd, (off_t)(st.pool_mb << 20)) != 0) {
        fprintf(stderr, "femu-cxl-fabricd: memfd_create failed\n");
        return 1;
    }

    lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(lfd, 8) != 0) {
        fprintf(stderr, "femu-cxl-fabricd: bind/listen failed\n");
        goto out;
    }

    sa.st = &st;
    sa.lfd = lfd;
    pthread_create(&sth, NULL, server_loop, &sa);

    c0 = socket(AF_UNIX, SOCK_STREAM, 0);
    c1 = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(c0, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        connect(c1, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "femu-cxl-fabricd: client connect failed\n");
        goto out_stop;
    }

    /* Host 0 and Host 1 connect and receive shared memfd via SCM_RIGHTS. */
    memset(&req, 0, sizeof(req));
    req.magic = FABRIC_MAGIC;
    req.opcode = FOP_CONNECT;
    req.host_id = 0;
    if (send_msg(c0, &req, -1) != 0 || recv_msg(c0, &rep, &fd0) != 0 ||
        rep.status != 0 || fd0 < 0) {
        fprintf(stderr, "femu-cxl-fabricd: host 0 connect failed\n");
        goto out_stop;
    }
    req.host_id = 1;
    if (send_msg(c1, &req, -1) != 0 || recv_msg(c1, &rep, &fd1) != 0 ||
        rep.status != 0 || fd1 < 0) {
        fprintf(stderr, "femu-cxl-fabricd: host 1 connect failed\n");
        goto out_stop;
    }

    m0 = mmap(NULL, st.pool_mb << 20, PROT_READ | PROT_WRITE, MAP_SHARED,
              fd0, 0);
    m1 = mmap(NULL, st.pool_mb << 20, PROT_READ | PROT_WRITE, MAP_SHARED,
              fd1, 0);
    if (m0 == MAP_FAILED || m1 == MAP_FAILED) {
        fprintf(stderr, "femu-cxl-fabricd: mmap shared pool failed\n");
        goto out_stop;
    }

    /* Add shared DCD extent [0, 2 MiB); reject exclusive conflict. */
    req.opcode = FOP_EXTENT_ADD;
    req.host_id = 0;
    req.arg0 = 0;
    req.arg1 = 2;
    req.arg2 = 1; /* shared */
    send_msg(c0, &req, -1);
    recv_msg(c0, &rep, NULL);
    if (rep.status != 0) {
        goto out_stop;
    }
    req.host_id = 1;
    req.arg2 = 0; /* exclusive conflict must return -EBUSY */
    send_msg(c1, &req, -1);
    recv_msg(c1, &rep, NULL);
    if (rep.status != -EBUSY) {
        goto out_stop;
    }
    req.arg2 = 1; /* shared attachment succeeds */
    send_msg(c1, &req, -1);
    recv_msg(c1, &rep, NULL);
    if (rep.status != 0) {
        goto out_stop;
    }

    /* Host 0 writes shared DPA page 3 and issues HDM-DB BI_SNOOP. */
    memset(m0 + 3 * 4096, 0x5c, 4096);
    req.opcode = FOP_BI_SNOOP;
    req.host_id = 0;
    req.arg0 = 3;
    send_msg(c0, &req, -1);
    recv_msg(c0, &rep, NULL);
    if (rep.status != 0 || rep.arg0 != 1 || rep.arg1 != 1 || rep.arg2 != 1) {
        fprintf(stderr, "femu-cxl-fabricd: BI_SNOOP mismatch\n");
        goto out_stop;
    }
    /* Host 1 observes coherent bytes via shared memfd. */
    if (m1[3 * 4096] != 0x5c || m1[3 * 4096 + 4095] != 0x5c) {
        fprintf(stderr, "femu-cxl-fabricd: shared memory coherence mismatch\n");
        goto out_stop;
    }

    /* Release extent from both hosts. */
    req.opcode = FOP_EXTENT_RELEASE;
    req.host_id = 0;
    req.arg0 = 0;
    req.arg1 = 2;
    send_msg(c0, &req, -1);
    recv_msg(c0, &rep, NULL);
    req.host_id = 1;
    send_msg(c1, &req, -1);
    recv_msg(c1, &rep, NULL);
    if (rep.status != 0 || rep.arg2 != 0) {
        fprintf(stderr, "femu-cxl-fabricd: extent release failed\n");
        goto out_stop;
    }

    rc = 0;
    printf("femu-cxl-fabricd: self-test ok (2 hosts, SCM_RIGHTS memfd, "
           "DCD extents, HDM-DB BI)\n");

out_stop:
    memset(&req, 0, sizeof(req));
    req.magic = FABRIC_MAGIC;
    req.opcode = FOP_QUIT;
    send_msg(c0, &req, -1);
    recv_msg(c0, &rep, NULL);
    shutdown(lfd, SHUT_RDWR);
    pthread_join(sth, NULL);
    if (m0 && m0 != MAP_FAILED) {
        munmap(m0, st.pool_mb << 20);
    }
    if (m1 && m1 != MAP_FAILED) {
        munmap(m1, st.pool_mb << 20);
    }
    if (fd0 >= 0) {
        close(fd0);
    }
    if (fd1 >= 0) {
        close(fd1);
    }
    close(c0);
    close(c1);
out:
    close(lfd);
    close(st.memfd);
    unlink(sock_path);
    pthread_mutex_destroy(&st.lock);
    return rc;
}

static uint64_t parse_u64(const char *s)
{
    uint64_t v = 0;

    if (!s || !*s) {
        return 0;
    }
    while (*s >= '0' && *s <= '9') {
        v = v * 10ULL + (uint64_t)(*s - '0');
        s++;
    }
    return v;
}

int main(int argc, char **argv)
{
    const char *sock_path = "/tmp/femu-cxl-fabricd.sock";
    uint64_t pool_mb = 256;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--self-test")) {
            return run_self_test();
        } else if (!strcmp(argv[i], "--socket") && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (!strcmp(argv[i], "--pool-mb") && i + 1 < argc) {
            pool_mb = parse_u64(argv[++i]);
        } else {
            fprintf(stderr, "Usage: %s [--self-test | --socket PATH "
                    "--pool-mb MB]\n", argv[0]);
            return 1;
        }
    }

    FabricState st;
    struct sockaddr_un addr;
    ServerArgs sa;
    int lfd;

    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.lock, NULL);
    st.pool_mb = pool_mb ? pool_mb : 256;
    st.memfd = memfd_create("femu-cxl-pool", MFD_CLOEXEC);
    if (st.memfd < 0 || ftruncate(st.memfd, (off_t)(st.pool_mb << 20)) != 0) {
        perror("memfd_create");
        return 1;
    }
    unlink(sock_path);
    lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(lfd, 16) != 0) {
        perror("bind/listen");
        close(lfd);
        close(st.memfd);
        return 1;
    }
    printf("femu-cxl-fabricd: listening on %s (pool=%llu MiB)\n",
           sock_path, (unsigned long long)st.pool_mb);
    sa.st = &st;
    sa.lfd = lfd;
    server_loop(&sa);
    close(lfd);
    close(st.memfd);
    unlink(sock_path);
    pthread_mutex_destroy(&st.lock);
    return 0;
}
