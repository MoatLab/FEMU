/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * femu-cxl-fabricd - Multi-VM CXL 3.2 Dynamic Capacity & HDM-DB Coherence
 * Fabric Daemon.
 *
 * Manages a shared memfd backing pool passed via SCM_RIGHTS to multiple QEMU
 * / host processes, enforces Dynamic Capacity Device (DCD) extent ownership,
 * and delivers real peer-to-peer HDM-DB back-invalidation snoops
 * (FOP_BI_SNOOP -> peer snoop channel -> FOP_BI_ACK) across hosts.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include "../../inc/femu-cxl-fabric.h"

#define FABRIC_MAGIC       FEMU_CXL_FABRIC_MAGIC
#define FABRIC_MAX_HOSTS   FEMU_CXL_FABRIC_MAX_HOSTS
#define FABRIC_MAX_EXTENTS FEMU_CXL_FABRIC_MAX_EXTENTS

typedef FemuCxlFabricMsg FabricMsg;

typedef struct FabricExtent {
    bool     active;
    bool     shared;
    uint32_t owner_mask;
    uint64_t base_mb;
    uint64_t len_mb;
} FabricExtent;

typedef struct FabricHost {
    bool            connected;
    uint32_t        host_id;
    int             snoop_fd;
    pthread_mutex_t snoop_lock;
    uint64_t        generation;
} FabricHost;

#define FABRIC_MAX_CLIENTS (2 * FABRIC_MAX_HOSTS)

typedef struct ClientCtx {
    struct FabricState *st;
    int fd;
} ClientCtx;

typedef struct FabricState {
    pthread_mutex_t lock;
    pthread_cond_t  clients_done;
    int             lfd;
    int             memfd;
    uint64_t        pool_mb;
    FabricHost      hosts[FABRIC_MAX_HOSTS];
    FabricExtent    extents[FABRIC_MAX_EXTENTS];
    uint64_t        bi_sent;
    uint64_t        bi_acked;
    uint64_t        bi_conflicts;
    ClientCtx       clients[FABRIC_MAX_CLIENTS];
    uint32_t        active_clients;
    int             stop;
} FabricState;

static void fabric_wait_clients(FabricState *st)
{
    pthread_mutex_lock(&st->lock);
    st->stop = 1;
    if (st->lfd >= 0) {
        shutdown(st->lfd, SHUT_RDWR);
    }
    /* Include accepted sockets that have not completed CONNECT yet. */
    for (uint32_t i = 0; i < FABRIC_MAX_CLIENTS; i++) {
        if (st->clients[i].st && st->clients[i].fd >= 0) {
            shutdown(st->clients[i].fd, SHUT_RDWR);
        }
    }
    while (st->active_clients > 0) {
        pthread_cond_wait(&st->clients_done, &st->lock);
    }
    pthread_mutex_unlock(&st->lock);
}

static int send_msg(int fd, const FabricMsg *m, int pass_fd)
{
    const uint8_t *src = (const uint8_t *)m;
    size_t sent = 0;

    while (sent < sizeof(*m)) {
        struct iovec iov = {
            .iov_base = (void *)(src + sent),
            .iov_len = sizeof(*m) - sent,
        };
        struct msghdr hdr;
        char cbuf[CMSG_SPACE(sizeof(int))];
        ssize_t n;

        memset(&hdr, 0, sizeof(hdr));
        hdr.msg_iov = &iov;
        hdr.msg_iovlen = 1;
        if (sent == 0 && pass_fd >= 0) {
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
        n = sendmsg(fd, &hdr, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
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
    for (uint32_t i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        FabricExtent *e = &st->extents[i];

        if (!e->active) {
            if (free_idx < 0) {
                free_idx = (int)i;
            }
            continue;
        }
        if (e->base_mb == base_mb && e->len_mb == len_mb &&
            e->shared && shared) {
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
    st->extents[free_idx].shared = shared;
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
    for (uint32_t i = 0; i < FABRIC_MAX_EXTENTS; i++) {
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

    for (uint32_t i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        if (st->extents[i].active) {
            c++;
        }
    }
    return c;
}

static uint32_t fabric_owners_for_page(const FabricState *st, uint64_t page)
{
    uint64_t mb = page >> 8;
    uint32_t mask = 0;

    for (uint32_t i = 0; i < FABRIC_MAX_EXTENTS; i++) {
        const FabricExtent *e = &st->extents[i];

        if (e->active && mb >= e->base_mb && mb < e->base_mb + e->len_mb) {
            mask |= e->owner_mask;
        }
    }
    return mask;
}

/*
 * Take the per-host lock first when both locks are needed. Never hold
 * the fabric lock over a socket operation. A successful connect reply
 * must precede the first snoop, and only one channel may get that reply.
 */
static bool fabric_register_snoop(ClientCtx *cc, FabricMsg *rep)
{
    FabricState *st = cc->st;
    int fd = cc->fd;
    struct timeval tv = { .tv_sec = 5 };
    FabricHost *host;
    bool ok;

    if (rep->host_id >= FABRIC_MAX_HOSTS) {
        rep->status = -EINVAL;
        send_msg(fd, rep, -1);
        return false;
    }
    host = &st->hosts[rep->host_id];
    pthread_mutex_lock(&host->snoop_lock);
    pthread_mutex_lock(&st->lock);
    if (st->stop || !host->connected || host->snoop_fd >= 0) {
        rep->status = -EINVAL;
    }
    pthread_mutex_unlock(&st->lock);
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv))) {
        rep->status = -errno;
    }
    ok = !send_msg(fd, rep, -1) && !rep->status;
    if (ok) {
        pthread_mutex_lock(&st->lock);
        cc->fd = -1; /* The host takes ownership of the socket. */
        host->snoop_fd = fd;
        pthread_mutex_unlock(&st->lock);
    }
    pthread_mutex_unlock(&host->snoop_lock);
    return ok;
}

static bool fabric_snoop_peer(FabricState *st, uint32_t id, uint64_t generation,
                              uint32_t source, uint64_t page)
{
    FabricHost *host = &st->hosts[id];
    FabricMsg msg = {
        .magic = FABRIC_MAGIC,
        .opcode = FOP_BI_SNOOP,
        .host_id = source,
        .arg0 = page,
    };
    FabricMsg ack;
    bool current;
    bool ok = false;

    pthread_mutex_lock(&host->snoop_lock);
    pthread_mutex_lock(&st->lock);
    current = host->connected && host->generation == generation &&
              (fabric_owners_for_page(st, page) & (1U << id));
    pthread_mutex_unlock(&st->lock);
    if (current && host->snoop_fd >= 0) {
        int fd = host->snoop_fd;

        if (!send_msg(fd, &msg, -1) && !recv_msg(fd, &ack, NULL) &&
            ack.magic == FABRIC_MAGIC && ack.opcode == FOP_BI_ACK &&
            ack.host_id == id && ack.arg0 == page) {
            ok = !ack.status;
        } else {
            /* A late reply must never complete a later invalidation. */
            shutdown(fd, SHUT_RDWR);
            close(fd);
            host->snoop_fd = -1;
        }
    }
    pthread_mutex_unlock(&host->snoop_lock);
    return ok;
}

static void *client_thread(void *arg)
{
    ClientCtx *cc = arg;
    FabricState *st = cc->st;
    int fd = cc->fd;
    uint32_t my_host = FABRIC_MAX_HOSTS;
    bool is_snoop_chan = false;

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

        if (req.opcode == FOP_CONNECT_SNOOP) {
            if (my_host < FABRIC_MAX_HOSTS) {
                rep.status = -EINVAL;
                send_msg(fd, &rep, -1);
                break;
            }
            is_snoop_chan = fabric_register_snoop(cc, &rep);
            break;
        }

        if (req.opcode == FOP_BI_SNOOP) {
            uint32_t peer_ids[FABRIC_MAX_HOSTS];
            uint64_t generations[FABRIC_MAX_HOSTS];
            uint32_t npeers = 0;
            uint64_t snoops = 0;
            uint64_t acked = 0;

            pthread_mutex_lock(&st->lock);
            if (my_host >= FABRIC_MAX_HOSTS) {
                rep.status = -EPERM;
                pthread_mutex_unlock(&st->lock);
            } else {
                uint32_t mask = fabric_owners_for_page(st, req.arg0);
                uint32_t peers = mask & ~(1U << my_host);

                for (uint32_t h = 0; h < FABRIC_MAX_HOSTS; h++) {
                    if ((peers & (1U << h)) && st->hosts[h].connected) {
                        peer_ids[npeers] = h;
                        generations[npeers] = st->hosts[h].generation;
                        npeers++;
                    }
                }
                pthread_mutex_unlock(&st->lock);

                /* Deliver real wire BI_SNOOP -> BI_ACK under snoop_lock. */
                for (uint32_t i = 0; i < npeers; i++) {
                    uint32_t h = peer_ids[i];

                    snoops++;
                    if (fabric_snoop_peer(st, h, generations[i], my_host,
                                          req.arg0)) {
                        acked++;
                    }
                }

                pthread_mutex_lock(&st->lock);
                st->bi_sent += snoops;
                st->bi_acked += acked;
                if (snoops > 0) {
                    st->bi_conflicts++;
                }
                if (acked < snoops) {
                    rep.status = -EIO;
                }
                rep.arg0 = st->bi_sent;
                rep.arg1 = st->bi_acked;
                rep.arg2 = st->bi_conflicts;
                pthread_mutex_unlock(&st->lock);
            }
            if (send_msg(fd, &rep, -1) != 0) {
                break;
            }
            continue;
        }

        bool release = req.opcode == FOP_EXTENT_RELEASE &&
                       my_host < FABRIC_MAX_HOSTS;

        if (release) {
            pthread_mutex_lock(&st->hosts[my_host].snoop_lock);
        }
        pthread_mutex_lock(&st->lock);
        switch (req.opcode) {
        case FOP_CONNECT:
            if (my_host < FABRIC_MAX_HOSTS ||
                req.host_id >= FABRIC_MAX_HOSTS ||
                st->hosts[req.host_id].connected) {
                rep.status = -EINVAL;
            } else {
                my_host = req.host_id;
                st->hosts[my_host].generation++;
                st->hosts[my_host].connected = true;
                st->hosts[my_host].host_id = my_host;
                st->hosts[my_host].snoop_fd = -1;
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

        case FOP_STATS:
            rep.arg0 = st->bi_sent;
            rep.arg1 = st->bi_acked;
            rep.arg2 = fabric_active_extents(st);
            break;

        case FOP_QUIT:
            if (my_host >= FABRIC_MAX_HOSTS) {
                rep.status = -EPERM;
            }
            break;

        default:
            rep.status = -ENOSYS;
            break;
        }
        pthread_mutex_unlock(&st->lock);

        if (release) {
            pthread_mutex_unlock(&st->hosts[my_host].snoop_lock);
        }
        if (req.opcode == FOP_QUIT && rep.status == 0) {
            /* Reply before the accept loop shuts down client sockets. */
            send_msg(fd, &rep, -1);
            pthread_mutex_lock(&st->lock);
            st->stop = 1;
            shutdown(st->lfd, SHUT_RDWR);
            pthread_mutex_unlock(&st->lock);
            break;
        }
        if (send_msg(fd, &rep, pass_fd) != 0) {
            break;
        }
    }
    if (my_host < FABRIC_MAX_HOSTS) {
        int sfd;

        pthread_mutex_lock(&st->hosts[my_host].snoop_lock);
        sfd = st->hosts[my_host].snoop_fd;
        st->hosts[my_host].snoop_fd = -1;
        if (sfd >= 0) {
            shutdown(sfd, SHUT_RDWR);
            close(sfd);
        }
    }
    pthread_mutex_lock(&st->lock);
    if (my_host < FABRIC_MAX_HOSTS) {
        for (uint32_t i = 0; i < FABRIC_MAX_EXTENTS; i++) {
            FabricExtent *e = &st->extents[i];

            if (e->active && (e->owner_mask & (1U << my_host))) {
                e->owner_mask &= ~(1U << my_host);
                if (!e->owner_mask) {
                    e->active = false;
                }
            }
        }
        st->hosts[my_host].connected = false;
        pthread_mutex_unlock(&st->hosts[my_host].snoop_lock);
    }
    cc->st = NULL;
    if (--st->active_clients == 0) {
        pthread_cond_broadcast(&st->clients_done);
    }
    pthread_mutex_unlock(&st->lock);
    if (!is_snoop_chan) {
        close(fd);
    }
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
        ClientCtx *cc = NULL;
        pthread_t th;

        pthread_mutex_lock(&sa->st->lock);
        for (uint32_t i = 0; i < FABRIC_MAX_CLIENTS; i++) {
            if (!sa->st->clients[i].st) {
                cc = &sa->st->clients[i];
                break;
            }
        }
        if (!cc || sa->st->stop) {
            pthread_mutex_unlock(&sa->st->lock);
            close(cfd);
            continue;
        }
        cc->st = sa->st;
        cc->fd = cfd;
        sa->st->active_clients++;
        pthread_mutex_unlock(&sa->st->lock);
        if (pthread_create(&th, NULL, client_thread, cc) == 0) {
            pthread_detach(th);
        } else {
            pthread_mutex_lock(&sa->st->lock);
            cc->st = NULL;
            sa->st->active_clients--;
            pthread_mutex_unlock(&sa->st->lock);
            close(cfd);
        }
    }
    return NULL;
}

typedef struct SnoopPeerTest {
    int      snoop_fd;
    uint32_t host_id;
    uint64_t snoops_rx;
    uint64_t last_page;
} SnoopPeerTest;

static void *snoop_peer_fn(void *opaque)
{
    SnoopPeerTest *sp = opaque;
    FabricMsg req;

    while (recv_msg(sp->snoop_fd, &req, NULL) == 0) {
        if (req.magic == FABRIC_MAGIC && req.opcode == FOP_BI_SNOOP) {
            FabricMsg ack;

            sp->snoops_rx++;
            sp->last_page = req.arg0;
            memset(&ack, 0, sizeof(ack));
            ack.magic = FABRIC_MAGIC;
            ack.opcode = FOP_BI_ACK;
            ack.host_id = sp->host_id;
            ack.arg0 = req.arg0;
            ack.status = 0;
            if (send_msg(sp->snoop_fd, &ack, -1) != 0) {
                break;
            }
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
    pthread_t peer_th;
    SnoopPeerTest peer = { .snoop_fd = -1, .host_id = 1 };
    int lfd, c0, c1, s1 = -1, fd0 = -1, fd1 = -1;
    uint8_t *m0 = NULL, *m1 = NULL;
    FabricMsg req, rep;
    int rc = 1;

    snprintf(sock_path, sizeof(sock_path), "/tmp/femu-cxl-fabricd-%d.sock",
             (int)getpid());
    unlink(sock_path);
    memset(&st, 0, sizeof(st));
    st.lfd = -1;
    st.memfd = -1;
    pthread_mutex_init(&st.lock, NULL);
    pthread_cond_init(&st.clients_done, NULL);
    for (uint32_t i = 0; i < FABRIC_MAX_HOSTS; i++) {
        st.hosts[i].snoop_fd = -1;
        pthread_mutex_init(&st.hosts[i].snoop_lock, NULL);
    }
    st.pool_mb = 4;
    st.memfd = memfd_create("femu-cxl-pool", MFD_CLOEXEC);
    if (st.memfd < 0 || ftruncate(st.memfd, (off_t)(st.pool_mb << 20)) != 0) {
        fprintf(stderr, "femu-cxl-fabricd: memfd_create failed\n");
        return 1;
    }

    lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) {
        fprintf(stderr, "femu-cxl-fabricd: socket failed\n");
        goto out;
    }
    st.lfd = lfd;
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
    s1 = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(c0, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        connect(c1, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        connect(s1, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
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
        goto out_stop;
    }
    req.host_id = 1;
    if (send_msg(c1, &req, -1) != 0 || recv_msg(c1, &rep, &fd1) != 0 ||
        rep.status != 0 || fd1 < 0) {
        goto out_stop;
    }
    /* Host 1 registers real wire BI_SNOOP callback socket. */
    req.opcode = FOP_CONNECT_SNOOP;
    req.host_id = 1;
    if (send_msg(s1, &req, -1) != 0 || recv_msg(s1, &rep, NULL) != 0 ||
        rep.status != 0) {
        goto out_stop;
    }
    peer.snoop_fd = s1;
    if (pthread_create(&peer_th, NULL, snoop_peer_fn, &peer)) {
        peer.snoop_fd = -1;
        close(s1);
        goto out_stop;
    }

    m0 = mmap(NULL, st.pool_mb << 20, PROT_READ | PROT_WRITE, MAP_SHARED,
              fd0, 0);
    m1 = mmap(NULL, st.pool_mb << 20, PROT_READ | PROT_WRITE, MAP_SHARED,
              fd1, 0);
    if (m0 == MAP_FAILED || m1 == MAP_FAILED) {
        goto out_stop;
    }

    /* Add shared DCD extent [0, 2 MiB); reject exclusive conflict. */
    req.opcode = FOP_EXTENT_ADD;
    req.host_id = 0;
    req.arg0 = 0;
    req.arg1 = 2;
    req.arg2 = 1;
    send_msg(c0, &req, -1);
    recv_msg(c0, &rep, NULL);
    if (rep.status != 0) {
        goto out_stop;
    }
    req.host_id = 1;
    req.arg2 = 0;
    send_msg(c1, &req, -1);
    recv_msg(c1, &rep, NULL);
    if (rep.status != -EBUSY) {
        goto out_stop;
    }
    req.arg2 = 1;
    send_msg(c1, &req, -1);
    recv_msg(c1, &rep, NULL);
    if (rep.status != 0) {
        goto out_stop;
    }

    /* Host 0 writes shared DPA page 3 -> real wire BI_SNOOP -> Host 1 ACK. */
    memset(m0 + 3 * 4096, 0x5c, 4096);
    req.opcode = FOP_BI_SNOOP;
    req.host_id = 0;
    req.arg0 = 3;
    send_msg(c0, &req, -1);
    recv_msg(c0, &rep, NULL);
    shutdown(peer.snoop_fd, SHUT_RDWR);
    pthread_join(peer_th, NULL);
    close(peer.snoop_fd);
    peer.snoop_fd = -1;
    if (rep.status != 0 || rep.arg0 != 1 || rep.arg1 != 1 || rep.arg2 != 1 ||
        peer.snoops_rx != 1 || peer.last_page != 3) {
        fprintf(stderr, "femu-cxl-fabricd: wire BI_SNOOP/BI_ACK mismatch\n");
        goto out_stop;
    }
    if (m1[3 * 4096] != 0x5c || m1[3 * 4096 + 4095] != 0x5c) {
        goto out_stop;
    }

    /* Host 0 has no callback. Never count a synthetic acknowledgement. */
    req.host_id = 1;
    if (send_msg(c1, &req, -1) || recv_msg(c1, &rep, NULL) ||
        rep.status != -EIO || rep.arg0 != 2 || rep.arg1 != 1) {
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
        goto out_stop;
    }

    rc = 0;
    printf("femu-cxl-fabricd: self-test ok (2 hosts, SCM_RIGHTS memfd, "
           "DCD extents, wire BI_SNOOP->BI_ACK)\n");

out_stop:
    if (peer.snoop_fd >= 0) {
        shutdown(peer.snoop_fd, SHUT_RDWR);
        pthread_join(peer_th, NULL);
        close(peer.snoop_fd);
    }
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
    fabric_wait_clients(&st);
out:
    if (lfd >= 0) {
        close(lfd);
    }
    close(st.memfd);
    unlink(sock_path);
    for (uint32_t i = 0; i < FABRIC_MAX_HOSTS; i++) {
        pthread_mutex_destroy(&st.hosts[i].snoop_lock);
    }
    pthread_cond_destroy(&st.clients_done);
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

    signal(SIGPIPE, SIG_IGN);
    if (!sock_path || !*sock_path ||
        strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "femu-cxl-fabricd: invalid socket path\n");
        return 1;
    }
    {
        FabricState st;
        struct sockaddr_un addr;
        ServerArgs sa;
        int lfd;

        memset(&st, 0, sizeof(st));
        st.lfd = -1;
        st.memfd = -1;
        pthread_mutex_init(&st.lock, NULL);
        pthread_cond_init(&st.clients_done, NULL);
        for (uint32_t i = 0; i < FABRIC_MAX_HOSTS; i++) {
            st.hosts[i].snoop_fd = -1;
            pthread_mutex_init(&st.hosts[i].snoop_lock, NULL);
        }
        st.pool_mb = pool_mb ? pool_mb : 256;
        st.memfd = memfd_create("femu-cxl-pool", MFD_CLOEXEC);
        if (st.memfd < 0 ||
            ftruncate(st.memfd, (off_t)(st.pool_mb << 20)) != 0) {
            perror("memfd_create");
            return 1;
        }
        unlink(sock_path);
        lfd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (lfd < 0) {
            perror("socket");
            close(st.memfd);
            return 1;
        }
        st.lfd = lfd;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            chmod(sock_path, 0600) != 0 || listen(lfd, 16) != 0) {
            perror("bind/listen");
            close(lfd);
            close(st.memfd);
            return 1;
        }
        printf("femu-cxl-fabricd: listening on %s (pool=%llu MiB)\n",
               sock_path, (unsigned long long)st.pool_mb);
        fflush(stdout);
        sa.st = &st;
        sa.lfd = lfd;
        server_loop(&sa);
        fabric_wait_clients(&st);
        close(lfd);
        close(st.memfd);
        unlink(sock_path);
        for (uint32_t i = 0; i < FABRIC_MAX_HOSTS; i++) {
            pthread_mutex_destroy(&st.hosts[i].snoop_lock);
        }
        pthread_cond_destroy(&st.clients_done);
        pthread_mutex_destroy(&st.lock);
    }
    return 0;
}
