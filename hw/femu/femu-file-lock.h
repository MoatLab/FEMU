/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Linux file ownership shared by the standalone engine and controller. */
#ifndef FEMU_FILE_LOCK_H
#define FEMU_FILE_LOCK_H

#include <sys/file.h>
#include <sys/vfs.h>
#include <unistd.h>

/*
 * Open a regular data file or its adjacent lock without following links.
 * A FIFO must not block a reader before it can inspect the descriptor.
 */
static inline int persist_open_regular(const char *path, int acc)
{
    struct stat st;
    int fd = open(path, acc | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    int saved;

    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &st) < 0) {
        saved = errno;
    } else if (!S_ISREG(st.st_mode)) {
        saved = EINVAL;
    } else {
        return fd;
    }
    close(fd);
    errno = saved;
    return -1;
}

/*
 * Open FILE.lock, and make it when it is missing. Mode 0644, also against
 * the umask, lets a second user share the empty file. @absent is set when
 * the file is missing and the directory does not take it.
 */
static inline int persist_open_sidecar(const char *lock, int acc, bool *absent,
                                       int *mode_error)
{
    int fd = persist_open_regular(lock, acc);

    *absent = false;
    *mode_error = 0;
    if (fd >= 0 || errno != ENOENT) {
        return fd;
    }
    fd = open(lock, acc | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd >= 0) {
        if (fchmod(fd, 0644) < 0) {
            *mode_error = errno;
        }
        return fd;
    }
    if (errno == EEXIST) {
        return persist_open_regular(lock, acc);
    }
    *absent = errno == EACCES || errno == EROFS || errno == EPERM;
    return -1;
}

/*
 * Whether @fd is on a local file system, by the f_type values of
 * statfs(2). A network file system can cache a missing FILE.lock, so a
 * reader there cannot hold the checkpoint file in its place.
 */
static inline bool persist_local_fs(int fd)
{
    static const uint32_t local[] = {
        0xef53,         /* ext2, ext3, ext4 */
        0x58465342,     /* xfs */
        0x9123683e,     /* btrfs */
        0xf2f52010,     /* f2fs */
        0x01021994,     /* tmpfs */
        0x794c7630,     /* overlayfs */
        0x73717368,     /* squashfs */
        0x9660,         /* iso9660 */
    };
    struct statfs fs;

    if (fstatfs(fd, &fs) < 0) {
        return false;
    }
    for (size_t i = 0; i < ARRAY_SIZE(local); i++) {
        if ((uint32_t)fs.f_type == local[i]) {
            return true;
        }
    }
    return false;
}

/*
 * Whether a persist_load_only device holds @path itself, which it does
 * only on a local file system where it could not make FILE.lock. The
 * caller holds FILE.lock, so no such device can start after this test.
 * Returns 0 when @path is absent or not held, 1 when held, and -errno
 * when the test fails: the caller must then refuse to write @path.
 */
static inline int persist_file_held(const char *path)
{
    int fd = persist_open_regular(path, O_RDWR);
    int ret = 0;

    if (fd < 0 && (errno == EACCES || errno == EROFS)) {
        fd = persist_open_regular(path, O_RDONLY);
    }
    if (fd < 0) {
        return errno == ENOENT ? 0 : -errno;
    }
    if (persist_local_fs(fd) && flock(fd, LOCK_EX | LOCK_NB) < 0) {
        ret = errno == EWOULDBLOCK ? 1 : -errno;
    }
    close(fd);
    return ret;
}

/* Exclude sidecar users first, then check readers holding the data inode. */
static inline int persist_try_writer(int fd, const char *path)
{
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        return -errno;
    }
    return persist_file_held(path);
}

#endif
