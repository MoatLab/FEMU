/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Guest side: does any instruction work on a der=cylon window at any time?
 *
 *   gcc -O2 -o cxl-slot-probe cxl-slot-probe.c
 *   sudo ./cxl-slot-probe /dev/dax0.0 /dev/cxl/mem0
 *   sudo ./cxl-slot-probe -t /dev/dax0.0 /dev/cxl/mem0
 *
 * KVM cannot decode AVX, so without the Cylon slot an AVX access to the
 * window raises SIGILL. Run the checks first after boot: they start with an
 * AVX access, and any earlier access could have installed the slot.
 * They overwrite the first 2 MiB of the device.
 *
 * -t times an Identify command, which revokes every direct mapping, and the
 * accesses that map the pages again. It uses ordinary loads and stores only,
 * so it also runs on a FEMU that fails the checks. It overwrites 64 MiB.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/cxl_mem.h>

#define PAGE        4096UL
#define MAP_LEN     (64UL << 20)
#define STRESS_SECS 20
#define ROUNDS      21

/* Called through a pointer, so the compiler cannot expand it inline. */
static void *(*volatile libc_memcpy)(void *, const void *, size_t) = memcpy;
static uint8_t *dax;
static int mem_fd;

static void avx_copy(void *dst, const void *src)
{
    __asm__ volatile("vmovdqu (%1), %%ymm0\n\t"
                     "vmovdqu %%ymm0, (%0)\n\t"
                     "vzeroupper" : : "r"(dst), "r"(src) : "xmm0", "memory");
}

/* Any CCI command but Get LSA revokes the mappings; this one only reads. */
static void identify(void)
{
    uint8_t out[256];
    struct cxl_send_command c = {
        .id = CXL_MEM_COMMAND_ID_IDENTIFY,
        .out = { .size = sizeof(out), .payload = (uintptr_t)out },
    };

    if (ioctl(mem_fd, CXL_MEM_SEND_COMMAND, &c) || c.retval) {
        perror("Identify");
        exit(2);
    }
}

static int avx_load(void)
{
    uint8_t buf[32];

    avx_copy(buf, dax);
    return 0;
}

static int avx_store(void)
{
    uint8_t in[32], out[32];

    memset(in, 0x5a, sizeof(in));
    avx_copy(dax + PAGE, in);
    avx_copy(out, dax + PAGE);
    return memcmp(in, out, sizeof(in)) != 0;
}

static int copy(void)
{
    libc_memcpy(dax + 2 * PAGE, "0123456789abcdef", 17);
    return 0;
}

static int avx_after_command(void)
{
    identify();
    return avx_load();
}

/* Store and check numbered pages while the parent sends commands. */
static int stress(void)
{
    uint64_t in[4], out[4], want[512] = { 0 }, bad = 0, n = 0;
    time_t end = time(NULL) + STRESS_SECS;

    while (time(NULL) < end) {
        for (int p = 3; p < 512; p++) {
            avx_copy(out, dax + p * PAGE);
            for (int i = 0; i < 4; i++) {
                bad += want[p] && out[i] != want[p];
            }
            want[p] = ++n;
            for (int i = 0; i < 4; i++) {
                in[i] = n;
            }
            avx_copy(dax + p * PAGE, in);
        }
    }
    printf("  stores=%lu wrong_values=%lu\n", (unsigned long)n,
           (unsigned long)bad);
    fflush(stdout);
    return bad != 0;
}

/* A child runs the check, so a SIGILL ends only that check. */
static int check(const char *name, int (*fn)(void), int commands)
{
    int status;
    pid_t pid = fork();

    if (pid < 0) {
        perror("fork");
        exit(2);
    }
    if (!pid) {
        _exit(fn());
    }
    while (waitpid(pid, &status, commands ? WNOHANG : 0) == 0) {
        identify();
        usleep(50000);
    }
    if (WIFSIGNALED(status)) {
        printf("FAIL  %s: %s\n", name, strsignal(WTERMSIG(status)));
    } else {
        printf("%s  %s\n", WEXITSTATUS(status) ? "FAIL" : "PASS", name);
    }
    fflush(stdout);
    return status != 0;
}

static double now_us(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int by_value(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;

    return (x > y) - (x < y);
}

static void touch(unsigned long pages, int store)
{
    for (unsigned long p = 0; p < pages; p++) {
        /* volatile: the loop must really access the device */
        volatile uint8_t *a = dax + p * PAGE;

        if (store) {
            *a = p;
        } else {
            (void)*a;
        }
    }
}

static void timing(unsigned long pages, int store)
{
    double cmd[ROUNDS], map[ROUNDS];

    /* Twice: the first access of a page may only be emulated. */
    touch(pages, store);
    touch(pages, store);
    for (int i = 0; i < ROUNDS; i++) {
        double t0 = now_us(), t1;

        identify();
        t1 = now_us();
        touch(pages, store);
        map[i] = now_us() - t1;
        cmd[i] = t1 - t0;
        touch(pages, store);
    }
    qsort(cmd, ROUNDS, sizeof(cmd[0]), by_value);
    qsort(map, ROUNDS, sizeof(map[0]), by_value);
    printf("%-6s %6lu %12.0f %12.0f %12.0f %12.0f\n",
           store ? "store" : "load", pages, cmd[ROUNDS / 2], cmd[ROUNDS - 1],
           map[ROUNDS / 2], map[ROUNDS - 1]);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    int timed = argc == 4 && !strcmp(argv[1], "-t");
    int fd, failed = 0;

    if (argc != 3 + timed) {
        fprintf(stderr, "usage: %s [-t] /dev/daxX.Y /dev/cxl/memN\n", argv[0]);
        return 2;
    }
    if (!__builtin_cpu_supports("avx")) {
        fprintf(stderr, "this CPU has no AVX\n");
        return 2;
    }
    fd = open(argv[1 + timed], O_RDWR);
    mem_fd = open(argv[2 + timed], O_RDWR);
    if (fd < 0 || mem_fd < 0) {
        perror("open");
        return 2;
    }
    dax = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (dax == MAP_FAILED) {
        perror("mmap");
        return 2;
    }

    if (timed) {
        printf("%-6s %6s %12s %12s %12s %12s\n", "access", "pages",
               "command_us", "max", "remap_us", "max");
        for (int store = 0; store < 2; store++) {
            timing(1, store);
            timing(64, store);
            timing(1024, store);
            timing(16384, store);
        }
        return 0;
    }

    failed += check("AVX load as the first access", avx_load, 0);
    failed += check("AVX store", avx_store, 0);
    failed += check("libc memcpy", copy, 0);
    failed += check("AVX load right after a command", avx_after_command, 0);
    failed += check("AVX stores and loads during commands", stress, 1);
    printf("CXL_SLOT_PROBE fail=%d\n", failed);
    return failed != 0;
}
