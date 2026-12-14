/* b05_io_stubs.h -- the file system as log_scan() of store2.c sees it (open, fstat, read, close), for the P-S6 proof.
 * Bet B05, 06.12.2026. goto-instrument --replace-calls puts these at the call sites; the source is not edited.
 * The stubs allow every result the system calls can give, with one stated limit of the environment:
 *   B05_MAX_FILE  one scan reads at most 2^40 bytes in total (1 TiB; the board's storage is far smaller). Without
 *                 SOME bound the byte counters of log_scan could in principle wrap after 2^64 bytes.
 * read() may return -1 (EINTR or EIO), 0, or any count up to the request, with unconstrained bytes; the file may
 * change between fstat and read (log_scan checks the total against the size afterwards). */
#ifndef B05_IO_STUBS_H
#define B05_IO_STUBS_H
#include <errno.h>
#include <string.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "b05_cbmc.h"

#define B05_FD 7
#define B05_MAX_FILE ((uint64_t)1 << 40)
uint64_t b05_read_total;                      /* ghost: bytes returned by read() so far; the harness sets it to 0 */
#ifdef B05_EINTR_BUDGET
/* row log_scan-term-assume-finite-eintr only: an EXTRA assumption on the environment, that read() fails with EINTR
 * only finitely often in one scan. The budget is arbitrary (the harness makes it nondet at the start; never reset);
 * without it the read loop of log_scan has no measure, since an EINTR changes no state. */
uint64_t b05_eintr_left;
#endif
int nondet_int(void);
long nondet_long(void);
unsigned nondet_unsigned(void);

int b05_open(const char *path, int flags, ...) {
    __CPROVER_assert(path != 0, "stub open: a path");
    (void)flags;
    if (nondet_int()) { errno = nondet_int() ? ENOENT : EACCES; return -1; }
    return B05_FD;
}
int b05_fstat(int fd, struct stat *st) {
    __CPROVER_assert(fd == B05_FD, "stub fstat: the descriptor from open");
    __CPROVER_assert(__CPROVER_w_ok(st, sizeof *st), "stub fstat: room for the result");
    struct stat x;                              /* unconstrained */
    if (nondet_int()) { errno = EIO; return -1; }
    __CPROVER_assume(x.st_size >= 0);
    *st = x;
    return 0;
}
ssize_t b05_read(int fd, void *buf, size_t cnt) {
    __CPROVER_assert(fd == B05_FD, "stub read: the descriptor from open");
    __CPROVER_assert(cnt == 0 || __CPROVER_w_ok(buf, cnt), "stub read: room for cnt bytes");
#ifdef B05_EINTR_BUDGET
    if (nondet_int()) {
        if (b05_eintr_left > 0 && nondet_int()) { b05_eintr_left--; errno = EINTR; B05_REACHED("read interrupted"); }
        else errno = EIO;
        return -1;
    }
#else
    if (nondet_int()) { errno = nondet_int() ? EINTR : EIO; return -1; }
#endif
    size_t r = nondet_size_t();
    __CPROVER_assume(r <= cnt && r <= B05_MAX_FILE - b05_read_total);
    char fresh_bytes[65536];                    /* unconstrained; read() is never asked for more (log_scan: sizeof buf) */
    __CPROVER_assert(cnt <= sizeof fresh_bytes, "stub read: requests of at most 65536 bytes");
    memcpy(buf, fresh_bytes, r);
    b05_read_total += r;
    return (ssize_t)r;
}
int b05_close(int fd) {
    __CPROVER_assert(fd == B05_FD, "stub close: the descriptor from open");
    return nondet_int() ? 0 : -1;
}
#endif
