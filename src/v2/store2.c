/* store2.c -- log, state, crash-safe discipline (lane I-board, 02.12.2026; J-board 03.12.2026). SPEC-v0.3.md rev. 4.
 * Write discipline from lane K1 (crash-safe-prototype/proto/emitter.c: one write per line on O_APPEND, fsync,
 * state tmp + fsync + rename + folder fsync), extended to the v2 rules of 7.1 (full-length check of the state
 * write, unlink of the tmp file on failure, close checked). Fixes defect 2 (no write checked, no fsync). */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "config2.h"
#include "store2.h"

/* ---------------------------------------------------------------- TEST hooks (never in a flight build) */
#ifdef EXP4060_TEST_HOOKS
static long fp_n, fp_at = -1; static int fp_mode;   /* 1 kill, 2 ENOSPC, 3 EIO, 4 short */
static void fp_report(void) { fprintf(stderr, "failpoints %ld\n", fp_n); }
void hooks_init(void) {
    const char *e = getenv("EXP4060_TEST_FAILPOINT");
    if (e) {
        fp_at = atol(e);
        const char *m = strchr(e, ':');
        fp_mode = !m ? 1 : !strcmp(m + 1, "kill") ? 1 : !strcmp(m + 1, "enospc") ? 2 : !strcmp(m + 1, "eio") ? 3 : 4;
    }
    atexit(fp_report);
}
/* returns 0 to go on, -1 with errno set to fail the primitive, 1 for a short write */
static int fp(void) {
    if (++fp_n != fp_at) return 0;
    if (fp_mode == 1) { fflush(stderr); raise(SIGKILL); }
    if (fp_mode == 2) { errno = ENOSPC; return -1; }
    if (fp_mode == 3) { errno = EIO; return -1; }
    return 1;
}
#define FP_FAIL() do { int f_ = fp(); if (f_ < 0) return -1; } while (0)
#else
#define FP_FAIL() do { } while (0)
#endif

int dur_write(int fd, const void *p, size_t n) {
#ifdef EXP4060_TEST_HOOKS
    int f = fp();
    if (f < 0) return -1;
    if (f == 1) { ssize_t w = write(fd, p, n / 2); (void)w; return -1; }   /* short write: a failure (7.1) */
#endif
    ssize_t w = write(fd, p, n);                 /* exactly one write() of the complete buffer (7.1) */
    return (w >= 0 && (size_t)w == n) ? 0 : -1;  /* a shorter count is a failure even without errno */
}
int dur_fsync(int fd) { FP_FAIL(); return fsync(fd) == 0 ? 0 : -1; }
int dur_close(int fd) { return close(fd) == 0 ? 0 : -1; }
int dur_rename(const char *a, const char *b) { FP_FAIL(); return rename(a, b) == 0 ? 0 : -1; }
int dur_fsync_dir(const char *path) {
    FP_FAIL();
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return -1;
    int r = fsync(fd);
    if (close(fd)) r = -1;
    return r == 0 ? 0 : -1;
}
int dur_ftruncate(int fd, off_t len) { FP_FAIL(); return ftruncate(fd, len) == 0 ? 0 : -1; }
int dur_mkdir(const char *path) { FP_FAIL(); return mkdir(path, 0700) == 0 ? 0 : -1; }

/* ---------------------------------------------------------------- state (7.2 step 4, 7.1) */
int bstate_eq(const struct bstate *a, const struct bstate *b) {
    return a->next == b->next && !memcmp(a->prev, b->prev, 32) && a->H == b->H && !memcmp(a->Hb, b->Hb, 32) &&
           a->cnt == b->cnt && a->has_open == b->has_open && (!a->has_open || a->open == b->open);
}

void fold_line(struct bstate *s, const struct rline *r, const uint8_t linehash[32]) {
    uint8_t mh[32];
    switch (r->type) {                           /* 7.2 step 3, the log fold (repeated by the verifier, 8.8) */
    case T_RUN_START:
        if (!strcmp(r->reason, "no_prior_state")) { s->H = 0; memset(s->Hb, 0, 32); s->cnt = 0; }
        else if (!strcmp(r->reason, "log_lost")) {
            if (r->mseq > s->H) s->H = r->mseq;
            memset(s->Hb, 0, 32); s->cnt = SPENT;
        } else if (!strcmp(r->reason, "state_mismatch")) {
            if (r->mseq > s->H) { s->H = r->mseq; memset(s->Hb, 0, 32); }
            s->cnt = SPENT;
        }
        break;
    case T_CHECK:
        if (!strcmp(r->role, "op") && !strcmp(r->decision, "accept") && r->mseq > s->H) {
            hexdec(r->mandate, 32, mh);
            s->H = r->mseq; memcpy(s->Hb, mh, 32); s->cnt = 0;
        }
        break;
    case T_INTENT:
        hexdec(r->mandate, 32, mh);
        if (!memcmp(mh, s->Hb, 32) && s->cnt < SPENT) s->cnt++;
        s->has_open = 1; s->open = r->seq;      /* open = seq of the last intent ... */
        break;
    case T_OUTCOME:
        if (s->has_open && r->iseq == s->open) s->has_open = 0;   /* ... unless an outcome names it */
        break;
    default: break;
    }
    s->next = r->seq + 1;
    memcpy(s->prev, linehash, 32);
}

static int p_int(const char *s, size_t n, size_t *p, uint64_t *v) {      /* INT of section 1 */
    size_t q = *p, st = q;
    if (q >= n) return 0;
    if (s[q] == '0') q++;
    else if (s[q] >= '1' && s[q] <= '9') { while (q < n && q - st < 16 && s[q] >= '0' && s[q] <= '9') q++; }
    else return 0;
    uint64_t x = 0;
    for (size_t i = st; i < q; i++) x = x * 10 + (uint64_t)(s[i] - '0');
    if (x > INT_MAX53) return 0;
    *v = x; *p = q;
    return 1;
}
static int p_h64(const char *s, size_t n, size_t *p, uint8_t out[32]) {
    if (*p + 64 > n || hexdec(s + *p, 32, out)) return 0;
    *p += 64;
    return 1;
}
int state_read(struct bstate *st) {
    char b[300]; ssize_t n;
    int fd = open("state.v2", O_RDONLY);
    if (fd < 0) return 0;                        /* absent, or cannot be opened (any error): treated as absent (D21) */
    n = read(fd, b, sizeof b);
    close(fd);
    if (n <= 0 || n == (ssize_t)sizeof b) return 0;
    /* ^v2 INT [0-9a-f]{64} INT [0-9a-f]{64} INT (INT|-)\n$  (whole file) */
    size_t p = 0, N = (size_t)n;
    struct bstate s; memset(&s, 0, sizeof s);
    if (N < 3 || memcmp(b, "v2 ", 3)) return 0;
    p = 3;
    if (!p_int(b, N, &p, &s.next) || p >= N || b[p++] != ' ') return 0;
    if (!p_h64(b, N, &p, s.prev) || p >= N || b[p++] != ' ') return 0;
    if (!p_int(b, N, &p, &s.H) || p >= N || b[p++] != ' ') return 0;
    if (!p_h64(b, N, &p, s.Hb) || p >= N || b[p++] != ' ') return 0;
    if (!p_int(b, N, &p, &s.cnt) || p >= N || b[p++] != ' ') return 0;
    if (p < N && b[p] == '-') { s.has_open = 0; p++; }
    else if (p_int(b, N, &p, &s.open)) s.has_open = 1;
    else return 0;
    if (p + 1 != N || b[p] != '\n') return 0;
    /* 7.2 step 4 (D21, R7B-04): next 0, or next above 2^53-1-MAX_RECEIPTS_RUN, is treated as absent */
    if (s.next == 0 || s.next > INT_MAX53 - MAX_RECEIPTS_RUN) return 0;
    *st = s;
    return 1;
}

int state_write(const struct bstate *s) {
    char b[300], ph[65], hb[65], op[24];
    hexenc(s->prev, 32, ph); hexenc(s->Hb, 32, hb);
    if (s->has_open) snprintf(op, sizeof op, "%llu", (unsigned long long)s->open); else strcpy(op, "-");
    int n = snprintf(b, sizeof b, "v2 %llu %s %llu %s %llu %s\n", (unsigned long long)s->next, ph,
                     (unsigned long long)s->H, hb, (unsigned long long)s->cnt, op);
    /* 7.1: open tmp O_WRONLY|O_CREAT|O_TRUNC 0600; one write of the full length; fsync; close; all checked */
    int fd = open("state.v2.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { unlink("state.v2.tmp"); return -1; }
    int bad = dur_write(fd, b, (size_t)n) || dur_fsync(fd);
    if (dur_close(fd)) bad = 1;
    if (bad) { unlink("state.v2.tmp"); return -1; }          /* no rename; the old state stays 1 line behind */
    if (dur_rename("state.v2.tmp", "state.v2")) return -1;  /* durability failure too */
    return dur_fsync_dir(".");                               /* covers the state file's creation */
}

/* ---------------------------------------------------------------- start-up scan (7.2 steps 2-3) */
static int parse_line(struct scan *sc, const char *line, size_t len, uint8_t prevhash[32], uint64_t *prevseq,
                      int *linkbad, struct bstate *cur) {
    struct rline r;
    if (receipt_parse(line, len, &r)) return -1;            /* not a v2 line: exit 2 */
    uint8_t h[32];
    sha256(line, len, h);
    if (sc->nlines == 0) {                                   /* link check, line 1 */
        if (r.type != T_RUN_START || (strcmp(r.reason, "no_prior_state") && strcmp(r.reason, "log_lost"))) *linkbad = 1;
        sc->line1_chain_start = r.type == T_RUN_START && !strcmp(r.reason, "no_prior_state");
        sc->line1_log_lost = r.type == T_RUN_START && !strcmp(r.reason, "log_lost");
        sc->line1_seq = r.seq; sc->line1_mseq = r.mseq;
        hexdec(r.prev, 32, sc->line1_prev);
    } else {                                                 /* later lines: prev and seq */
        uint8_t pv[32];
        hexdec(r.prev, 32, pv);
        if (memcmp(pv, prevhash, 32) || r.seq != *prevseq + 1) *linkbad = 1;
    }
    sc->behind = *cur;                                       /* values before this line */
    fold_line(cur, &r, h);
    sc->end = *cur;
    sc->complete = r.type == T_RUN_END || r.type == T_FAULT;
    memcpy(prevhash, h, 32); *prevseq = r.seq;
    memcpy(sc->last, line, len); sc->lastlen = len;
    sc->nlines++;
    return 0;
}

/* S-2 (09.12.2026): the byte loop of one chunk, apart from log_scan, with its state in 1 structure, so that each part
 * is proved on its own. The behaviour of log_scan does not change. */
struct chunk_st { uint64_t ll; int over, linkbad; uint64_t prevseq; uint8_t prevhash[32]; struct bstate cur; };
static int scan_chunk(struct scan *sc, struct chunk_st *cs, char *line, const char *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (buf[i] == '\n') {
            if (cs->over || parse_line(sc, line, cs->ll, cs->prevhash, &cs->prevseq, &cs->linkbad, &cs->cur)) return 2;
            cs->ll = 0; cs->over = 0;
        } else if (cs->ll < MAX_RLINE - 1) line[cs->ll++] = buf[i];   /* a line is at most MAX_BODY + 4414 bytes */
        else { cs->over = 1; cs->ll++; }
    }
    return 0;
}

int log_scan(const char *path, struct scan *sc) {
    memset(sc, 0, sizeof *sc);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { if (errno == ENOENT) return 0; return 2; }
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return 2; }
    sc->exists = 1; sc->size = (uint64_t)st.st_size; sc->empty = st.st_size == 0;
    if (sc->size > MAX_LOG - MAX_RUN_BYTES) { close(fd); return 2; }   /* log full (3.2, 7.2 step 2) */
    static char line[MAX_RLINE]; static char buf[65536];
    struct chunk_st cs; memset(&cs, 0, sizeof cs);            /* ll, over, linkbad, prevseq, prevhash, cur: all 0 */
    uint64_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return 2; }
        if (n == 0) break;
        total += (uint64_t)n;
        if (scan_chunk(sc, &cs, line, buf, (size_t)n)) { close(fd); return 2; }
    }
    close(fd);
    if (total != sc->size) return 2;                          /* changed while read */
    /* bytes after the last LF (the whole file if none) are a torn tail; counted, cut only at step 9 */
    sc->cut = (uint64_t)cs.ll;                                /* ll counts every byte after the last LF */
    /* 7.2 step 2 (R7B-03): a torn tail longer than MAX_RLINE-1 = 5693 bytes cannot be a torn receipt line: exit 5,
     * the log unchanged (checked after the grammar of every complete line, before the link check) */
    if (sc->cut > MAX_RLINE - 1u) return 5;
    if (cs.linkbad) return 5;
    if (sc->nlines) receipt_parse(sc->last, sc->lastlen, &sc->lastr);   /* points into sc->last */
    return 0;
}
