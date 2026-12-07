/* store2.h -- log, state and the crash-safe write discipline (SPEC-v0.3.md 7.1, 7.2, 7.5).
 * Discipline from lane K1 (crash-safe prototype): the log is the truth, the state a cache. */
#ifndef STORE2_H
#define STORE2_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "config2.h"
#include "receipt2.h"

/* the values of 7.2 step 3 / the state file of 7.2 step 4 */
struct bstate {
    uint64_t next; uint8_t prev[32];
    uint64_t H; uint8_t Hb[32]; uint64_t cnt;
    int has_open; uint64_t open;
};
int  bstate_eq(const struct bstate *a, const struct bstate *b);
/* log fold (7.2 step 3) of one line, plus next/prev/open bookkeeping */
void fold_line(struct bstate *s, const struct rline *r, const uint8_t linehash[32]);

/* durable primitives (7.1): every one that fails is a durability failure (7.5) */
int dur_write(int fd, const void *p, size_t n);   /* one write(); a short count is a failure */
int dur_fsync(int fd);
int dur_close(int fd);
int dur_rename(const char *a, const char *b);
int dur_fsync_dir(const char *path);
int dur_ftruncate(int fd, off_t len);
int dur_mkdir(const char *path);

/* state.v2: whole-file grammar of 7.2 step 4; returns 1 if present and valid, 0 otherwise */
int state_read(struct bstate *s);
/* 7.1 third bullet: state.v2.tmp, one write, fsync, close, rename, fsync of the working folder */
int state_write(const struct bstate *s);

/* start-up scan (7.2 steps 2-3) */
struct scan {
    int exists, empty;            /* log file exists / exists with 0 bytes */
    uint64_t size, cut;           /* file size; bytes of a torn tail */
    uint64_t nlines;              /* complete lines */
    struct bstate end;            /* values after the last complete line */
    struct bstate behind;         /* values after all but the last complete line */
    int complete;                 /* last line is run_end or fault */
    int line1_chain_start;        /* line 1 is a run_start with reason no_prior_state */
    int line1_log_lost; uint64_t line1_seq, line1_mseq; uint8_t line1_prev[32];
    char last[MAX_RLINE];        /* the last complete line, without LF */
    size_t lastlen;
    struct rline lastr;
};
/* returns 0 ok, 2 (exit 2: unreadable, log full, grammar), 5 (exit 5: link check) */
int log_scan(const char *path, struct scan *sc);

#ifdef EXP4060_TEST_HOOKS
/* TEST builds only: EXP4060_TEST_FAILPOINT="N:kill|enospc|eio|short" acts at the N-th durable primitive (1-based);
 * the number of primitives reached is printed to stderr at exit as "failpoints <n>". Never in a flight build. */
void hooks_init(void);
#endif
#endif
