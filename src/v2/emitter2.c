/* emitter2.c -- exp4060 board program, format version 2 (lane I-board, 02.12.2026; lane J-board, 03.12.2026; lane K-board,
 * 03.12.2026: revision 5).
 * Implements the board sections of SPEC-v0.3.md revision 5 (3, 4, 5, 6, 7, annex T; revision 5: E-Q16, E-Q17, E-Q24) for tier 1 (Ed25519 and SHA-256 from
 * the image libcrypto) and, built with -DEXP4060_TIER2, for tier 2 (ML-DSA-65 from mldsa-native 2.1.0 through lane
 * I-pq's module pq65.c / child_verify.c: modes ML and CK, ATT, KAT, NTEST, KGEN, child verifier, self-check fuse,
 * hedged randomness). Test keys only. Touches only its working directory.
 * Exit codes (7.7): 0 run_end written; 2 input error, nothing written; 3 durability failure; 4 fault (or run_start
 * could not be signed, nothing written); 5 log untrusted, nothing written; 6 no randomness, nothing written.
 * Starting points: lane K1 crash-safe prototype (proto/emitter.c) for the intent/outcome protocol and the write
 * discipline, lane K2 strict reader (fix/mandate_strict.c) for the closed-grammar idea; both rewritten for v2. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <openssl/evp.h>
#include "config2.h"
#include "receipt2.h"
#include "mandate2.h"
#include "store2.h"
#ifdef EXP4060_TIER2
#include "pq65.h"
#include "child_verify.h"
#endif

#define LOG_PATH "toGround/receipts.log"

static const uint8_t GROUND_ED[32] = GROUND_ED_PUB;     /* trust anchor, compiled in (3.1) */

/* ---------------------------------------------------------------- program state */
/* 7.12 (R7B-02): the Ed25519 private key is kept only as its 32 raw seed bytes in this fixed buffer, registered with
 * the verifier child code (tier 2) so that every child wipes it first; an EVP_PKEY with private bytes exists only for
 * the time of 1 signature (ed_sign_once) and is freed right after it, so none exists when the board forks. */
static uint8_t ed_seed[32];
static uint8_t ed_pubk[32], edk_hash[32], gek_hash[32];
static uint8_t P_rc_ed[128]; static size_t P_rc_ed_len;   /* 6.4 constant prefix, computed once (7.2 step 8) */
static struct bstate cur;                   /* next, prev, H, Hb, cnt, open: the state written after each line */
static int logfd = -1;
static unsigned E;                          /* effective feature mask (2.4) */
static uint64_t run_lines;                  /* lines of this run written so far (run_end.n, 7.4) */
static unsigned patt_prev;                  /* patt (6.3); stays 0 in tier 1 */
#ifdef EXP4060_TIER2
static uint8_t ml_seed[32]; static int have_ml;            /* board ML-DSA seed (3.1) */
static uint8_t ml_pk[PQ65_PK_BYTES], mlk_hash[32], gmk_hash[32];
static const uint8_t GROUND_ML[PQ65_PK_BYTES] = GROUND_ML_PUB;
static uint8_t P_rc_ml[128], P_ck_ml[128]; static size_t P_rc_ml_len, P_ck_ml_len;
static uint8_t rnd_first[32]; static int rnd_first_ok;     /* 7.2 step 6a */
static int prev_line_ml;
static int kgen_now;
static uint8_t kgen_new[32];                               /* seed read from keys/board_ml.seed.new (7.2 step 3a) */
#endif

#ifdef EXP4060_TIER2
/* TEST builds only: EXP4060_TEST_RNG=N makes the N-th draw of random bytes fail and every later one (b2-17 with
 * N=1: exit 6; N=2: fault rng after a released line); EXP4060_TEST_SELFCHECK=N fails the N-th self-check of an
 * ML-DSA line (b2-16 with N=1 on run_start, b2-10 with N>1); EXP4060_TEST_SIGNERR=N makes the N-th line signature
 * return PQ65_ERR_ATTEMPTS (7.8 sign_error). Counters count calls in this process. */
#ifdef EXP4060_TEST_HOOKS
/* annex T.3: RNG fails at the N-th draw and every later one (t_hook); SELFCHECK and SIGNERR act at the N-th call
 * only (t_hook_n; being fatal, no later call follows anyway) */
static long t_hook(const char *name, long *ctr) { const char *e = getenv(name); ++*ctr; return e && *ctr >= atol(e); }
static long t_hook_n(const char *name, long *ctr) { const char *e = getenv(name); ++*ctr; return e && *ctr == atol(e); }
static long t_rng_n, t_sc_n, t_se_n;
#endif
/* 7.2 step 6a, 7.8: 32 bytes from getrandom(GRND_NONBLOCK), polled for at most RNG_WAIT_MS (pq65_random32,
 * PQ65_RNG_WAIT_MS = RNG_WAIT_MS). Returns 0, or -1 when no randomness arrived. */
static int board_random32(uint8_t out[32]) {
#ifdef EXP4060_TEST_HOOKS
    if (t_hook("EXP4060_TEST_RNG", &t_rng_n)) { memset(out, 0, 32); return -1; }
#endif
    return pq65_random32(out) == PQ65_OK ? 0 : -1;
}
#endif

/* 7.12: overwrite private key bytes on every exit path, including exits 2-5 */
static void wipe(void) {
    explicit_bzero(ed_seed, sizeof ed_seed);
#ifdef EXP4060_TIER2
    explicit_bzero(ml_seed, sizeof ml_seed);
    explicit_bzero(rnd_first, sizeof rnd_first);
    explicit_bzero(kgen_new, sizeof kgen_new);                   /* R7B-07: wiped on every exit path */
#endif
}
/* 7.12 (R7B-02): 1 Ed25519 signature with a key object that lives only for this call */
static int ed_sign_once(const uint8_t *m, size_t n, uint8_t sig[64]) {
    EVP_PKEY *k = ed_from_seed(ed_seed);
    if (!k) return -1;
    int r = ed_sign(k, m, n, sig);
    EVP_PKEY_free(k);                                            /* OpenSSL clears its private key copy here */
    return r;
}
static void die(int code) {
    wipe();
#if defined(EXP4060_TIER2) && defined(EXP4060_TEST_HOOKS)
    fprintf(stderr, "mlsigs %lu\n", pq65_hook_calls());   /* tests: successful ML-DSA signatures (no retry, 7.6) */
#endif
    if (logfd >= 0) close(logfd);
    exit(code);
}

/* ---------------------------------------------------------------- clock (6.3, 6.3a, S18) */
static void die(int code);
/* 6.3a (D15, D23): a negative tv_sec is written as 0; a tv_sec above 2^53-1 is an unreadable clock. Returns 0, or
 * -1 for an unreadable clock. */
static int clock_value(int64_t s, uint64_t *v) {
    if (s < 0) { *v = 0; return 0; }
    if ((uint64_t)s > INT_MAX53) return -1;
    *v = (uint64_t)s;
    return 0;
}
/* 6.3a: an unreadable clock stops the board with exit 4 and no further line: before the first line nothing is
 * written (as 7.6 c); after a released line no fault line either (it would need a clock read too). Every caller
 * reads the clock before it builds its line, so returning from here means the read was readable. */
#ifdef EXP4060_TEST_HOOKS
/* annex T.3 (E-Q24): parse [b, z) as -?[0-9]+ within signed 64 bits, exactly. Returns 0, or -1 (no match or out of
 * range). No strtoll: it skips leading space, accepts '+' and saturates, none of which the annex allows. */
static int tclock_int(const char *b, const char *z, int64_t *out) {
    int neg = 0;
    if (b < z && *b == '-') { neg = 1; b++; }
    if (b >= z) return -1;
    uint64_t lim = neg ? (uint64_t)INT64_MAX + 1u : (uint64_t)INT64_MAX, v = 0;
    for (; b < z; b++) {
        if (*b < '0' || *b > '9') return -1;
        unsigned d = (unsigned)(*b - '0');
        if (v > (lim - d) / 10u) return -1;
        v = v * 10u + d;
    }
    *out = neg ? (v == (uint64_t)INT64_MAX + 1u ? INT64_MIN : -(int64_t)v) : (int64_t)v;
    return 0;
}
#endif
static void read_clock(uint64_t *t, uint64_t *up) {
    int64_t rt, ru;
#ifdef EXP4060_TEST_HOOKS
    /* annex T.3 (revision 5, E-Q24): EXP4060_TEST_CLOCK="t0[:step]" (step default 1, may be negative). The whole value
     * must match ^-?[0-9]+(:-?[0-9]+)?$ and t0 and step must each fit in signed 64 bits; the k-th read (k = 0, 1, ...)
     * gives the exact value v = t0 + k*step as tv_sec of CLOCK_REALTIME and v - 1700000000 as tv_sec of
     * CLOCK_BOOTTIME, and 6.3a then applies to both. A value that does not match, a t0 or step outside signed 64 bits,
     * or a v or v - 1700000000 outside signed 64 bits is an unreadable clock (exit 4, no further line). Exact
     * arithmetic: v is advanced by step with an overflow check, so an out-of-range v is never wrapped or saturated
     * (replaces the revision-4 saturating / modulo-2^64 reading, CHOICES-REV4 C1). */
    static int tc_state;                       /* 0 not parsed yet, 1 valid, -1 unreadable from here on */
    static int64_t tc_v, tc_step;
    const char *e = getenv("EXP4060_TEST_CLOCK");
    if (e) {
        if (tc_state == 0) {
            const char *c = strchr(e, ':');
            tc_state = (tclock_int(e, c ? c : e + strlen(e), &tc_v) == 0 &&
                        (!c ? (tc_step = 1, 1) : tclock_int(c + 1, c + 1 + strlen(c + 1), &tc_step) == 0)) ? 1 : -1;
        } else if (tc_state == 1 && __builtin_add_overflow(tc_v, tc_step, &tc_v)) tc_state = -1;
        if (tc_state != 1 || __builtin_sub_overflow(tc_v, (int64_t)1700000000, &ru)) die(4);   /* unreadable clock */
        rt = tc_v;
    } else
#endif
    {
        struct timespec a, b;
        /* 6.3a (revision 5, E-Q16): a failed clock_gettime of either clock is written as 0, like a negative tv_sec;
         * it is not an unreadable clock (test b2-44: tests/v2/clockpre.c with CLOCKPRE_FAIL=1, flight builds) */
        if (clock_gettime(CLOCK_REALTIME, &a)) a.tv_sec = 0;
        if (clock_gettime(CLOCK_BOOTTIME, &b)) b.tv_sec = 0;   /* read right after t */
        rt = (int64_t)a.tv_sec; ru = (int64_t)b.tv_sec;
    }
    if (clock_value(rt, t) || clock_value(ru, up)) die(4);
}

/* ---------------------------------------------------------------- files */
/* 7.2 step 6: read a control file whole for its hash; keep the first cap+1 bytes.
 * Returns 1 present, 0 absent (ENOENT only), -1 exists but cannot be opened or read. */
static int read_ctl(const char *path, uint8_t *buf, size_t cap, size_t *kept, uint64_t *size, uint8_t hash[32]) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned char b[4096]; uint64_t tot = 0; size_t k = 0; int ok = c && EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1;
    for (;;) {
        ssize_t n = read(fd, b, sizeof b);
        if (n < 0) { if (errno == EINTR) continue; ok = 0; break; }
        if (n == 0) break;
        if (ok) ok = EVP_DigestUpdate(c, b, (size_t)n) == 1;
        for (ssize_t i = 0; i < n && buf && k < cap + 1; i++) buf[k++] = b[i];
        tot += (uint64_t)n;
    }
    unsigned int l = 0;
    if (ok) ok = EVP_DigestFinal_ex(c, hash, &l) == 1;
    EVP_MD_CTX_free(c); close(fd);
    if (!ok) return -1;                        /* EISDIR, EIO, ...: exit 2 */
    *kept = k; *size = tot;
    return 1;
}
static void file_hash_or_zero(const char *path, uint8_t h[32]) {   /* exe, boot (6.3): Z64 if unreadable */
    size_t k; uint64_t sz;
    if (read_ctl(path, NULL, 0, &k, &sz, h) != 1) memset(h, 0, 32);
}

/* ---------------------------------------------------------------- one receipt (6, 7.1, 7.4) */
enum lalg { L_ED, L_ML_RECEIPT, L_ML_CHECKPOINT };
/* 7.4 signing rule; fault and a kgen run_start are always Ed25519 (7.6, 7.10) */
static enum lalg line_alg(enum rtype t) {
#ifdef EXP4060_TIER2
    if (t == T_FAULT || (t == T_RUN_START && kgen_now)) return L_ED;
    if (E & F_MODE_ML) return (t == T_RUN_START || t == T_RUN_END) ? L_ML_CHECKPOINT : L_ML_RECEIPT;
    if ((E & F_MODE_CK) && (t == T_RUN_START || t == T_RUN_END)) return L_ML_CHECKPOINT;
#else
    (void)t;
#endif
    return L_ED;
}
/* the 6 common members other than type and v come from here: alg, patt, prev, seq (t, up given by caller) */
struct common { const char *alg; uint64_t patt, seq, t, up; uint8_t prev[32]; };
static void common_for(struct common *c, enum lalg a, uint64_t t, uint64_t up) {
    c->alg = a == L_ED ? "ed25519" : "ml-dsa-65";
    c->patt = patt_prev;                       /* 6.3: 0 unless ATT in E and previous line ML-signed */
    c->seq = cur.next; memcpy(c->prev, cur.prev, 32);
    c->t = t; c->up = up;
}

/* fault line (7.6): Ed25519, receipt role; then exit 4. lost = SHA-256 of the body not released (Z64 if none). */
static void write_fault(const char *kind, const uint8_t lost[32]);

/* 7.1: log fd O_WRONLY|O_APPEND|O_CREAT 0600; if this open creates the file, fsync toGround/ before the first
 * receipt counts as durable. Opened right before the first line is written, i.e. after run_start has been signed
 * and self-checked, so that 7.6 (c) "run_start cannot be signed or fails its self-check -> nothing written,
 * exit 4" does not leave even an empty log file (CHOICES.md B10). */
/* 7.1 first bullet: toGround/ and toGround/out/ (mkdir 0700 + parent fsync), made only when the first file below
 * toGround/ is about to be written (board_ml.pub of 7.10, or the log), so that exits 2, 4 (7.6 c), 5 and 6 leave
 * the package untouched (CHOICES.md B1, B10) */
static void ensure_folders(void) {
    struct stat sst;
    if (stat("toGround", &sst)) { if (dur_mkdir("toGround") || dur_fsync_dir(".")) die(3); }
    if (stat("toGround/out", &sst)) { if (dur_mkdir("toGround/out") || dur_fsync_dir("toGround")) die(3); }
}
static int log_created_by_open;
static void open_log(void) {
    struct stat ls;
    ensure_folders();
    log_created_by_open = stat(LOG_PATH, &ls) != 0;
    logfd = open(LOG_PATH, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (logfd < 0) die(3);
    if (log_created_by_open && dur_fsync_dir("toGround")) die(3);
}

/* sign body in its role, write the line with one write(), fsync, fold, write the state (7.1). On a durability
 * failure: exit 3 (7.5). On a signing failure: fault sign_error (7.6), or exit 4 if no line was released yet. */
static void emit(struct jb *j, enum rtype t, enum lalg a) {
    static uint8_t sb[128 + 8 + MAX_BODY];
    static char line[MAX_RLINE + 1];
#ifdef EXP4060_TIER2
    unsigned line_att = 0; int line_ml = 0;                        /* patt and alg of this line, kept after parse */
#endif
    /* body over MAX_BODY or an INT above 2^53-1 (F1, e.g. a clock past 2^53-1, IR-08): the line cannot be built.
     * A fault line that cannot be built is not retried (7.6 "a fault never retries"): no second write_fault, which
     * would recurse without end (the fault reads the clock again; found by test_ir.py ir08-clock-midrun). */
    if (jb_end(j)) { if (run_lines && t != T_FAULT) write_fault("sign_error", Z32); die(4); }
    size_t n = j->n;
    memcpy(line, j->b, n); line[n++] = ' ';
    if (a == L_ED) {
        uint8_t sig[64];
        size_t sl = signed_bytes(sb, sizeof sb, P_rc_ed, P_rc_ed_len, j->b, j->n);
        if (!sl || ed_sign_once(sb, sl, sig)) {
            if (t != T_FAULT && run_lines) { uint8_t lost[32]; sha256(j->b, j->n, lost); write_fault("sign_error", lost); }
            die(4);
        }
        hexenc(sig, 64, line + n); n += 128;
    } else {
#ifdef EXP4060_TIER2
        uint8_t sig[PQ65_SIG_BYTES], rnd[32]; unsigned att = 0; uint8_t lost[32];
        sha256(j->b, j->n, lost);
        const uint8_t *P = a == L_ML_CHECKPOINT ? P_ck_ml : P_rc_ml;
        size_t pl = a == L_ML_CHECKPOINT ? P_ck_ml_len : P_rc_ml_len;
        size_t sl = signed_bytes(sb, sizeof sb, P, pl, j->b, j->n);
        /* 7.2 step 6a: the first ML signature of a run uses the bytes taken before run_start */
        if (rnd_first_ok) { memcpy(rnd, rnd_first, 32); explicit_bzero(rnd_first, 32); rnd_first_ok = 0; }
        else if (board_random32(rnd)) {                            /* 7.8: no randomness -> fault rng (7.6) */
            if (run_lines) write_fault("rng", lost);
            die(6);                                                /* no line released yet: exit 6, nothing written */
        }
        int r = pq65_sign_rnd(ml_seed, sb, sl, rnd, sig, &att);    /* hedged: rnd from getrandom, never 0 (7.8) */
        explicit_bzero(rnd, 32);
#ifdef EXP4060_TEST_HOOKS
        if (!r && t_hook_n("EXP4060_TEST_SIGNERR", &t_se_n)) r = PQ65_ERR_ATTEMPTS;
#endif
        /* 7.8: MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED (PQ65_ERR_ATTEMPTS) or any signing error -> fault sign_error;
         * run_start not signable -> exit 4, nothing written (7.6 c) */
        if (r) { if (run_lines) write_fault("sign_error", lost); die(4); }
        int self_ok = pq65_verify(sb, sl, sig, PQ65_SIG_BYTES, ml_pk) == 1;
#ifdef EXP4060_TEST_HOOKS
        if (t_hook_n("EXP4060_TEST_SELFCHECK", &t_sc_n)) self_ok = 0;
#endif
        if (!self_ok) {                                            /* 7.8 self-check fuse, no retry */
            if (run_lines) write_fault("selfcheck", lost);
            die(4);
        }
        b64u_enc(sig, PQ65_SIG_BYTES, line + n); n += 4412;
        line_att = (E & F_ATT) ? att : 0;                          /* hook attempt + 1; patt of the NEXT line */
        line_ml = 1;
#else
        die(4);
#endif
    }
    struct rline r;
    /* R7-05: patt_prev changes only after this line passed its parse, so a selfcheck fault here carries the patt of
     * the last released line, not the attempt count of a signature that is never released */
    if (receipt_parse(line, n - 0, &r)) { if (run_lines && t != T_FAULT) write_fault("selfcheck", Z32); die(4); }
#ifdef EXP4060_TIER2
    patt_prev = line_att; prev_line_ml = line_ml;
#endif
    uint8_t h[32];
    sha256(line, n, h);                                            /* prev of the next line: line without LF */
    line[n++] = '\n';
    if (logfd < 0) open_log();
    if (dur_write(logfd, line, n) || dur_fsync(logfd)) die(3);     /* one write of the whole line; fsync (7.1) */
    receipt_parse(line, n - 1, &r);
    fold_line(&cur, &r, h);
    run_lines++;
    if (state_write(&cur)) die(3);                                 /* state after each receipt (7.1) */
}

static void write_fault(const char *kind, const uint8_t lost[32]) {
    uint64_t t, up; read_clock(&t, &up);
    struct common c; common_for(&c, L_ED, t, up);
    struct jb j; jb_begin(&j);
    jb_str(&j, "alg", c.alg); jb_str(&j, "kind", kind); jb_hex(&j, "lost", lost); jb_int(&j, "patt", c.patt);
    jb_hex(&j, "prev", c.prev); jb_int(&j, "seq", c.seq); jb_int(&j, "t", c.t); jb_str(&j, "type", "fault");
    jb_int(&j, "up", c.up); jb_raw(&j, "v", "2");
    emit(&j, T_FAULT, L_ED);                                       /* a fault never retries a signature */
    die(4);
}

static void line_check(const char *role, const char *label, const uint8_t mh[32], const char *mlv, uint64_t mseq,
                       int reason, uint64_t t, uint64_t up) {
    enum lalg a = line_alg(T_CHECK);
    struct common c; common_for(&c, a, t, up);
    struct jb j; jb_begin(&j);
    jb_str(&j, "alg", c.alg); jb_str(&j, "decision", reason == CR_OK ? "accept" : "refuse");
    jb_str(&j, "label", label); jb_hex(&j, "mandate", mh); jb_str(&j, "mlv", mlv); jb_int(&j, "mseq", mseq);
    jb_int(&j, "patt", c.patt); jb_hex(&j, "prev", c.prev); jb_str(&j, "reason", CREASON_NAME[reason]);
    jb_str(&j, "role", role); jb_int(&j, "seq", c.seq); jb_int(&j, "t", c.t); jb_str(&j, "type", "check");
    jb_int(&j, "up", c.up); jb_raw(&j, "v", "2");
    emit(&j, T_CHECK, a);
}
static void line_refusal(const char *action, const char *arg, uint64_t ln, const uint8_t mh[32], const char *reason,
                         uint64_t t, uint64_t up) {
    enum lalg a = line_alg(T_REFUSAL);
    struct common c; common_for(&c, a, t, up);
    struct jb j; jb_begin(&j);
    jb_str(&j, "action", action); jb_str(&j, "alg", c.alg); jb_str(&j, "arg", arg); jb_int(&j, "ln", ln);
    jb_hex(&j, "mandate", mh); jb_int(&j, "patt", c.patt); jb_hex(&j, "prev", c.prev); jb_str(&j, "reason", reason);
    jb_int(&j, "seq", c.seq); jb_int(&j, "t", c.t); jb_str(&j, "type", "refusal"); jb_int(&j, "up", c.up);
    jb_raw(&j, "v", "2");
    emit(&j, T_REFUSAL, a);
}
static void line_outcome(uint64_t iseq, const char *out, const uint8_t res[32], uint64_t t, uint64_t up) {
    enum lalg a = line_alg(T_OUTCOME);
    struct common c; common_for(&c, a, t, up);
    struct jb j; jb_begin(&j);
    jb_str(&j, "alg", c.alg); jb_int(&j, "iseq", iseq); jb_str(&j, "out", out); jb_int(&j, "patt", c.patt);
    jb_hex(&j, "prev", c.prev); jb_hex(&j, "res", strcmp(out, "done") ? Z32 : res);   /* F6: Z64 unless done */
    jb_int(&j, "seq", c.seq); jb_int(&j, "t", c.t); jb_str(&j, "type", "outcome"); jb_int(&j, "up", c.up);
    jb_raw(&j, "v", "2");
    emit(&j, T_OUTCOME, a);
}

/* ---------------------------------------------------------------- action list (5) */
static int is_name(unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; }
static int is_arg(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}
/* 5.2: ^([a-z0-9_]{1,32}) ([A-Za-z0-9_.-]{1,64})\n$ as a whole string, at most MAX_LINE bytes incl. LF.
 * Replaces fscanf (defect 1): nothing is skipped and no word is taken from the next line. */
static int well_formed(const char *s, size_t n, char name[33], char arg[65]) {
    if (n > MAX_LINE || n < 4 || s[n - 1] != '\n') return 0;
    size_t i = 0;
    while (i < n && is_name((unsigned char)s[i])) i++;
    if (i < 1 || i > 32 || s[i] != ' ') return 0;
    memcpy(name, s, i); name[i] = 0;
    size_t a0 = ++i;
    while (i < n && is_arg((unsigned char)s[i])) i++;
    if (i - a0 < 1 || i - a0 > 64 || i != n - 1) return 0;
    memcpy(arg, s + a0, i - a0); arg[i - a0] = 0;
    return 1;
}
/* decimal of 1-10 ASCII digits, no sign, no leading zero (5.5) */
static int dec10(const char *s, size_t n, uint64_t *v) {
    if (n < 1 || n > 10 || (n > 1 && s[0] == '0')) return 0;
    uint64_t x = 0;
    for (size_t i = 0; i < n; i++) { if (s[i] < '0' || s[i] > '9') return 0; x = x * 10 + (uint64_t)(s[i] - '0'); }
    *v = x;
    return 1;
}
/* 5.5 argument rules (A8). Whole-string sdr rule: fixes defect 12 (tail "500x" accepted). */
static int arg_ok(const char *name, const char *arg, const struct mandate *m) {
    if (!strcmp(name, "hash_file") || !strcmp(name, "write_file")) return arg[0] != '.';
    if (!strcmp(name, "sdr_request")) {
        const char *u1 = strchr(arg, '_'), *u2 = u1 ? strchr(u1 + 1, '_') : NULL;
        uint64_t f, bw, d;
        if (!u1 || !u2 || strchr(u2 + 1, '_')) return 0;
        if (!dec10(arg, (size_t)(u1 - arg), &f) || !dec10(u1 + 1, (size_t)(u2 - u1 - 1), &bw) ||
            !dec10(u2 + 1, strlen(u2 + 1), &d)) return 0;
        return m->sdr_fmin <= f && f <= m->sdr_fmax && bw > 0 && bw <= m->sdr_bw && d > 0 && d <= m->sdr_dur;
    }
    if (!strcmp(name, "known_answer")) {                         /* ^([1-9]|1[0-6])$ */
        size_t l = strlen(arg);
        return (l == 1 && arg[0] >= '1' && arg[0] <= '9') || (l == 2 && arg[0] == '1' && arg[1] >= '0' && arg[1] <= '6');
    }
    return 0;
}

/* 5.6 side effects. Return 1 done (res set), 0 failed. Only toGround/out/ is written, only inputs/ is read
 * (defect 9: write_file receipts.log reaches only toGround/out/receipts.log). */
static int do_hash_file(const char *arg, uint8_t res[32]) {
    char p[96]; snprintf(p, sizeof p, "inputs/%s", arg);
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return 0; }   /* no link, FIFO or device */
    EVP_MD_CTX *c = EVP_MD_CTX_new(); unsigned char b[4096]; int ok = c && EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1;
    for (;;) {
        ssize_t n = read(fd, b, sizeof b);
        if (n < 0) { if (errno == EINTR) continue; ok = 0; break; }
        if (n == 0) break;
        if (ok) ok = EVP_DigestUpdate(c, b, (size_t)n) == 1;
    }
    unsigned int l = 0;
    if (ok) ok = EVP_DigestFinal_ex(c, res, &l) == 1 && l == 32;
    EVP_MD_CTX_free(c); close(fd);
    return ok;
}
static int do_write_file(const char *arg, uint64_t iseq, uint8_t res[32]) {
    char tmp[112], dst[112], body[48];
    snprintf(tmp, sizeof tmp, "toGround/out/%s.tmp", arg);
    snprintf(dst, sizeof dst, "toGround/out/%s", arg);
    int bl = snprintf(body, sizeof body, "exp4060 write_file %llu\n", (unsigned long long)iseq);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);   /* ELOOP on a planted link */
    if (fd < 0) return 0;
    int bad = dur_write(fd, body, (size_t)bl) || dur_fsync(fd);
    if (dur_close(fd)) bad = 1;
    if (bad || dur_rename(tmp, dst)) { unlink(tmp); return 0; }
    if (dur_fsync_dir("toGround/out")) return 0;                 /* effect file and folder fsynced before outcome */
    sha256(body, (size_t)bl, res);
    return 1;
}

/* ---------------------------------------------------------------- config.v2 (3.4) */
static int config_use(const uint8_t *b, size_t n, uint64_t *ml, uint64_t *mf) {
    /* ^\{"max_lines":INT,"min_free":INT,"v":2\}\n$ */
    static const struct gfield G[] = {{"max_lines", V_INT, 0}, {"min_free", V_INT, 0}, {"v", V_LIT2, 0}};
    struct gspan sp[3];
    if (n < 2 || n > MAX_CFG || b[n - 1] != '\n' || !gram_match((const char *)b, n - 1, G, 3, sp)) return 0;
    if (int_value((const char *)b, &sp[0], ml) || int_value((const char *)b, &sp[1], mf)) return 0;
    return *ml >= 1 && *ml <= MAX_LINES && *mf >= MIN_FREE;
}

#ifdef EXP4060_TIER2
/* 7.10, 7.2 step 3a: toGround/board_ml.pub absent or different -> rewrite (tmp, fsync, rename, folder fsync); every
 * failure of these steps is exit 3 (D32) */
static void write_ml_pub(void) {
    static uint8_t cur_pub[PQ65_PK_BYTES + 1]; size_t k = 0; uint64_t sz = 0; uint8_t hh[32];
    int r = read_ctl("toGround/board_ml.pub", cur_pub, PQ65_PK_BYTES, &k, &sz, hh);
    if (r == 1 && sz == PQ65_PK_BYTES && !memcmp(cur_pub, ml_pk, PQ65_PK_BYTES)) return;
    ensure_folders();
    int fd = open("toGround/board_ml.pub.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || dur_write(fd, ml_pk, PQ65_PK_BYTES) || dur_fsync(fd) || dur_close(fd) ||
        dur_rename("toGround/board_ml.pub.tmp", "toGround/board_ml.pub") || dur_fsync_dir("toGround")) die(3);
}
#endif

/* ================================================================ main: 7.2, 7.3, 7.4 */
/* 3.1b (D19): started with no arguments; arguments given anyway are not read and change nothing */
int main(void) {
    /* 7.2 step 1: compiled constants; RLIMIT_CORE {0,0} and not dumpable (7.12, D33) */
    struct rlimit rl = {0, 0};
    setrlimit(RLIMIT_CORE, &rl);
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#ifdef EXP4060_TEST_HOOKS
    hooks_init();
#endif
    {   /* keys/board_ed.key: exactly 32 bytes, read straight into the wiped buffer (no stdio copy) */
        int fd = open("keys/board_ed.key", O_RDONLY);
        if (fd < 0) die(2);
        uint8_t extra;
        ssize_t n = read(fd, ed_seed, 32), m = n == 32 ? read(fd, &extra, 1) : 0;
        close(fd);
        if (n != 32 || m != 0) die(2);
        EVP_PKEY *k = ed_from_seed(ed_seed);                         /* only to derive the public key (R7B-02) */
        int bad = !k || ed_pub(k, ed_pubk);
        if (k) EVP_PKEY_free(k);
        if (bad) die(2);
        sha256(ed_pubk, 32, edk_hash);
        sha256(GROUND_ED, 32, gek_hash);
    }
#ifdef EXP4060_TIER2
    {   /* keys/board_ml.seed if present: exactly 32 bytes */
        int fd = open("keys/board_ml.seed", O_RDONLY);
        if (fd >= 0) {
            uint8_t extra; ssize_t n = read(fd, ml_seed, 32), m = n == 32 ? read(fd, &extra, 1) : 0;
            close(fd);
            if (n != 32 || m != 0) die(2);
            have_ml = 1;
        } else if (errno != ENOENT) die(2);
        /* 7.8, 7.12 (R7B-02): every private buffer is registered; each verifier child wipes them as its first step */
        if (pq65_child_register_secret(ml_seed, sizeof ml_seed) || pq65_child_register_secret(ed_seed, sizeof ed_seed) ||
            pq65_child_register_secret(rnd_first, sizeof rnd_first) || pq65_child_register_secret(kgen_new, sizeof kgen_new))
            die(2);
        sha256(GROUND_ML, PQ65_PK_BYTES, gmk_hash);
        if (have_ml) { if (pq65_pk_from_seed(ml_seed, ml_pk)) die(2); sha256(ml_pk, PQ65_PK_BYTES, mlk_hash); }
    }
#endif

    /* 7.2 step 2: log size, torn tail, grammar of every complete line, link check, last-line signature */
    struct scan sc;
    {
        int r = log_scan(LOG_PATH, &sc);
        if (r) die(r);                                               /* 2 or 5; nothing written */
    }
    if (sc.nlines) {
        uint8_t sb_[128 + 8 + MAX_BODY], P[128];
        const struct rline *r = &sc.lastr;
        int ok = 0;
        if (r->form == ALG_ED) {
            uint8_t sig[64];
            size_t pl = cose_prefix(P, sizeof P, R_RECEIPT, ALG_ED, edk_hash);
            size_t sl = signed_bytes(sb_, sizeof sb_, P, pl, r->body, r->blen);
            ok = hexdec(r->sig, 64, sig) == 0 && ed_verify(ed_pubk, sb_, sl, sig);
        }
#ifdef EXP4060_TIER2
        else if (have_ml) {                                         /* ML-DSA in the child (7.8); only v passes */
            uint8_t sig[PQ65_SIG_BYTES];
            enum role ro = (r->type == T_RUN_START || r->type == T_RUN_END) ? R_CHECKPOINT : R_RECEIPT;   /* 6.4 */
            size_t pl = cose_prefix(P, sizeof P, ro, ALG_ML, mlk_hash);
            size_t sl = signed_bytes(sb_, sizeof sb_, P, pl, r->body, r->blen);
            ok = b64u_dec(r->sig, 4412, sig) == 0 && ml_child_verify(sb_, sl, sig, ml_pk) == 'v';
        }
#endif
        /* tier 1: an ML-signed last line cannot be verified by this build: exit 5 (CHOICES.md B5) */
        if (!ok) die(5);
        /* 7.2 step 2, last-seq bound (revision 5, E-Q17; vector b2-43): the seq of the last complete line MUST be at
         * most 2^53 - 1 - MAX_RECEIPTS_RUN - 1 = 9007199254740666, so that next = last seq + 1 stays within the
         * step-4 bound 9007199254740667; otherwise exit 5, nothing written, the log unchanged. Checked after the
         * last-line signature, in the order of the text (all of step 2's exit-5 checks write nothing). */
        if (r->seq > INT_MAX53 - MAX_RECEIPTS_RUN - 1u) die(5);
    }
    /* 7.2 step 3 was done by log_scan (fold, next, prev, open, complete). */
#ifdef EXP4060_TIER2
    /* step 3a: key birth recovery and board_ml.pub (7.10) -- tier 2 only, see kgen_recover() of lane I-pq's plan */
    if (access("keys/board_ml.seed.new", F_OK) == 0) {
        uint8_t *s2 = kgen_new, pk2[PQ65_PK_BYTES], h2[32], extra; int fd = open("keys/board_ml.seed.new", O_RDONLY);
        ssize_t n = fd >= 0 ? read(fd, s2, 32) : -1, m = (fd >= 0 && n == 32) ? read(fd, &extra, 1) : 0;
        if (fd >= 0) close(fd);
        int finish = 0;
        /* R7B-07: only a .new of exactly 32 bytes can be finished */
        if (n == 32 && m == 0 && !pq65_pk_from_seed(s2, pk2) && sc.nlines) {
            /* line 1 must be run_start kgen 1 with mlk = SHA-256(pk2); the scan kept only line-1 basics */
            sha256(pk2, PQ65_PK_BYTES, h2);
            /* re-read line 1 for kgen/mlk */
            FILE *f = fopen(LOG_PATH, "rb"); static char l1[MAX_RLINE]; struct rline r1;
            if (f && fgets(l1, sizeof l1, f)) {
                size_t L = strlen(l1); if (L && l1[L - 1] == '\n') L--;
                char hx[65]; hexenc(h2, 32, hx);
                if (!receipt_parse(l1, L, &r1) && r1.type == T_RUN_START && r1.kgen == 1 && !strcmp(r1.mlk, hx)) finish = 1;
            }
            if (f) fclose(f);
        }
        if (finish) {
            if (dur_rename("keys/board_ml.seed.new", "keys/board_ml.seed") || dur_fsync_dir("keys")) die(3);
            memcpy(ml_seed, s2, 32); have_ml = 1; memcpy(ml_pk, pk2, sizeof pk2); sha256(ml_pk, PQ65_PK_BYTES, mlk_hash);
        } else {
            int wf = open("keys/board_ml.seed.new", O_WRONLY);
            if (wf >= 0) { uint8_t z[32] = {0}; if (dur_write(wf, z, 32) || dur_fsync(wf)) die(3); close(wf); }
            unlink("keys/board_ml.seed.new");
            if (dur_fsync_dir("keys")) die(3);
        }
        explicit_bzero(s2, 32);
    }
    /* step 3a, last part (R7B-05): board_ml.pub check and rewrite at every tier-2 start with a seed, here, before the
     * exit points of steps 4-6a */
    if (have_ml) write_ml_pub();
#endif

    /* 7.2 step 4: state */
    struct bstate st; int have_state = state_read(&st);
    /* 7.2 step 5: reason */
    const char *reason; int log_has = sc.nlines > 0;
    if (!log_has && !have_state) { reason = "no_prior_state"; memset(&cur, 0, sizeof cur); }
    else if (!log_has) {                                             /* log_lost: next, prev, open, H from the state */
        reason = "log_lost"; cur = st; memset(cur.Hb, 0, 32); cur.cnt = SPENT;
    } else if (!have_state) {
        reason = (sc.nlines == 1 && sc.line1_chain_start) ? "recovered" : "state_lost";   /* implicit state 0 */
        cur = sc.end;
    } else {
        int behind;
        if (sc.nlines == 1 && sc.line1_log_lost)                     /* CHOICES.md B3 */
            behind = st.next == sc.line1_seq && !memcmp(st.prev, sc.line1_prev, 32) && st.H == sc.line1_mseq;
        else behind = bstate_eq(&st, &sc.behind);
        cur = sc.end;
        if (bstate_eq(&st, &sc.end) || behind)
            reason = (sc.complete && !sc.end.has_open && sc.cut == 0) ? "resumed" : "recovered";
        else {
            reason = "state_mismatch";
            if (st.H > cur.H) { cur.H = st.H; memset(cur.Hb, 0, 32); }
            cur.cnt = SPENT;                                         /* the budget under Hb counts as spent */
        }
    }
    int chain_start = !strcmp(reason, "no_prior_state");
    int rec = cur.has_open; uint64_t open_seq = cur.open;

    /* 7.2 step 6: control files; any error other than ENOENT is exit 2 */
    static uint8_t mbuf[MAX_BUNDLE + 2], abuf[MAX_LIST_BYTES + 2], cbuf[MAX_CFG + 2], tbuf[64 * 32 + 2];
    size_t mlen = 0, alen = 0, clen = 0, tlen = 0; uint64_t msz = 0, asz = 0, csz = 0, tsz = 0;
    uint8_t mhash[32] = {0}, act[32] = {0}, cfg[32] = {0}, tst[32] = {0};
    int mp = read_ctl("mandate.v2", mbuf, MAX_BUNDLE, &mlen, &msz, mhash);
    int ap = read_ctl("actions.txt", abuf, MAX_LIST_BYTES, &alen, &asz, act);
    int cp = read_ctl("config.v2", cbuf, MAX_CFG, &clen, &csz, cfg);
#ifdef EXP4060_TIER2
    int tp = read_ctl("tests/index", tbuf, sizeof tbuf - 2, &tlen, &tsz, tst);
#else
    int tp = 0; (void)tbuf; (void)tlen; (void)tsz;                   /* D20: a tier-1 build does not open tests/index */
#endif
    if (mp < 0 || ap < 0 || cp < 0 || tp < 0) die(2);
    if (!mp) memset(mhash, 0, 32);
    if (!ap) memset(act, 0, 32);
    if (!cp) memset(cfg, 0, 32);
    uint64_t max_lines = MAX_LINES, min_free = MIN_FREE, cml, cmf; int cfgu = 0;
    if (cp == 1 && csz <= MAX_CFG && config_use(cbuf, clen, &cml, &cmf)) { cfgu = 1; max_lines = cml; min_free = cmf; }

    uint64_t t0, up0; read_clock(&t0, &up0);                         /* the one read of run_start, X, op check */
    struct mcheck_ctx cx; memset(&cx, 0, sizeof cx);
    cx.role_test = 0; cx.t = t0; cx.H = cur.H; memcpy(cx.Hb, cur.Hb, 32); cx.bld = BLD;
    cx.chain_start = chain_start; cx.ground_ed_pub = GROUND_ED;
#ifdef EXP4060_TIER2
    cx.board_ml_present = have_ml; cx.ground_ml_pub = GROUND_ML;
#endif
    struct mandate m; char mlv[3]; uint64_t omseq;
    int oreason = mandate_check(mp == 1 ? mbuf : NULL, mlen > MAX_BUNDLE ? MAX_BUNDLE + 1 : mlen, &cx, &m, mlv, &omseq);
    if (mp == 1 && msz > MAX_BUNDLE && oreason != CR_NO_MANDATE) oreason = CR_MALFORMED, omseq = 0;
    if (mp == 1) memcpy(m.hash, mhash, 32);                          /* bundle hash over every byte of the file */
    int accepted = oreason == CR_OK;
    /* 2.4: effective mask */
#ifdef EXP4060_TIER2
    E = accepted ? (unsigned)m.feat : (have_ml ? (BLD & 1u) : 0u);
#else
    E = accepted ? (unsigned)m.feat : 0u;                            /* a tier-1 build has E = 0 */
#endif
    if (!(E & F_NTEST)) memset(tst, 0, 32);
    if (!tp) memset(tst, 0, 32);

#ifdef EXP4060_TIER2
    /* 6a: first 32 random bytes if E has an ML bit or step 7 will make a key; none -> exit 6, nothing written */
    int will_kgen = (E & F_KGEN) && (E & 3) && !have_ml && chain_start;
    if ((E & 3) || will_kgen) {
        rnd_first_ok = board_random32(rnd_first) == 0;
        if (!rnd_first_ok) die(6);
    }
#endif

    /* folders (7.1 first bullet): ensure_folders(), called before the first write below toGround/ */

#ifdef EXP4060_TIER2
    /* step 7: key birth (7.10) */
    if (will_kgen) {
        memcpy(ml_seed, rnd_first, 32); explicit_bzero(rnd_first, 32); rnd_first_ok = 0;
        int fd = open("keys/board_ml.seed.new", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0 || dur_write(fd, ml_seed, 32) || dur_fsync(fd) || dur_close(fd) || dur_fsync_dir("keys")) die(3);
        if (pq65_pk_from_seed(ml_seed, ml_pk)) die(4);
        sha256(ml_pk, PQ65_PK_BYTES, mlk_hash); have_ml = 1; kgen_now = 1;
    }
    if (kgen_now) write_ml_pub();                                     /* 7.10: the public key of the new key */
    /* step 8: prefixes for the ML keys in use */
    P_rc_ml_len = cose_prefix(P_rc_ml, sizeof P_rc_ml, R_RECEIPT, ALG_ML, mlk_hash);
    P_ck_ml_len = cose_prefix(P_ck_ml, sizeof P_ck_ml, R_CHECKPOINT, ALG_ML, mlk_hash);
#endif
    /* step 8: prefix P of the board Ed25519 key, receipt role */
    P_rc_ed_len = cose_prefix(P_rc_ed, sizeof P_rc_ed, R_RECEIPT, ALG_ED, edk_hash);
    if (!P_rc_ed_len) die(4);

    /* step 9: only now cut a torn tail: truncate to the last LF, fsync; failure = exit 3 */
    if (sc.cut) {
        int fd = open(LOG_PATH, O_WRONLY);
        if (fd < 0 || dur_ftruncate(fd, (off_t)(sc.size - sc.cut)) || dur_fsync(fd)) die(3);
        close(fd);
    }
    /* 7.1 log open: in emit(), right before the first write (open_log) */

    /* ---- 7.3 run opening ---- */
    {
        uint8_t boot[32], exe[32], bid[32] = {0}, gmk[32] = {0}, mlk[32] = {0};
#ifdef EXP4060_TEST_HOOKS
        sha256("exp4060/v2/test-build", 21, bid);                    /* annex T.1: a test build marks run_start */
#endif
        file_hash_or_zero("/proc/sys/kernel/random/boot_id", boot);
        file_hash_or_zero("/proc/self/exe", exe);
#ifdef EXP4060_TIER2
        memcpy(gmk, gmk_hash, 32);
        if (have_ml) memcpy(mlk, mlk_hash, 32);
#endif
        int kg = 0;
#ifdef EXP4060_TIER2
        kg = kgen_now;
#endif
        enum lalg a = line_alg(T_RUN_START);
        struct common c; common_for(&c, a, t0, up0);
        /* 7.2 step 5 (D5, R7B-03): cut keeps the count of step 2 in every row, no_prior_state included */
        uint64_t cutf = sc.cut;
        struct jb j; jb_begin(&j);
        jb_hex(&j, "act", act); jb_str(&j, "alg", c.alg); jb_hex(&j, "bid", bid); jb_int(&j, "bld", BLD);
        jb_hex(&j, "boot", boot); jb_hex(&j, "cfg", cfg); jb_raw(&j, "cfgu", cfgu ? "1" : "0"); jb_int(&j, "cut", cutf);
        jb_hex(&j, "edk", edk_hash); jb_hex(&j, "exe", exe); jb_int(&j, "feat", E); jb_hex(&j, "gek", gek_hash);
        jb_hex(&j, "gmk", gmk); jb_raw(&j, "kgen", kg ? "1" : "0"); jb_hex(&j, "mlk", mlk); jb_int(&j, "mseq", cur.H);
        jb_int(&j, "patt", c.patt); jb_hex(&j, "prev", c.prev); jb_str(&j, "reason", reason);
        jb_raw(&j, "rec", rec ? "1" : "0"); jb_int(&j, "seq", c.seq); jb_int(&j, "t", c.t); jb_hex(&j, "tst", tst);
        jb_str(&j, "type", "run_start"); jb_int(&j, "up", c.up); jb_raw(&j, "v", "2");
        emit(&j, T_RUN_START, a);                                     /* not signable -> exit 4, nothing written */
#ifdef EXP4060_TIER2
        if (kgen_now) {   /* 7.10: only after this run_start is durable, rename .new -> seed, fsync keys/ */
            if (dur_rename("keys/board_ml.seed.new", "keys/board_ml.seed") || dur_fsync_dir("keys")) die(3);
            kgen_now = 0;
        }
#endif
    }
    if (rec) line_outcome(open_seq, "interrupted", Z32, t0, up0);    /* 7.3 step 2 */
    line_check("op", "", mhash, mlv, omseq, oreason, t0, up0);       /* 7.3 step 3; the fold updates H, Hb, cnt */

    /* ---- 7.4 per action line ---- */
    const uint8_t *opm = mhash;                                       /* refusal mandate member: CHOICES.md B4 */
    if (ap == 1) {
        uint64_t nl = 0;
        if (asz <= MAX_LIST_BYTES) {
            for (size_t i = 0; i < alen; i++) if (abuf[i] == '\n') nl++;
            if (alen && abuf[alen - 1] != '\n') nl++;                 /* a final segment without LF counts */
        }
        if (asz > MAX_LIST_BYTES || nl > max_lines) {                 /* 5.1: one list_too_long refusal, ln 0 */
            uint64_t t, up; read_clock(&t, &up);
            char ah[65]; hexenc(act, 32, ah);
            line_refusal("-", ah, 0, opm, "list_too_long", t, up);
        } else {
            int space_known = 0, space_ok = 1;
            size_t pos = 0; uint64_t ln = 0;
            while (pos < alen) {
                size_t e = pos;
                while (e < alen && abuf[e] != '\n') e++;
                size_t len = (e < alen) ? e - pos + 1 : e - pos;      /* incl. its LF if any */
                const char *s = (const char *)abuf + pos;
                ln++;
                uint64_t t, up; read_clock(&t, &up);                  /* 7.4 step 1: one read, written and compared */
                char name[33], arg[65];
                if (!well_formed(s, len, name, arg)) {                /* A1 sentinel (5.3) */
                    uint8_t h[32]; char hx[65];
                    sha256(s, (e < alen) ? len - 1 : len, h); hexenc(h, 32, hx);
                    line_refusal("-", hx, ln, opm, "bad_line", t, up);
                    pos = e + 1; continue;
                }
                const char *why = NULL;
                int known = !strcmp(name, "hash_file") || !strcmp(name, "write_file") ||
                            !strcmp(name, "sdr_request") || !strcmp(name, "known_answer");
                if (!known) why = "unknown_action";                                         /* A2 */
                else if (!accepted) why = "mandate_refused";                                /* A3 */
                else if (!mandate_lists(&m, name, strlen(name))) why = "not_listed";        /* A4 */
                else if (!strcmp(name, "known_answer") && !(E & F_KAT)) why = "feature_off";/* A5 */
                else if (t < m.not_before) why = "not_yet_valid";                           /* A6 */
                else if (t > m.not_after) why = "expired";                                  /* A7 */
                else if (!arg_ok(name, arg, &m)) why = "out_of_bounds";                     /* A8 */
                else if (cur.cnt >= m.max_actions) why = "limit";                           /* A9 */
                else {                                                                      /* A10, once per run (3.3) */
                    if (!space_known) {
                        struct statvfs v;
                        uint64_t F = 0;
                        if (statvfs("toGround", &v) == 0) F = (uint64_t)v.f_bavail * (uint64_t)v.f_frsize;  /* 64-bit */
                        space_ok = F >= min_free;
                        space_known = 1;
                    }
                    if (!space_ok) why = "no_space";
                }
                if (why) { line_refusal(name, arg, ln, opm, why, t, up); pos = e + 1; continue; }
                /* allowed (7.4 steps 3-5): intent durable before the side effect; outcome after */
                {
                    enum lalg a = line_alg(T_INTENT);
                    struct common c; common_for(&c, a, t, up);
                    struct jb j; jb_begin(&j);
                    jb_str(&j, "action", name); jb_str(&j, "alg", c.alg); jb_str(&j, "arg", arg);
                    jb_int(&j, "cnt", cur.cnt + 1); jb_int(&j, "ln", ln); jb_hex(&j, "mandate", cur.Hb);
                    jb_int(&j, "patt", c.patt); jb_hex(&j, "prev", c.prev); jb_int(&j, "seq", c.seq);
                    jb_int(&j, "t", c.t); jb_str(&j, "type", "intent"); jb_int(&j, "up", c.up); jb_raw(&j, "v", "2");
                    emit(&j, T_INTENT, a);                       /* fold: cnt := cnt + 1, open := seq */
                }
                uint64_t iseq = cur.open;
                uint8_t res[32] = {0}; int done = 0;
                if (!strcmp(name, "hash_file")) done = do_hash_file(arg, res);
                else if (!strcmp(name, "write_file")) done = do_write_file(arg, iseq, res);
                else if (!strcmp(name, "sdr_request")) done = 0;                 /* v2 stub: no device (5.6) */
#ifdef EXP4060_TIER2
                else if (!strcmp(name, "known_answer")) {                         /* 7.11 */
                    static const uint8_t KS[32] = {0x56,0xda,0x20,0x57,0xc0,0xf9,0x8e,0x06,0xd4,0xcc,0x06,0x91,0x2f,0x8d,0xd4,0xab,
                                                   0x2e,0x37,0x81,0x33,0x1c,0xcf,0x0f,0x37,0xb8,0x09,0x90,0x8f,0x8b,0x06,0x67,0x77};
                    uint8_t kseed[32], kpk[PQ65_PK_BYTES], kid[32], P[128], sbk[160], sig[PQ65_SIG_BYTES], z[32] = {0};
                    sha256("exp4060/v2/known-answer-seed", 28, kseed);           /* derived from its label */
                    done = !memcmp(kseed, KS, 32) && !pq65_pk_from_seed(kseed, kpk);
                    sha256(kpk, PQ65_PK_BYTES, kid);
                    size_t pl = cose_prefix(P, sizeof P, R_KAT, ALG_ML, kid);
                    EVP_MD_CTX *hc = EVP_MD_CTX_new(); EVP_DigestInit_ex(hc, EVP_sha256(), NULL);
                    unsigned N = (unsigned)atoi(arg);
                    for (unsigned i = 1; done && i <= N; i++) {
                        char kb[48]; int kl = snprintf(kb, sizeof kb, "{\"i\":%u,\"kat\":\"exp4060\",\"v\":2}", i);
                        size_t sl = signed_bytes(sbk, sizeof sbk, P, pl, kb, (size_t)kl); unsigned att;
                        if (pq65_sign_rnd(kseed, sbk, sl, z, sig, &att) || pq65_verify(sbk, sl, sig, PQ65_SIG_BYTES, kpk) != 1) done = 0;
                        else EVP_DigestUpdate(hc, sig, PQ65_SIG_BYTES);
                    }
                    unsigned int l; EVP_DigestFinal_ex(hc, res, &l); EVP_MD_CTX_free(hc);
                }
#endif
                uint64_t t2, up2; read_clock(&t2, &up2);                         /* outcome reads once more */
                line_outcome(iseq, done ? "done" : "failed", res, t2, up2);
                pos = e + 1;
            }
        }
    }
#ifdef EXP4060_TIER2
    /* 7.9: negative-test bundles (NTEST) -- each one check line, role test, read-only */
    if ((E & F_NTEST) && tp == 1) {
        /* index grammar ^[0-9]{3} [a-z0-9-]{1,24}\n$ per line, at most 64, numbers 001-064 strictly increasing */
        int okidx = tsz <= sizeof tbuf - 2 && tlen > 0 && tbuf[tlen - 1] == '\n';
        int last = 0, cnt = 0; size_t p = 0;
        while (okidx && p < tlen) {
            size_t e = p; while (e < tlen && tbuf[e] != '\n') e++;
            size_t L = e - p; int num = 0;
            if (L < 5 || L > 28 || tbuf[p + 3] != ' ') { okidx = 0; break; }
            for (int k = 0; k < 3; k++) { if (tbuf[p + k] < '0' || tbuf[p + k] > '9') okidx = 0; num = num * 10 + tbuf[p + k] - '0'; }
            for (size_t k = p + 4; k < e; k++) if (!((tbuf[k] >= 'a' && tbuf[k] <= 'z') || (tbuf[k] >= '0' && tbuf[k] <= '9') || tbuf[k] == '-')) okidx = 0;
            if (num < 1 || num > 64 || num <= last || ++cnt > (int)MAX_TESTS) okidx = 0;
            last = num; p = e + 1;
        }
        for (p = 0; okidx && p < tlen;) {
            size_t e = p; while (e < tlen && tbuf[e] != '\n') e++;
            char path[24], label[25]; memcpy(path, "tests/", 6); memcpy(path + 6, tbuf + p, 3); memcpy(path + 9, ".mb", 4);
            memcpy(label, tbuf + p + 4, e - p - 4); label[e - p - 4] = 0;
            static uint8_t tb[MAX_BUNDLE + 2]; size_t tl = 0; uint64_t ts = 0; uint8_t th[32] = {0};
            int r = read_ctl(path, tb, MAX_BUNDLE, &tl, &ts, th);
            uint64_t t, up; read_clock(&t, &up);
            /* 4.5: same steps, read-only; C10/C11 against the current H and Hb. C7 keeps the key presence and
             * chain start of the op check (before a key birth of this run), as ground2.py does (CHOICES.md B12) */
            struct mcheck_ctx tc = cx; tc.role_test = 1; tc.t = t; tc.H = cur.H; memcpy(tc.Hb, cur.Hb, 32);
            struct mandate tm; char tmlv[3]; uint64_t tms;
            /* D27: absent or unreadable test bundle -> no_mandate, mandate Z64, mlv --, mseq 0 */
            int tr = mandate_check(r == 1 ? tb : NULL, tl > MAX_BUNDLE ? MAX_BUNDLE + 1 : tl, &tc, &tm, tmlv, &tms);
            if (r != 1) memset(th, 0, 32);
            /* R7B-01, 7.9, 7.6: the child could not be set up for a test bundle -> fault verifier, exit 4, no run_end */
            if (tr == CR_SETUP_FAIL) write_fault("verifier", Z32);
            line_check("test", label, th, tmlv, tms, tr, t, up);
            p = e + 1;
        }
    }
#endif
    {   /* run_end: n = lines of this run before it (7.4) */
        uint64_t t, up; read_clock(&t, &up);
        enum lalg a = line_alg(T_RUN_END);
        struct common c; common_for(&c, a, t, up);
        struct jb j; jb_begin(&j);
        jb_str(&j, "alg", c.alg); jb_int(&j, "n", run_lines); jb_int(&j, "patt", c.patt); jb_hex(&j, "prev", c.prev);
        jb_int(&j, "seq", c.seq); jb_int(&j, "t", c.t); jb_str(&j, "type", "run_end"); jb_int(&j, "up", c.up);
        jb_raw(&j, "v", "2");
        emit(&j, T_RUN_END, a);
    }
    die(0);
    return 0;
}
