/* mandate2.h -- strict mandate v2 reader and the check C1-C13 (SPEC-v0.3.md 4.1-4.5).
 * Successor of lane K2's mandate_strict.c (v1): same idea (closed grammar, whole-string, table decoding),
 * rewritten for the 3-line bundle and the 19-member body of format 2. */
#ifndef MANDATE2_H
#define MANDATE2_H
#include <stddef.h>
#include <stdint.h>

enum creason {   /* 4.5, in check order; strings in CREASON_NAME */
    CR_OK, CR_NO_MANDATE, CR_MALFORMED, CR_BAD_FORM, CR_SIG_SET, CR_SIG_POLICY, CR_WRONG_ROLE, CR_FEAT_UNSUPPORTED,
    CR_BAD_SIG_ED, CR_VERIFIER_CRASH, CR_BAD_SIG_ML, CR_STALE, CR_CONFLICT, CR_NOT_YET_VALID, CR_EXPIRED,
    CR_SETUP_FAIL    /* internal, never written: role test, the verifier child could not be set up (7.9, 7.6; R7B-01) */
};
extern const char *const CREASON_NAME[];
enum sigs { SIGS_ED, SIGS_ML, SIGS_BOTH };

struct mandate {
    uint8_t hash[32];                 /* bundle hash: SHA-256 of every byte of the file (4.1) */
    const char *body; size_t blen;    /* BODY without its LF; points into the caller's buffer */
    int has_ed, has_ml;
    uint8_t ed[64];
    const char *ml; size_t mllen;     /* 4412 base64url characters when has_ml */
    int nact; char act[16][33];       /* actions, strictly increasing */
    uint64_t feat, fr_id, max_actions, mseq, not_after, not_before, pqd;
    uint64_t sdr_bw, sdr_dur, sdr_fmax, sdr_fmin, test;
    enum sigs sigs;
};

/* 4.1-4.2: parse; returns CR_OK, CR_MALFORMED (C2) or CR_BAD_FORM (C3). n > MAX_BUNDLE is C2. */
int mandate_parse(const uint8_t *data, size_t n, struct mandate *m);

struct mcheck_ctx {
    int role_test;                    /* 0 = op check, 1 = test check (C6) */
    uint64_t t;                       /* the check line's single clock value (C12, C13) */
    uint64_t H; uint8_t Hb[32];       /* serial high-water mark and its bundle hash (C10, C11) */
    unsigned bld;                     /* build mask (C5, C7, C9) */
    int board_ml_present;             /* C7 */
    int chain_start;                  /* C7: reason no_prior_state */
    const uint8_t *ground_ed_pub;     /* pinned trust anchor (3.1) */
    const uint8_t *ground_ml_pub;     /* tier 2 only, 1952 bytes */
};
/* 4.5: C1-C13 in order, stopping at the first failure. data == NULL means absent (C1).
 * mlv receives the 2 characters of the check line's mlv member (7.8, 6.2 F2). mseq_out = body mseq, or 0 when
 * C1-C3 failed (7.3). */
int mandate_check(const uint8_t *data, size_t n, const struct mcheck_ctx *c, struct mandate *m,
                  char mlv[3], uint64_t *mseq_out);
int mandate_lists(const struct mandate *m, const char *name, size_t nl);   /* name in actions (A4) */

#ifdef EXP4060_TIER2
/* 7.8: ML-DSA-65 verification in a child process (lane I-pq's child_verify.c); returns 'v', 'i', 't' or 'c', or 'S'
 * when the child could not be set up (pipe or fork failed; R7B-01): callers map 'S' to verdict c (op check, 7.2 step 6;
 * the last log line, 7.2 step 2) or to a fault of kind verifier (test bundle, 7.9).
 * msg = signed bytes (6.4), sig = 3309 bytes, pk = 1952 bytes. */
char ml_child_verify(const uint8_t *msg, size_t n, const uint8_t *sig, const uint8_t *pk);
#endif
#endif
