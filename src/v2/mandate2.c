/* mandate2.c -- strict mandate v2 reader and check C1-C13 (lane I-board, 02.12.2026).
 * Section numbers: SPEC-v0.3.md revision 3. No JSON parser, no strstr/atoll (defect 4), no sscanf hex (defect 7):
 * the bundle and the body are matched as whole strings by hand-written matchers (S17), then decoded by tables.
 * The literals "exp":"exp4060" and "v":2 are part of the body grammar (defect 8). */
#include <string.h>
#include "config2.h"
#include "receipt2.h"
#include "mandate2.h"
#ifdef EXP4060_TIER2
#include "pq65.h"
#include "child_verify.h"
#endif
#ifdef EXP4060_TIER2
#ifdef EXP4060_TEST_HOOKS
/* TEST builds only (vectors b2-09, b2-24): EXP4060_TEST_CHILD selects a misbehaving child body that runs
 * through the real parent protocol of child_verify.c (pq65_child_run), after the real child steps of 7.8:
 *   hang  -> sleeps past the wall limit (verdict t)      crash -> raises SIGSEGV (verdict c, no core: 7.8, 7.12)
 *   two   -> writes "VV", exit 0 (verdict c)             nobyte -> exit 0 without a byte (verdict c)
 *   spin  -> busy loop until RLIMIT_CPU ends it with SIGKILL (verdict c)
 *   probe -> writes V only if the child is not dumpable, RLIMIT_CORE = {0,0}, RLIMIT_CPU soft = hard =
 *            CHILD_CPU_S and RLIMIT_AS unlimited (7.8 child steps), else I
 * EXP4060_TEST_CHILD_WALL_MS lowers the wall limit (test builds only; the flight value is CHILD_WALL_MS). */
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
static void tbody(int wfd, void *arg) {
    const char *k = (const char *)arg;
    if (!strcmp(k, "hang")) { for (;;) pause(); }
    if (!strcmp(k, "crash")) { raise(SIGSEGV); _exit(9); }
    if (!strcmp(k, "two")) { if (write(wfd, "VV", 2) != 2) _exit(3); _exit(0); }
    if (!strcmp(k, "nobyte")) _exit(0);
    if (!strcmp(k, "spin")) { volatile unsigned long x = 0; for (;;) x++; }
    if (!strcmp(k, "probe")) {
        struct rlimit c, u, a;
        int ok = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 && !getrlimit(RLIMIT_CORE, &c) && c.rlim_cur == 0 &&
                 c.rlim_max == 0 && !getrlimit(RLIMIT_CPU, &u) && u.rlim_cur == CHILD_CPU_S && u.rlim_max == CHILD_CPU_S &&
                 !getrlimit(RLIMIT_AS, &a) && a.rlim_cur == RLIM_INFINITY;
        if (write(wfd, ok ? "V" : "I", 1) != 1) _exit(3);
        _exit(ok ? 0 : 1);
    }
    _exit(3);
}
#endif
/* 7.8: every uplinked or file-read ML-DSA signature is verified in a child; returns the verdict character */
char ml_child_verify(const uint8_t *msg, size_t n, const uint8_t *sig, const uint8_t *pk) {
    unsigned wall = CHILD_WALL_MS;
#ifdef EXP4060_TEST_HOOKS
    const char *w = getenv("EXP4060_TEST_CHILD_WALL_MS"), *k = getenv("EXP4060_TEST_CHILD");
    if (w) wall = (unsigned)atoi(w);
    if (k && *k) { char v = pq65_child_run(tbody, (void *)k, CHILD_CPU_S, wall); return pq65_child_setup_failed() ? 'S' : v; }
#endif
    char v = pq65_verify_in_child_mlv(msg, n, sig, PQ65_SIG_BYTES, pk, CHILD_CPU_S, wall);
    return (v == 'c' && pq65_child_setup_failed()) ? 'S' : v;
}
#endif

const char *const CREASON_NAME[] = {"ok", "no_mandate", "malformed", "bad_mandate_form", "sig_set", "sig_policy",
                                    "wrong_role", "feat_unsupported", "bad_sig_ed", "verifier_crash", "bad_sig_ml",
                                    "stale_mandate", "mandate_conflict", "not_yet_valid", "expired"};

static const char *const O_FRSRC[] = {"none", "beacon", "log", NULL};
static const char *const O_SIGS[] = {"ed", "ml", "both", NULL};
/* 4.2: the 19 members in this order */
static const struct gfield G_M[] = {
    {"actions", V_ACTIONS, 0}, {"exp", V_EXPLIT, 0}, {"feat", V_INT, 0}, {"fr_id", V_INT, 0},
    {"fr_src", V_ENUM, O_FRSRC}, {"fr_val", V_H64, 0}, {"id", V_ID, 0}, {"max_actions", V_INT, 0},
    {"mseq", V_INT, 0}, {"not_after", V_INT, 0}, {"not_before", V_INT, 0}, {"pqd", V_PQD, 0},
    {"sdr_bw_max_hz", V_INT, 0}, {"sdr_dur_max_ms", V_INT, 0}, {"sdr_f_max_hz", V_INT, 0},
    {"sdr_f_min_hz", V_INT, 0}, {"sigs", V_ENUM, O_SIGS}, {"test", V_B01, 0}, {"v", V_LIT2, 0}};
#define NGM ((int)(sizeof G_M / sizeof *G_M))

static int is_hex(unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
static int is_b64u(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}
static int bytewise_less(const char *a, const char *b) {             /* strictly increasing bytewise (4.2 row 1) */
    size_t la = strlen(a), lb = strlen(b), l = la < lb ? la : lb;
    int c = memcmp(a, b, l);
    return c < 0 || (c == 0 && la < lb);
}

int mandate_parse(const uint8_t *data, size_t n, struct mandate *m) {
    memset(m, 0, sizeof *m);
    sha256(data, n, m->hash);
    /* C2 (4.1): size, CR, whole-string ^(BODY)\n(ED)\n(ML)\n$ ; nothing stripped */
    if (n > MAX_BUNDLE || memchr(data, '\r', n)) return CR_MALFORMED;
    const char *s = (const char *)data;
    size_t p = 0;
    while (p < n && p < 4097 && (unsigned char)s[p] >= 0x20 && (unsigned char)s[p] <= 0x7e) p++;
    if (p < 1 || p > 4096 || p >= n || s[p] != '\n') return CR_MALFORMED;
    m->body = s; m->blen = p; p++;
    size_t e0 = p;                                                     /* ED = - | [0-9a-f]{128} */
    while (p < n && s[p] != '\n') p++;
    if (p >= n) return CR_MALFORMED;
    size_t el = p - e0;
    if (el == 1 && s[e0] == '-') m->has_ed = 0;
    else if (el == 128) {
        for (size_t i = 0; i < 128; i++) if (!is_hex((unsigned char)s[e0 + i])) return CR_MALFORMED;
        m->has_ed = 1;
        if (hexdec(s + e0, 64, m->ed)) return CR_MALFORMED;            /* 4.3: decode after the match, by table */
    } else return CR_MALFORMED;
    p++;
    size_t m0 = p;                                                     /* ML = - | [A-Za-z0-9_-]{4412} */
    while (p < n && s[p] != '\n') p++;
    if (p >= n || p + 1 != n) return CR_MALFORMED;                     /* exactly one final LF, nothing after */
    size_t ml = p - m0;
    if (ml == 1 && s[m0] == '-') m->has_ml = 0;
    else if (ml == 4412) {
        for (size_t i = 0; i < 4412; i++) if (!is_b64u((unsigned char)s[m0 + i])) return CR_MALFORMED;
        m->has_ml = 1; m->ml = s + m0; m->mllen = ml;
    } else return CR_MALFORMED;

    /* C3 (4.2): body grammar, then the body constraints */
    struct gspan sp[NGM];
    if (!gram_match(m->body, m->blen, G_M, NGM, sp)) return CR_BAD_FORM;
    uint64_t *ints[] = {NULL, NULL, &m->feat, &m->fr_id, NULL, NULL, NULL, &m->max_actions, &m->mseq, &m->not_after,
                        &m->not_before, NULL, &m->sdr_bw, &m->sdr_dur, &m->sdr_fmax, &m->sdr_fmin, NULL, NULL, NULL};
    for (int i = 0; i < NGM; i++)
        if (ints[i] && int_value(m->body, &sp[i], ints[i])) return CR_BAD_FORM;   /* every INT <= 2^53-1 */
    m->pqd = (uint64_t)(m->body[sp[11].off] - '0');
    m->test = (uint64_t)(m->body[sp[17].off] - '0');
    m->sigs = sp[16].len == 2 ? (m->body[sp[16].off] == 'e' ? SIGS_ED : SIGS_ML) : SIGS_BOTH;
    /* actions: the names of the matched array, with the bounds that the grammar's own walk gives (S-1: actions_split,
     * the walk of value(V_ACTIONS)); require strictly increasing names */
    struct gspan an[16];
    size_t aq = sp[0].off;
    int na = actions_split(m->body, m->blen, &aq, an);
    if (na < 0) return CR_BAD_FORM;                                    /* cannot happen after gram_match */
    for (int i = 0; i < na; i++) {
        memcpy(m->act[i], m->body + an[i].off, an[i].len); m->act[i][an[i].len] = 0;
        if (i && !bytewise_less(m->act[i - 1], m->act[i])) return CR_BAD_FORM;
        m->nact = i + 1;
    }
    if (m->mseq < 1) return CR_BAD_FORM;
    if (m->not_before > m->not_after) return CR_BAD_FORM;
    int none = sp[4].len == 4;                                          /* fr_src none */
    if (none && (m->fr_id != 0 || memcmp(m->body + sp[5].off, "0000000000000000000000000000000000000000000000000000000000000000", 64)))
        return CR_BAD_FORM;
    if (!mandate_lists(m, "sdr_request", 11)) {
        if (m->sdr_bw || m->sdr_dur || m->sdr_fmax || m->sdr_fmin) return CR_BAD_FORM;
    } else if (!(m->sdr_bw > 0 && m->sdr_dur > 0 && m->sdr_fmin > 0 && m->sdr_fmin <= m->sdr_fmax)) return CR_BAD_FORM;
    return CR_OK;
}

int mandate_lists(const struct mandate *m, const char *name, size_t nl) {
    for (int i = 0; i < m->nact; i++) if (strlen(m->act[i]) == nl && !memcmp(m->act[i], name, nl)) return 1;
    return 0;
}

int mandate_check(const uint8_t *data, size_t n, const struct mcheck_ctx *c, struct mandate *m,
                  char mlv[3], uint64_t *mseq_out) {
    mlv[0] = '-'; mlv[1] = '-'; mlv[2] = 0;                             /* second character: annex C, always - */
    *mseq_out = 0;
    memset(m, 0, sizeof *m);
    if (!data) return CR_NO_MANDATE;                                     /* C1 */
    int r = mandate_parse(data, n, m);                                   /* C2, C3 */
    if (r != CR_OK) return r;
    *mseq_out = m->mseq;
    int want_ed = m->sigs != SIGS_ML, want_ml = m->sigs != SIGS_ED;
    if (m->has_ed != want_ed || m->has_ml != want_ml) return CR_SIG_SET;                     /* C4 */
    if (m->sigs == SIGS_ML || (m->sigs == SIGS_ED && (c->bld & F_REQ_ML))) return CR_SIG_POLICY;   /* C5 */
    if ((!c->role_test && m->test == 1) || (c->role_test && m->test == 0)) return CR_WRONG_ROLE;   /* C6 */
    if (m->feat > 63 || (m->feat & 3) == 3 || (m->feat & ~(uint64_t)c->bld) ||                     /* C7 */
        ((m->feat & 3) && !c->board_ml_present && !((m->feat & F_KGEN) && c->chain_start)))
        return CR_FEAT_UNSUPPORTED;
    /* C8: Ed25519 over the signed bytes of 6.4, role mandate, ground key; payload = BODY */
    uint8_t kid[32], P[128], sb[128 + 8 + 4096];
    sha256(c->ground_ed_pub, 32, kid);
    size_t pl = cose_prefix(P, sizeof P, R_MANDATE, ALG_ED, kid);
    size_t sl = pl ? signed_bytes(sb, sizeof sb, P, pl, m->body, m->blen) : 0;
    if (!sl || !ed_verify(c->ground_ed_pub, sb, sl, m->ed)) return CR_BAD_SIG_ED;
    /* C9: tier 2 verifies ML in the child (7.8); a tier-1 build does not verify ML (mlv -) */
#ifdef EXP4060_TIER2
    if (m->has_ml && (c->bld & 3)) {
        uint8_t mlsig[PQ65_SIG_BYTES], kid2[32], P2[128];
        static uint8_t sb2[128 + 8 + 4096];
        if (b64u_dec(m->ml, m->mllen, mlsig)) return CR_MALFORMED;      /* cannot happen after the 4.1 match */
        sha256(c->ground_ml_pub, PQ65_PK_BYTES, kid2);
        size_t pl2 = cose_prefix(P2, sizeof P2, R_MANDATE, ALG_ML, kid2);
        size_t sl2 = signed_bytes(sb2, sizeof sb2, P2, pl2, m->body, m->blen);
        char v = ml_child_verify(sb2, sl2, mlsig, c->ground_ml_pub);       /* 7.8 child; 4-way verdict */
        if (v == 'S') {                                                  /* R7B-01: child could not be set up */
            if (c->role_test) return CR_SETUP_FAIL;                      /* 7.9 -> fault verifier (7.6) */
            v = 'c';                                                     /* op check: verdict c (7.2 step 6, 7.6 b) */
        }
        mlv[0] = v;
        if (v == 'c' || v == 't') return CR_VERIFIER_CRASH;
        if (v == 'i') return CR_BAD_SIG_ML;
        if (v != 'v') { mlv[0] = 'c'; return CR_VERIFIER_CRASH; }
    }
#endif
    if (m->mseq < c->H) return CR_STALE;                                                      /* C10 */
    if (m->mseq == c->H && memcmp(m->hash, c->Hb, 32)) return CR_CONFLICT;                   /* C11 */
    if (c->t < m->not_before) return CR_NOT_YET_VALID;                                       /* C12 */
    if (c->t > m->not_after) return CR_EXPIRED;                                              /* C13 */
    return CR_OK;
}
