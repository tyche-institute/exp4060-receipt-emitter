/* fold_harness.c -- P-S1 ... P-S5: ONE step of fold_line() of store2.c (the log fold of SPEC-v0.3 7.2 step 3,
 * repeated by the board at every start and by the ground verifier in 8.8), from ANY state that satisfies the
 * invariants, on ANY parsed line that satisfies what receipt_parse guarantees (that guarantee is proved
 * separately: P-R6, receipt_parse_harness.c). Being a 1-step proof from an arbitrary state, it holds for a log of
 * any length.
 * -DFROM_PARSE: the line is ANY rline that satisfies exactly what P-R6 proves of receipt_parse (b05_modular.h:
 *   b05_rline_fields, and b05_rline_hex_at for every offset -- P-R6 proves it for an arbitrary one); the default
 *   run assumes a stronger, simpler set (options for every type, a hex mandate for every type), which a real
 *   run_start or fault line does not have. FROM_PARSE closes the chain receipt_parse -> fold_line exactly.
 *   P-S1  next = seq + 1 and prev = the hash of the folded line; no wrap, because seq <= 2^53 - 1;
 *   P-S2  cnt <= SPENT before  ==>  cnt <= SPENT after;  H <= 2^53 - 1 before ==> after;
 *   P-S3  H never decreases, except on a run_start with reason no_prior_state (H = 0 by design);
 *   P-S4  an accepted op check with mseq > H sets H = mseq, Hb = the decoded mandate hash, cnt = 0;
 *         no other check changes H, Hb or cnt;
 *   P-S5  an open intent is closed only by an outcome whose iseq is that intent's seq; an intent opens with its seq;
 *         refusal, run_end and fault change nothing but next and prev. */
#include <string.h>
#include "b05_cbmc.h"
#include "config2.h"
#include "receipt2.h"
#include "store2.h"
#ifdef FROM_PARSE
#include "b05_modular.h"
#endif

static const char *const REASONS[] = {"no_prior_state", "resumed", "recovered", "state_lost", "log_lost", "state_mismatch"};
static const char *const ROLES[] = {"op", "test"};
static const char *const DECS[] = {"accept", "refuse"};

static void pick(char *dst, size_t cap, const char *const *opts, int nopts) {
    int k = nondet_int();
    __CPROVER_assume(k >= 0 && k < nopts);
    size_t l = strlen(opts[k]);
    __CPROVER_assert(l < cap, "harness: the option fits the field");
    memcpy(dst, opts[k], l + 1);
}

void harness(void) {
    struct bstate *s = (struct bstate *)fresh(sizeof *s);
    __CPROVER_assume(s->cnt <= SPENT && s->H <= INT_MAX53 && (s->has_open == 0 || s->has_open == 1));

    struct rline *r = (struct rline *)fresh(sizeof *r);
#ifdef FROM_PARSE
    __CPROVER_assume(b05_rline_fields(r));
    for (size_t k = 0; k < 64; k++) __CPROVER_assume(b05_rline_hex_at(r, k));
#else
    __CPROVER_assume(r->type >= 0 && r->type < T_NTYPES);
    __CPROVER_assume(r->seq <= INT_MAX53 && r->mseq <= INT_MAX53 && r->iseq <= INT_MAX53);
    pick(r->reason, sizeof r->reason, REASONS, 6);
    pick(r->role, sizeof r->role, ROLES, 2);
    pick(r->decision, sizeof r->decision, DECS, 2);
    for (int i = 0; i < 64; i++) __CPROVER_assume(spec_hex(r->mandate[i]));
    r->mandate[64] = 0;
#endif

    uint8_t *lh = (uint8_t *)fresh(32);
    struct bstate before = *s;
    uint8_t mh[32];
#ifdef FROM_PARSE
    if (b05_type_has_mandate(r->type))
#endif
    __CPROVER_assert(hexdec(r->mandate, 32, mh) == 0, "harness: the mandate member decodes");

    fold_line(s, r, lh);

    __CPROVER_assert(s->next == r->seq + 1, "P-S1 next = seq + 1");
    __CPROVER_assert(memcmp(s->prev, lh, 32) == 0, "P-S1 prev = hash of the folded line");
    __CPROVER_assert(s->cnt <= SPENT && s->H <= INT_MAX53, "P-S2 cnt and H stay at most 2^53-1");
    __CPROVER_assert(s->has_open == 0 || s->has_open == 1, "P-S2 has_open stays 0 or 1");
    int nps = r->type == T_RUN_START && strcmp(r->reason, "no_prior_state") == 0;
    if (!nps) __CPROVER_assert(s->H >= before.H, "P-S3 the high-water mark never decreases");
    else __CPROVER_assert(s->H == 0 && s->cnt == 0, "P-S3 a chain start resets H and cnt");
    if (r->type == T_CHECK) {
        if (!strcmp(r->role, "op") && !strcmp(r->decision, "accept") && r->mseq > before.H)
        {
            __CPROVER_assert(s->H == r->mseq && s->cnt == 0 && memcmp(s->Hb, mh, 32) == 0, "P-S4 an accepted newer op check takes over");
            B05_REACHED("newer op check takes over");
        }
        else
            __CPROVER_assert(s->H == before.H && s->cnt == before.cnt && memcmp(s->Hb, before.Hb, 32) == 0, "P-S4 any other check changes neither H, Hb nor cnt");
    }
    if (before.has_open == 1 && s->has_open == 0)
        __CPROVER_assert(r->type == T_OUTCOME && r->iseq == before.open, "P-S5 an open intent is closed only by its outcome");
    if (r->type == T_INTENT) {
        __CPROVER_assert(s->has_open == 1 && s->open == r->seq, "P-S5 an intent opens with its seq");
        __CPROVER_assert(s->cnt == before.cnt || s->cnt == before.cnt + 1, "P-S2 an intent adds at most 1 to cnt");
        __CPROVER_assert(s->H == before.H && memcmp(s->Hb, before.Hb, 32) == 0, "P-S3 an intent changes neither H nor Hb");
    }
    if (r->type == T_REFUSAL || r->type == T_RUN_END || r->type == T_FAULT || r->type == T_OUTCOME)
        __CPROVER_assert(s->H == before.H && s->cnt == before.cnt && memcmp(s->Hb, before.Hb, 32) == 0 &&
                         (r->type == T_OUTCOME || (s->has_open == before.has_open && s->open == before.open)),
                         "P-S5 refusal, run_end, fault and outcome change neither H, Hb nor cnt");
    B05_REACHED("end");
}
