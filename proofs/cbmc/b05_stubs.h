/* b05_stubs.h -- contract stubs of the modular proofs. Include it AFTER receipt2.c and mandate2.c: the stubs name the
 * program's own option lists and grammar tables. Bet B05, 06.12.2026.
 *
 * A stub stands for a function whose contract has its own proof. goto-instrument --replace-calls puts the stub at the
 * call sites; the emitter source is not edited. Every stub
 *   ASSERTS the precondition under which the callee's contract was proved (a caller that breaks it fails), then
 *   returns ANY result the contract allows: the predicates of b05_contracts.h / b05_modular.h, ASSUMED -- the same C
 *   functions that the callee's own harness ASSERTS on the real code. Where a harness says so (B05_BYTES_FOR), a stub
 *   assumes only part of them: fewer assumptions mean more behaviours, so the caller's proof stays sound. */
#ifndef B05_STUBS_H
#define B05_STUBS_H
#include "b05_modular.h"

/* the table of config_use() (emitter2.c line 454, local to that function): declared before the value stub, whose
 * B05_BYTES_FOR(f) may name it (-DTABLE=G_CFG -DFIELD=j) */
static const struct gfield G_CFG[] = {{"max_lines", V_INT, 0}, {"min_free", V_INT, 0}, {"v", V_LIT2, 0}};   /* emitter2.c line 454 */

static int b05_opts_known(const char *const *o) {
    return o == O_ALG || o == O_RSR || o == O_DEC || o == O_CHR || o == O_ROLE || o == O_OUT || o == O_RFR ||
           o == O_KIND || o == O_T0 || o == O_T1 || o == O_T2 || o == O_T3 || o == O_T4 || o == O_T5 || o == O_T6 ||
           o == O_FRSRC || o == O_SIGS;
}

/* ---- value(): rows value-*-inv (gram_value_inv_harness.c) */
int b05_value_stub(const char *s, size_t n, size_t *p, const struct gfield *f, struct gspan *sp) {
    __CPROVER_assert(n <= MAX_RLINE, "stub value: precondition n <= MAX_RLINE");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(s, n), "stub value: precondition s[0..n) readable");
    __CPROVER_assert(*p <= n, "stub value: precondition *p <= n (findings F-1)");
    __CPROVER_assert(f->kind <= V_EXPLIT, "stub value: a kind of enum vkind");
    __CPROVER_assert(f->kind != V_ENUM || b05_opts_known(f->opts), "stub value: the option list is one of the program's");
    size_t p0 = *p;
    if (nondet_int() == 0) {                                     /* failure: *p unchanged, the span may change */
        sp->off = nondet_size_t(); sp->len = nondet_size_t();
        return 0;
    }
    size_t p1 = b05_nd16();                                      /* success: every position is below 2^16 */
    sp->off = b05_nd16(); sp->len = b05_nd16();
    __CPROVER_assume(b05_value_arith(n, p0, p1, f->kind, sp));
    if (B05_BYTES_FOR(f)) __CPROVER_assume(b05_value_quotes(s, p0, p1, f->kind) && b05_value_bytes(s, f, sp));
    *p = p1;
    return 1;
}

/* ---- gram_match(): rows gram_match-* (gram_match_harness.c), one per table */
static int b05_table_known(const struct gfield *f, int nf) {
    return (f == G_RS && nf == 26) || (f == G_CK && nf == 15) || (f == G_IN && nf == 13) || (f == G_OU && nf == 11) ||
           (f == G_RF && nf == 13) || (f == G_RE && nf == 9) || (f == G_FA && nf == 10) || (f == G_M && nf == 19);
}
int b05_gram_match_stub(const char *s, size_t n, const struct gfield *f, int nf, struct gspan *sp) {
    __CPROVER_assert(n <= MAX_RLINE, "stub gram_match: precondition n <= MAX_RLINE");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(s, n), "stub gram_match: precondition s[0..n) readable");
    __CPROVER_assert(b05_table_known(f, nf), "stub gram_match: a table with its own proof");
    __CPROVER_assert(__CPROVER_w_ok(sp, (size_t)nf * sizeof *sp), "stub gram_match: room for nf spans");
#ifdef B05_GM_SUCCEED_ONLY
    /* case split of a caller that tries several tables in turn (receipt_parse): this run covers "the first table that
     * matches is B05_GM_SUCCEED_ONLY" (0: no table matches); the runs for every table together cover every outcome */
    if (f != B05_GM_SUCCEED_ONLY) { for (int i = 0; i < nf; i++) { sp[i].off = nondet_size_t(); sp[i].len = nondet_size_t(); } return 0; }
#else
    if (nondet_int() == 0) { for (int i = 0; i < nf; i++) { sp[i].off = nondet_size_t(); sp[i].len = nondet_size_t(); } return 0; }
#endif
    for (int i = 0; i < nf; i++) { sp[i].off = b05_nd16(); sp[i].len = b05_nd16(); }
    __CPROVER_assume(b05_gram_chain(n, f, nf, sp));
    for (int i = 0; i < nf; i++)
        if (B05_BYTES_FOR(&f[i])) __CPROVER_assume(b05_value_bytes(s, &f[i], &sp[i]));
    return 1;
}

#endif
