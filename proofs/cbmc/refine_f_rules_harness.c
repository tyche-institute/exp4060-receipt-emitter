/* refine_f_rules_harness.c -- rows refine-f_rules-t0 .. t6 (-DFRT=0..6): the stub of f_rules() (b05_f_rules_stub of
 * receipt_parse_harness.c, used by the rows of receipt_parse) against f_rules() of receipt2.c. Method and limits:
 * refine_common.c.
 * The state: the type t = FRT (the precondition of the stub asks for a receipt type, 0 .. 6: one row per type, as for
 * rows f_rules-t<k>, so the 7 rows together are every call that the stub accepts); a parsed line *r whose body points
 * to the start of an object of any size below 2^16; 32 spans with 16-bit members (a grammar has at most 26 members;
 * every position in these proofs is below MAX_RLINE < 2^16). The precondition of the stub then leaves blen <= MAX_BODY
 * inside the body object and a layout of grammar t. f_rules calls strtoull (through fnum); CBMC has no model of it, and
 * the contract model below is the one of f_rules_harness.c, word for word (that file cannot be included here: it
 * includes receipt2.c, as receipt_parse_harness.c does). So this row also checks, under the precondition of the stub
 * alone, what the program owes the library.
 * Choice of the replay: whether f_rules returned 0. The stub writes nothing, so it is replayed on the same objects. */
#ifndef FRT
#error "give -DFRT=0..6 (T_RUN_START .. T_FAULT)"
#endif
#include "b05_cbmc.h"
#include "refine_common.c"
#define RPTYPE 0                               /* receipt_parse_harness.c wants one; the stub of f_rules does not use it */
#define harness b05_rf_harness_of_receipt_parse /* the harness of that file is not run here */
#pragma push_macro("B05_REACHED")
#undef B05_REACHED
#define B05_REACHED(tag) ((void)0)              /* nor are its reachability points points of this row */
#include "receipt_parse_harness.c"
#pragma pop_macro("B05_REACHED")
#undef harness

/* libc contract for strtoull (no CBMC model): it may read nptr up to the first NUL, so the NUL must lie inside the
 * object; *endptr (if asked) points into that string; the value is unconstrained. */
unsigned long long strtoull(const char *nptr, char **endptr, int base) {
    (void)base;
    __CPROVER_assert(__CPROVER_r_ok(nptr, 1), "libc contract: strtoull gets a readable string");
    size_t room = __CPROVER_OBJECT_SIZE(nptr) - __CPROVER_POINTER_OFFSET(nptr), i = 0;
    while (i < room && nptr[i]) i++;
    __CPROVER_assert(i < room, "libc contract: strtoull's string ends with a NUL inside its buffer");
    if (endptr) { size_t e = nondet_size_t(); __CPROVER_assume(e <= i); *endptr = (char *)nptr + e; }
    return nondet_u64();
}

void harness(void) {
    B05_RF_START();
    int t = FRT;
    size_t n_body = b05_nd16();
    struct rline *r = (struct rline *)fresh(sizeof *r);
    r->body = (const char *)fresh(n_body);
    r->blen = b05_nd16();
    struct gspan *sp = (struct gspan *)fresh(32 * sizeof *sp);
    for (int i = 0; i < 32; i++) { sp[i].off = b05_nd16(); sp[i].len = b05_nd16(); }

    B05_RF_BEGIN_PRE(); b05_f_rules_stub(r, t, sp); B05_RF_END();
    struct rline *r_before = (struct rline *)fresh(sizeof *r_before);
    *r_before = *r;
    const char *body = r->body;
    size_t k_body = nondet_size_t(), k_sp = nondet_size_t() % 32;
    char body_before = k_body < n_body ? body[k_body] : 0;
    struct gspan sp_before = sp[k_sp];

    int rc = f_rules(r, t, sp);

    b05_rf_choice[0] = (rc == 0); b05_rf_given = 1;
    B05_RF_BEGIN_CHECK(); int rs = b05_f_rules_stub(r, t, sp); B05_RF_END();

    __CPROVER_assert(rs == rc, "REFINE f_rules: the replayed stub returns what f_rules returned");
    B05_RF_SAME(r, r_before, sizeof *r, "REFINE f_rules: f_rules does not change the parsed line");
    __CPROVER_assert((k_body >= n_body || body[k_body] == body_before) && sp[k_sp].off == sp_before.off && sp[k_sp].len == sp_before.len,
                     "REFINE f_rules: f_rules changes neither the body nor the spans");
    if (rc == 0) B05_REACHED("refine f_rules: rules hold");
#if FRT != 6
    if (rc == -1) B05_REACHED("refine f_rules: rules refused");   /* FRT 6 (fault) has no rule: f_rules returns 0 */
#endif
}
