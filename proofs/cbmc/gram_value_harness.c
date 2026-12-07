/* gram_value_harness.c -- P-R5 (2 of 4): value() of receipt2.c, one run per value kind (-DKIND=V_...), and for
 * V_ENUM one run per option list of the program (-DOPTS=O_...). receipt2.c and mandate2.c are included because
 * value and the option lists are static. Any buffer of exactly n <= MAX_RLINE bytes, any start *p.
 * For V_ACTIONS (-DKIND=V_ACTIONS -DACTIONS): the buffer has n <= B05_ACTIONS_CAP bytes and is the END of a heap
 * object, so any read at index >= n leaves the object; the bound is smaller because the full walk of the array
 * is checked (b05_actions_wellformed), and the array can only occur in a mandate body.
 *   success: the contract of b05_contracts.h (layout; character class at the witness index; for V_ENUM the span is
 *            one of the options; for V_ACTIONS the whole array is well formed);
 *   failure: *p does not change. */
#include "b05_contracts.h"
#include "receipt2.c"
#include "mandate2.c"

#ifndef KIND
#error "give -DKIND=V_..."
#endif
#ifndef OPTS
#define OPTS 0
#endif
enum { B05_ACTIONS_CAP = 600 };

void harness(void) {
    size_t n = nondet_size_t();
#ifdef ACTIONS
    __CPROVER_assume(n <= B05_ACTIONS_CAP);
    char *buf = (char *)fresh(B05_ACTIONS_CAP);
    char *s = buf + (B05_ACTIONS_CAP - n);
#else
    __CPROVER_assume(n <= MAX_RLINE);
    char *s = (char *)fresh(n);
#endif
    size_t p0 = nondet_size_t(), p = p0;
#ifdef CALLER_PRE
    /* -DCALLER_PRE: the invariant of the only caller, gram_match (receipt2.c lines 155-157), which calls value() with
     * *p <= n. Without it (the default) any start *p is allowed, and V_EXPLIT fails: q + 9 wraps when *p > SIZE_MAX - 9
     * (findings F-1). */
    __CPROVER_assume(p0 <= n);
#endif
    struct gfield f;
    f.key = "k"; f.kind = KIND; f.opts = OPTS;
    struct gspan sp;
    size_t k = nondet_size_t();                       /* witness */

    int ok = value(s, n, &p, &f, &sp);

    __CPROVER_assert(ok == 0 || ok == 1, "P-R5 value returns 0 or 1");
    if (ok) {
        __CPROVER_assert(b05_value_layout(s, n, p0, p, f.kind, &sp), "P-R5 value: layout of the kind");
        if (k < sp.len) __CPROVER_assert(b05_value_char(s, f.kind, &sp, k), "P-R5 value: every byte of the span is in the class of the kind");
        if (f.kind == V_ENUM) __CPROVER_assert(b05_enum_is_option(s, &sp, f.opts), "P-R5 value: the span is one of the options");
#ifdef ACTIONS
        __CPROVER_assert(b05_actions_wellformed(s, sp.off, sp.len), "P-R5 value: the actions array is well formed");
#endif
        B05_REACHED("value accepted");
    } else {
        __CPROVER_assert(p == p0, "P-R5 value does not move *p on failure");
    }
    B05_REACHED("end");
}
