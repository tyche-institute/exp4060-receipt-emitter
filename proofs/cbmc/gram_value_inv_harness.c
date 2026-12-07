/* gram_value_inv_harness.c -- P-R5: the CONTRACT of value() of receipt2.c, one run per value kind (-DKIND=V_...; for
 * V_ENUM one run per option list, -DOPTS=O_...), at the full size of config2.h (any buffer of exactly n <= MAX_RLINE
 * bytes). The loop of quoted() is not unwound: it is replaced by its invariant (inv/quoted.json), so the run does not
 * depend on the length of the value; the short loops (V_INT, the options of V_ENUM, the 16 members of V_ACTIONS) are
 * unwound.
 *   precondition: *p <= n -- what the only caller, gram_match, guarantees (findings F-1);
 *   success:      layout of the kind (b05_value_layout); the byte at the witness offset b05_wit_k, if inside the span,
 *                 is in the class of the kind (b05_value_char); every byte of a short value (b05_value_short_ok); for
 *                 V_ENUM the span is one of the options;
 *                 for V_ACTIONS the whole array is well formed (b05_actions_wellformed, a walk over the span);
 *   failure:      *p does not change (the span may).
 * The stub b05_value_stub (b05_stubs.h) assumes exactly b05_value_post, the conjunction asserted last.
 * -DB05_NARROW: the witness, n and *p are 16-bit choices (all are <= MAX_RLINE < 2^16 anyway, so nothing is lost) and
 * only b05_value_post is asserted on success (the separate assertions repeat its parts for readable messages; for
 * V_ACTIONS each repetition is another walk over the array). */
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"

#ifndef KIND
#error "give -DKIND=V_..."
#endif
#ifndef OPTS
#define OPTS 0
#endif

void harness(void) {
#ifdef B05_NARROW
    b05_wit_k = b05_nd16();
    size_t n = b05_nd16(), p0 = b05_nd16(), p = p0;
#else
    b05_wit_k = nondet_size_t();
    size_t n = nondet_size_t(), p0 = nondet_size_t(), p = p0;
#endif
    __CPROVER_assume(b05_wit_k <= MAX_RLINE);
    __CPROVER_assume(n <= MAX_RLINE);
    char *s = (char *)fresh(n);
    __CPROVER_assume(p0 <= n);
    struct gfield f;
    f.key = "k"; f.kind = KIND; f.opts = OPTS;
    struct gspan sp;
    sp.off = nondet_size_t(); sp.len = nondet_size_t();

    int ok = value(s, n, &p, &f, &sp);

    __CPROVER_assert(ok == 0 || ok == 1, "P-R5 value returns 0 or 1");
    if (ok) {
#ifndef B05_NARROW
        __CPROVER_assert(b05_value_layout(s, n, p0, p, f.kind, &sp), "P-R5 value: layout of the kind");
        if (b05_wit_k < sp.len)
            __CPROVER_assert(b05_value_char(s, f.kind, &sp, b05_wit_k), "P-R5 value: every byte of the span is in the class of the kind");
        __CPROVER_assert(b05_value_short_ok(s, f.kind, &sp), "P-R5 value: every byte of a short value (INT, LIT2, B01, PQD)");
        if (f.kind == V_ENUM) __CPROVER_assert(b05_enum_is_option(s, &sp, f.opts), "P-R5 value: the span is one of the options");
        if (f.kind == V_ACTIONS) __CPROVER_assert(b05_actions_wellformed(s, sp.off, sp.len), "P-R5 value: the actions array is well formed");
#endif
        __CPROVER_assert(b05_value_post(s, n, p0, p, &f, &sp), "P-R5 value: the whole contract that the stub assumes (b05_value_post)");
        B05_REACHED("value accepted");
    } else {
        __CPROVER_assert(p == p0, "P-R5 value does not move *p on failure");
    }
    B05_REACHED("end");
}
