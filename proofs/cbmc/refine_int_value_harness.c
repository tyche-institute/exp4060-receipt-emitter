/* refine_int_value_harness.c -- rows refine-int_value and, with -DB05_RF_S1, refine-int_value-s1: the 2 stubs of
 * int_value() (b05_int_value_stub of receipt_parse_harness.c, used by the rows of receipt_parse; b05_int_value_stub_s1
 * of s1_contracts.h, used by the rows of mandate_parse), each against int_value() of receipt2.c. Method and limits:
 * refine_common.c.
 * The state: a buffer s of any size below 2^16 (an object of its own), any span with 16-bit members (every position
 * in these proofs is below MAX_RLINE < 2^16), any *v.
 * The precondition of the stub speaks of the byte at the witness offset b05_wit_k. The callers leave that offset
 * arbitrary, so they owe a digit at every offset of the span: the precondition is assumed for b05_wit_k = 0 .. 15
 * (a span has at most 16 bytes).
 * The text of b05_int_value_stub_s1 forms the pointer s + sp->off before it asserts that the span is readable, and
 * CBMC checks that pointer arithmetic before the assertion. So with -DB05_RF_S1 the start of the span is given first:
 * sp->off <= the size of the object. The precondition itself says the same (the span is readable, 1 byte at least).
 * Choice of the replay: the value that int_value stored in *v. */
#include "b05_cbmc.h"
#include "refine_common.c"
#ifdef B05_RF_S1
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"
#include "s1_contracts.h"
#define B05_RF_STUB b05_int_value_stub_s1
#else
#define RPTYPE 0                               /* receipt_parse_harness.c wants one; the stub of int_value does not use it */
#define harness b05_rf_harness_of_receipt_parse /* the harness of that file is not run here */
#pragma push_macro("B05_REACHED")
#undef B05_REACHED
#define B05_REACHED(tag) ((void)0)              /* nor are its reachability points points of this row */
#include "receipt_parse_harness.c"
#pragma pop_macro("B05_REACHED")
#undef harness
#define B05_RF_STUB b05_int_value_stub
#endif

void harness(void) {
    B05_RF_START();
    size_t n = b05_nd16();
    char *s = (char *)fresh(n);
    struct gspan *sp = (struct gspan *)fresh(sizeof *sp);
    sp->off = b05_nd16(); sp->len = b05_nd16();
    uint64_t *v = (uint64_t *)fresh(sizeof *v);      /* int_value works here */
    uint64_t *v_s = (uint64_t *)fresh(sizeof *v_s);  /* the stub is replayed here */
    *v_s = *v;
#ifdef B05_RF_S1
    B05_RF_ASSUME(sp->off <= n);                     /* the pointer s + sp->off of the stub's text stays in the object */
#endif

    for (size_t k = 0; k < 16; k++) {
        b05_wit_k = k;
        B05_RF_BEGIN_PRE(); B05_RF_STUB(s, sp, v_s); B05_RF_END();
    }
    b05_wit_k = nondet_size_t();                     /* arbitrary again */
    *v_s = *v;
    struct gspan sp_before = *sp;
    size_t k_s = nondet_size_t();
    char s_before = k_s < n ? s[k_s] : 0;

    int r = int_value(s, sp, v);

    b05_rf_choice[0] = *v; b05_rf_given = 1;
    B05_RF_BEGIN_CHECK(); int rs = B05_RF_STUB(s, sp, v_s); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE int_value: the replayed stub returns what int_value returned");
    __CPROVER_assert(*v_s == *v, "REFINE int_value: the replayed stub leaves *v as int_value left it");
    __CPROVER_assert((k_s >= n || s[k_s] == s_before) && sp->off == sp_before.off && sp->len == sp_before.len,
                     "REFINE int_value: int_value changes neither the buffer nor the span");
    if (r == 0) B05_REACHED("refine int_value: accepted");
    if (r == -1) B05_REACHED("refine int_value: refused");
}
