/* refine_quoted_harness.c -- row refine-quoted: the stub of quoted() (b05_quoted_stub of s1_split_harness.c, used by
 * the rows of actions_split) against quoted() of receipt2.c, whose loop is replaced by its invariant, as in row quoted
 * (inv/quoted-2-witnesses.json: the invariant of that row, with both witness bytes of this stub). Method and limits:
 * refine_common.c. The unwind bound quoted:2 of the row: tools/mk-modular-tsv.py and docs/tool-notes/README.md, H-30.
 * The state: a buffer s of any size below 2^16 (an object of its own), any n, any start *p, any lo and hi, any span,
 * a class function that is one of the 5 of the program or null. The precondition of the stub then leaves n <=
 * MAX_RLINE inside the buffer and 1 of the 5 classes.
 * The stub assumes the class of the byte at the witness offset b05_wit_k of the span and at the absolute position
 * b05_wit_abs: both are arbitrary here (b05_wit_k <= MAX_RLINE, as in every harness), so the replay asserts the class
 * of every byte of the span.
 * Choices of the replay: whether quoted returned 0; the length of the span that it set. */
#include "b05_cbmc.h"
#include "refine_common.c"
#define harness b05_rf_harness_of_actions_split /* the harness of that file is not run here */
#pragma push_macro("B05_REACHED")
#undef B05_REACHED
#define B05_REACHED(tag) ((void)0)              /* nor are its reachability points points of this row */
#include "s1_split_harness.c"
#pragma pop_macro("B05_REACHED")
#undef harness

void harness(void) {
    B05_RF_START();
    b05_wit_k = nondet_size_t();
    B05_RF_ASSUME(b05_wit_k <= MAX_RLINE);
    b05_wit_abs = nondet_size_t();
    size_t n = nondet_size_t(), n_s = b05_nd16();
    char *s = (char *)fresh(n_s);
    size_t lo = nondet_size_t(), hi = nondet_size_t();
    int which = nondet_int();
    int (*cls)(unsigned char) = which == 0 ? cls_name : which == 1 ? cls_arg : which == 2 ? cls_label : which == 3 ? cls_hex :
                                which == 4 ? cls_mlv : (int (*)(unsigned char))0;
    size_t *p = (size_t *)fresh(sizeof *p), *p_s = (size_t *)fresh(sizeof *p_s);              /* real, replay */
    struct gspan *sp = (struct gspan *)fresh(sizeof *sp), *sp_s = (struct gspan *)fresh(sizeof *sp_s);
    *p_s = *p; *sp_s = *sp;

    B05_RF_BEGIN_PRE(); b05_quoted_stub(s, n, p_s, cls, lo, hi, sp_s); B05_RF_END();
    *p_s = *p; *sp_s = *sp;
    size_t k_s = nondet_size_t();
    char s_before = k_s < n_s ? s[k_s] : 0;

    int r = quoted(s, n, p, cls, lo, hi, sp);

    b05_rf_choice[0] = (r == 0); b05_rf_choice[1] = sp->len; b05_rf_given = 2;
    B05_RF_BEGIN_CHECK(); int rs = b05_quoted_stub(s, n, p_s, cls, lo, hi, sp_s); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE quoted: the replayed stub returns what quoted returned");
    __CPROVER_assert(*p_s == *p && sp_s->off == sp->off && sp_s->len == sp->len, "REFINE quoted: the replayed stub leaves *p and the span as quoted left them");
    __CPROVER_assert(k_s >= n_s || s[k_s] == s_before, "REFINE quoted: quoted does not change the buffer");
    if (r == 1) B05_REACHED("refine quoted: accepted");
    if (r == 0) B05_REACHED("refine quoted: refused");
}
