/* refine_mandate_helpers_harness.c -- rows refine-bytewise_less (-DPART=1) and refine-mandate_lists (-DPART=2): the stubs
 * b05_bytewise_less_stub and b05_mandate_lists_stub of s1_contracts.h (used by the rows of mandate_parse) against
 * bytewise_less() and mandate_lists() of mandate2.c. Method and limits: refine_common.c.
 * PART 1, the state: 2 strings a and b, each an object of any size below 2^16, or 1 pointer for both. The precondition
 *   of the stub then leaves at least 33 bytes each, byte 32 NUL. Choice of the replay: whether bytewise_less returned
 *   a value other than 0. The stub sets a ghost for the proof of mandate_parse (b05_bl_pair) when b05_m is set; b05_m is
 *   null here.
 * PART 2, the state: any mandate (an object of its own), a name in an object of any size below 2^16, any nl. The
 *   precondition of the stub then leaves 0 <= nact <= 16, byte 32 of every name NUL, nl = strlen(name) <= 32. Choice of
 *   the replay: whether mandate_lists returned a value other than 0.
 * Neither stub writes to its arguments, so each is replayed on the same objects. */
#ifndef PART
#error "give -DPART=1 (bytewise_less) or -DPART=2 (mandate_lists)"
#endif
#include "b05_cbmc.h"
#include "refine_common.c"
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"
#include "s1_contracts.h"

void harness(void) {
    B05_RF_START();
#if PART == 1
    size_t n_a = b05_nd16(), n_b = b05_nd16();
    char *a = (char *)fresh(n_a);
    char *b = nondet_int() ? a : (char *)fresh(n_b);
    if (b == a) n_b = n_a;

    B05_RF_BEGIN_PRE(); b05_bytewise_less_stub(a, b); B05_RF_END();
    size_t k_a = nondet_size_t(), k_b = nondet_size_t();
    char a_before = k_a < n_a ? a[k_a] : 0, b_before = k_b < n_b ? b[k_b] : 0;

    int r = bytewise_less(a, b);

    b05_rf_choice[0] = (r != 0); b05_rf_given = 1;
    B05_RF_BEGIN_CHECK(); int rs = b05_bytewise_less_stub(a, b); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE bytewise_less: the replayed stub returns what bytewise_less returned");
    __CPROVER_assert((k_a >= n_a || a[k_a] == a_before) && (k_b >= n_b || b[k_b] == b_before), "REFINE bytewise_less: bytewise_less changes neither string");
    if (r == 1) B05_REACHED("refine bytewise_less: less");
    if (r == 0) B05_REACHED("refine bytewise_less: not less");
#else
    struct mandate *m = (struct mandate *)fresh(sizeof *m);
    size_t n_name = b05_nd16(), nl = nondet_size_t();
    char *name = (char *)fresh(n_name);
    /* the text of the precondition calls strlen(name): CBMC checks that walk before the assertion, so the end of the
     * string is given first. The precondition itself says the same (nl <= 32, name[0..nl] readable, strlen(name) == nl). */
    B05_RF_ASSUME(nl <= 32 && nl < n_name && name[nl] == 0);

    B05_RF_BEGIN_PRE(); b05_mandate_lists_stub(m, name, nl); B05_RF_END();
    struct mandate *m_before = (struct mandate *)fresh(sizeof *m_before);
    *m_before = *m;
    size_t k_name = nondet_size_t();
    char name_before = k_name < n_name ? name[k_name] : 0;

    int r = mandate_lists(m, name, nl);

    b05_rf_choice[0] = (r != 0); b05_rf_given = 1;
    B05_RF_BEGIN_CHECK(); int rs = b05_mandate_lists_stub(m, name, nl); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE mandate_lists: the replayed stub returns what mandate_lists returned");
    B05_RF_SAME(m, m_before, sizeof *m, "REFINE mandate_lists: mandate_lists does not change the mandate");
    __CPROVER_assert(k_name >= n_name || name[k_name] == name_before, "REFINE mandate_lists: mandate_lists does not change the name");
    if (r == 1) B05_REACHED("refine mandate_lists: listed");
    if (r == 0) B05_REACHED("refine mandate_lists: not listed");
#endif
}
