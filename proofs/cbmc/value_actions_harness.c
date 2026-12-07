/* value_actions_harness.c -- P-R5 for the last value kind, V_ACTIONS (the actions array of a mandate body): the
 * harness of gram_value_inv_harness.c (-DKIND=V_ACTIONS -DB05_NARROW: the whole contract b05_value_post, including the
 * walk b05_actions_wellformed), with quoted() replaced by its contract stub below. quoted() itself is proved by row
 * "quoted" (gram_quoted_inv_harness.c) for any of the 5 classes, any lo, hi, any start and any n <= MAX_RLINE.
 * Why a stub: with quoted() inlined 16 times under its loop invariant the formula has 23.3 million variables and does
 * not fit in 12 GB (findings S-1). Bet B05, 06.12.2026. */
#define KIND V_ACTIONS
#define B05_NARROW
#include "gram_value_inv_harness.c"

/* the class predicate of the specification (b05_contracts.h) for each class function of the program */
static int b05_cls_spec(int (*cls)(unsigned char), char c) {
    return cls == cls_name ? spec_name(c) : cls == cls_arg ? spec_arg(c) : cls == cls_label ? spec_label(c) :
           cls == cls_hex ? spec_hex(c) : spec_mlv(c);
}
enum { B05_QUOTED_STUB_HI = 32 };   /* the stub states the class byte by byte, up to this many bytes */

/* ---- quoted(): what row "quoted" proves. On failure nothing changes; on success the value is "...": the 2 quotes
 * at p0 and p0 + len + 1, lo <= len <= hi, *p = p0 + len + 2 <= n, the span between the quotes, and every byte of
 * the span in the class (proved at an arbitrary witness offset, i.e. for every offset; assumed here byte by byte). */
int b05_quoted_stub(const char *s, size_t n, size_t *p, int (*cls)(unsigned char), size_t lo, size_t hi,
                    struct gspan *sp) {
    __CPROVER_assert(n <= MAX_RLINE, "stub quoted: precondition n <= MAX_RLINE");
    __CPROVER_assert(cls == cls_name || cls == cls_arg || cls == cls_label || cls == cls_hex || cls == cls_mlv,
                     "stub quoted: precondition one of the 5 classes");
    __CPROVER_assert(hi <= B05_QUOTED_STUB_HI, "stub quoted: this stub states at most 32 class bytes (hi <= 32)");
    size_t p0 = *p;
    if (nondet_int()) return 0;
    size_t len = b05_nd16();
    __CPROVER_assume(p0 < n && len >= lo && len <= hi && len + 2 <= n - p0);
    __CPROVER_assume(s[p0] == '"');
    __CPROVER_assume(s[p0 + len + 1] == '"');
    for (size_t i = 0; i < B05_QUOTED_STUB_HI; i++)
        if (i < len) __CPROVER_assume(b05_cls_spec(cls, s[p0 + 1 + i]));
    sp->off = p0 + 1; sp->len = len; *p = p0 + len + 2;
    return 1;
}
