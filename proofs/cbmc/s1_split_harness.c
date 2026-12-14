/* s1_split_harness.c -- S-1, proof AS: actions_split() of receipt2.c (S-1) against its contract
 * (s1_contracts.h: b05_as_arith, b05_as_bytes), on any buffer of exactly n <= MAX_RLINE bytes and any start *p
 * (16-bit choices; every position here is below MAX_RLINE < 2^16). quoted() is replaced by its contract stub below:
 * row "quoted" of modular.tsv proves that contract for any of the 5 classes, any lo, hi, start and n <= MAX_RLINE.
 * The loop over at most 16 names is unwound (17).
 *   memory: reads only s[0..n), writes only names[0..16) and *p;
 *   success: the contract above (arithmetic, brackets, quotes, commas, the class of every byte, by witness);
 *   failure: -1 and *p unchanged.
 * Bet B05, 08.12.2026. */
#include "b05_modular.h"
#include "receipt2.c"
#include "s1_contracts.h"

/* an absolute position: the array-relative witness p0 + b05_wit_k (set by the harness) */
size_t b05_wit_abs;

static int b05_cls_spec(int (*cls)(unsigned char), char c) {
    return cls == cls_name ? spec_name(c) : cls == cls_arg ? spec_arg(c) : cls == cls_label ? spec_label(c) :
           cls == cls_hex ? spec_hex(c) : spec_mlv(c);
}

/* ---- quoted(): what row "quoted" proves (gram_quoted_inv_harness.c). On failure nothing changes; on success the
 * value is "...": the quotes at p0 and p0 + len + 1, lo <= len <= hi, *p = p0 + len + 2 <= n, the span between the
 * quotes, and the byte at every offset of the span in the class. The row proves the class at an arbitrary offset, so
 * the stub may assume it at any offsets: here at the name-relative witness b05_wit_k and at the absolute position
 * b05_wit_abs (if inside the span). */
int b05_quoted_stub(const char *s, size_t n, size_t *p, int (*cls)(unsigned char), size_t lo, size_t hi,
                    struct gspan *sp) {
    __CPROVER_assert(n <= MAX_RLINE, "stub quoted: precondition n <= MAX_RLINE");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(s, n), "stub quoted: precondition s[0..n) readable");
    __CPROVER_assert(cls == cls_name || cls == cls_arg || cls == cls_label || cls == cls_hex || cls == cls_mlv,
                     "stub quoted: precondition one of the 5 classes");
    size_t p0 = *p;
    if (nondet_int()) return 0;
    size_t len = b05_nd16();
    __CPROVER_assume(p0 < n && len >= lo && len <= hi && len + 2 <= n - p0);
    __CPROVER_assume(s[p0] == '"' && s[p0 + len + 1] == '"');
    if (b05_wit_k < len) __CPROVER_assume(b05_cls_spec(cls, s[p0 + 1 + b05_wit_k]));
    if (b05_wit_abs > p0 && b05_wit_abs <= p0 + len) __CPROVER_assume(b05_cls_spec(cls, s[b05_wit_abs]));
    sp->off = p0 + 1; sp->len = len; *p = p0 + len + 2;
    return 1;
}

void harness(void) {
    b05_wit_k = b05_nd16();
    __CPROVER_assume(b05_wit_k <= MAX_RLINE);
    b05_wit_field = nondet_int();
    size_t n = b05_nd16();
    __CPROVER_assume(n <= MAX_RLINE);
    char *s = (char *)fresh(n);
    size_t p0 = b05_nd16(), p = p0;
    b05_wit_abs = p0 + b05_wit_k;
    struct gspan *nm = (struct gspan *)fresh(16 * sizeof *nm);   /* exactly 16 spans, unconstrained */

    int r = actions_split(s, n, &p, nm);

    __CPROVER_assert(r >= -1 && r <= 16, "S-1 actions_split returns -1 or a count of at most 16 names");
    if (r >= 0) {
        __CPROVER_assert(b05_as_arith(n, p0, p, r, nm), "S-1 actions_split: the names follow each other inside [p0, p1), 1..32 bytes each");
        __CPROVER_assert(b05_as_bytes(s, p0, p, r, nm), "S-1 actions_split: brackets, quotes, commas, and every byte in its class");
        B05_REACHED("split accepted");
        if (r == 0) B05_REACHED("empty array");
        if (r == 16) B05_REACHED("16 names");
    } else {
        __CPROVER_assert(p == p0, "S-1 actions_split does not move *p on failure");
        B05_REACHED("split refused");
    }
    B05_REACHED("end");
}
