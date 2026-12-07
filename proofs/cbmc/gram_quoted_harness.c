/* gram_quoted_harness.c -- P-R5 (1 of 4): quoted() of receipt2.c, the matcher behind 7 of the 14 value kinds.
 * receipt2.c is included because quoted is static. Proved for EVERY use at once: any of the 5 character classes,
 * any lo, any hi <= 64 (the largest in the program), any buffer of exactly n <= MAX_RLINE bytes, any start *p
 * (also beyond n).
 *   memory: no byte at index >= n is read;
 *   success: s[p0] and s[p1-1] are the quotes, the span is the bytes between them, lo <= len <= hi, every byte of
 *            the span is in the class (witness index), p1 <= n;
 *   failure: neither *p nor the span changes. */
#include "b05_cbmc.h"
#include "receipt2.c"

void harness(void) {
    size_t n = nondet_size_t();
    __CPROVER_assume(n <= MAX_RLINE);
    char *s = (char *)fresh(n);
    size_t p0 = nondet_size_t(), p = p0;
    size_t lo = nondet_size_t(), hi = nondet_size_t();
    __CPROVER_assume(hi <= 64);
    int which = nondet_int();
    __CPROVER_assume(which >= 0 && which < 5);
    int (*cls)(unsigned char) = which == 0 ? cls_name : which == 1 ? cls_arg : which == 2 ? cls_label : which == 3 ? cls_hex : cls_mlv;
    struct gspan sp0, sp;
    sp0.off = nondet_size_t(); sp0.len = nondet_size_t(); sp = sp0;
    size_t k = nondet_size_t();                       /* witness */

    int ok = quoted(s, n, &p, cls, lo, hi, &sp);

    __CPROVER_assert(ok == 0 || ok == 1, "P-R5 quoted returns 0 or 1");
    if (ok) {
        __CPROVER_assert(p0 < n && p <= n && p == p0 + sp.len + 2, "P-R5 quoted: the value lies inside the buffer");
        __CPROVER_assert(sp.off == p0 + 1 && sp.len >= lo && sp.len <= hi, "P-R5 quoted: span between the quotes, lo <= len <= hi");
        __CPROVER_assert(s[p0] == '"' && s[p - 1] == '"', "P-R5 quoted: opening and closing quote");
        if (k < sp.len) {
            char c = s[sp.off + k];
            int in_class = which == 0 ? spec_name(c) : which == 1 ? spec_arg(c) : which == 2 ? spec_label(c) : which == 3 ? spec_hex(c) : spec_mlv(c);
            __CPROVER_assert(in_class, "P-R5 quoted: every byte of the span is in the class");
        }
        B05_REACHED("quoted accepted");
    } else {
        __CPROVER_assert(p == p0 && sp.off == sp0.off && sp.len == sp0.len, "P-R5 quoted changes nothing on failure");
    }
    B05_REACHED("end");
}
