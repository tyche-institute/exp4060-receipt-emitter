/* int_harness_full.c -- P-R4 at full size: int_value() of receipt2.c on a span of 1..16 digits at ANY offset of a
 * buffer of any n <= MAX_RLINE bytes (the committed int_harness.c covers buffers of <= 40 bytes behind gram_match).
 * This is exactly the precondition that b05_int_value_stub of receipt_parse_harness.c asserts.
 *   no overflow: x*10 + digit never wraps (the unsigned overflow check is on); reads only s[off .. off+len);
 *   result: *v <= 9999999999999999; returns 0 iff *v <= 2^53 - 1, else -1.
 * n and the span members are 16-bit choices (off + len <= n <= MAX_RLINE < 2^16 anyway). */
#include "b05_modular.h"
#include "receipt2.c"

void harness(void) {
    size_t n = b05_nd16();
    __CPROVER_assume(n <= MAX_RLINE);
    char *s = (char *)fresh(n);
    struct gspan sp;
    sp.off = b05_nd16(); sp.len = b05_nd16();
    __CPROVER_assume(sp.len >= 1 && sp.len <= 16 && sp.off + sp.len <= n);
    for (size_t k = 0; k < 16; k++)
        if (k < sp.len) __CPROVER_assume(spec_digit(s[sp.off + k]));
    uint64_t v = nondet_u64();

    int r = int_value(s, &sp, &v);

    __CPROVER_assert(v <= 9999999999999999ull, "P-R4 int_value is at most 16 nines");
    __CPROVER_assert(r == 0 || r == -1, "P-R4 int_value returns 0 or -1");
    __CPROVER_assert((r == 0) == (v <= INT_MAX53), "P-R4 int_value refuses exactly the values above 2^53-1");
    if (r == 0) B05_REACHED("value accepted"); else B05_REACHED("value refused");
    B05_REACHED("end");
}
