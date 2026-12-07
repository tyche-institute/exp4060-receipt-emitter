/* int_harness.c -- P-R4: int_value() of receipt2.c behind its grammar (V_INT), and p_int() of store2.c.
 * store2.c is included because p_int is static; receipt2.c is given to cbmc as a second file.
 *   int_value: a span accepted by the V_INT grammar has 1..16 digits, so x*10 + digit never wraps (the unsigned
 *              overflow check is on); result <= 9999999999999999; return 0 iff value <= 2^53 - 1.
 *   p_int:     memory on any buffer; on success 1..16 digits were consumed, no leading zero unless the value is "0",
 *              value <= 2^53 - 1; on failure neither *p nor *v changes. */
#include "b05_cbmc.h"
#include "store2.c"

static const struct gfield G1[] = {{"k", V_INT, 0}};

void harness(void) {
    {
        size_t n = nondet_size_t();
        __CPROVER_assume(n <= 40);
        char *s = (char *)fresh(n);
        struct gspan sp[1];
        if (gram_match(s, n, G1, 1, sp)) {
            __CPROVER_assert(sp[0].len >= 1 && sp[0].len <= 16, "P-R4 an accepted INT has 1..16 digits");
            __CPROVER_assert(sp[0].off == 5 && sp[0].off + sp[0].len + 1 == n, "P-R4 the INT span is the whole value");
            for (size_t i = 0; i < sp[0].len; i++)
                __CPROVER_assert(spec_digit(s[sp[0].off + i]), "P-R4 an accepted INT has digits only");
            __CPROVER_assert(sp[0].len == 1 || s[sp[0].off] != '0', "P-R4 no leading zero");
            uint64_t v = nondet_u64();
            int r = int_value(s, &sp[0], &v);
            __CPROVER_assert(v <= 9999999999999999ull, "P-R4 int_value is at most 16 nines");
            __CPROVER_assert(r == 0 || r == -1, "P-R4 int_value returns 0 or -1");
            __CPROVER_assert((r == 0) == (v <= INT_MAX53), "P-R4 int_value refuses exactly the values above 2^53-1");
            B05_REACHED("int_value");
        }
    }
    {
        size_t m = nondet_size_t();
        __CPROVER_assume(m <= 40);
        char *t = (char *)fresh(m);
        size_t p0 = nondet_size_t(), p = p0;
        uint64_t v0 = nondet_u64(), v = v0;
        int ok = p_int(t, m, &p, &v);
        __CPROVER_assert(ok == 0 || ok == 1, "P-R4 p_int returns 0 or 1");
        if (ok) {
            __CPROVER_assert(p0 < m && p > p0 && p - p0 <= 16 && p <= m, "P-R4 p_int consumed 1..16 chars inside the buffer");
            for (size_t i = p0; i < p; i++) __CPROVER_assert(spec_digit(t[i]), "P-R4 p_int consumed digits only");
            __CPROVER_assert(p - p0 == 1 || t[p0] != '0', "P-R4 p_int: no leading zero");
            __CPROVER_assert(v <= INT_MAX53, "P-R4 p_int value is at most 2^53-1");
            B05_REACHED("p_int");
        } else {
            __CPROVER_assert(p == p0 && v == v0, "P-R4 p_int changes nothing on failure");
        }
    }
    B05_REACHED("end");
}
