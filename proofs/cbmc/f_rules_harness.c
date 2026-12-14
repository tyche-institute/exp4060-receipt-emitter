/* f_rules_harness.c -- P-R6 (part): f_rules() of receipt2.c (the line-local rules F2-F6 of SPEC-v0.3 6.2) for grammar
 * -DFRT=t, on EVERY layout of that grammar (b05_gram_chain) over a body of any bytes, in an object of any size m with
 * blen <= m <= MAX_RLINE: exactly the precondition that b05_f_rules_stub of receipt_parse_harness.c asserts.
 *   memory: reads only body[0..blen) and sp[], writes only its own locals; no overflow;
 *   result: 0 or -1 (f_rules takes a const struct rline *, so it cannot change the parsed line).
 * strtoull (fnum) has no model in CBMC; the contract stub below checks what the program owes the library (the string
 * ends with a NUL inside its buffer) and returns any value, which covers the real one.
 * blen, m and the span members are 16-bit choices: the layout puts every span inside blen <= MAX_BODY bytes anyway. */
#ifndef FRT
#error "give -DFRT=0..6 (T_RUN_START .. T_FAULT)"
#endif
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"

/* libc contract for strtoull (no CBMC model): it may read nptr up to the first NUL, so the NUL must lie inside the
 * object; *endptr (if asked) points into that string; the value is unconstrained. */
unsigned long long strtoull(const char *nptr, char **endptr, int base) {
    (void)base;
    __CPROVER_assert(__CPROVER_r_ok(nptr, 1), "libc contract: strtoull gets a readable string");
    size_t room = __CPROVER_OBJECT_SIZE(nptr) - __CPROVER_POINTER_OFFSET(nptr), i = 0;
    while (i < room && nptr[i]) i++;
    __CPROVER_assert(i < room, "libc contract: strtoull's string ends with a NUL inside its buffer");
    if (endptr) { size_t e = nondet_size_t(); __CPROVER_assume(e <= i); *endptr = (char *)nptr + e; }
    return nondet_u64();
}

void harness(void) {
    size_t blen = b05_nd16(), m = b05_nd16();
    __CPROVER_assume(blen <= MAX_BODY && blen <= m && m <= MAX_RLINE);
    struct rline r;                                      /* every other member unconstrained */
    r.body = (const char *)fresh(m);
    r.blen = blen;
    struct gspan sp[32];
    for (int i = 0; i < 32; i++) { sp[i].off = b05_nd16(); sp[i].len = b05_nd16(); }
    __CPROVER_assume(b05_gram_chain(blen, GR[FRT].f, GR[FRT].n, sp));

    int rc = f_rules(&r, FRT, sp);

    __CPROVER_assert(rc == 0 || rc == -1, "P-R6 f_rules returns 0 or -1");
    if (rc == 0) B05_REACHED("rules hold");
#if FRT != 6
    else B05_REACHED("rules refused");            /* FRT 6 (fault) has no rule: f_rules returns 0 (default case) */
#endif
    B05_REACHED("end");
}
