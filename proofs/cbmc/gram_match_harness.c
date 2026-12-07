/* gram_match_harness.c -- P-R5: the CONTRACT of gram_match() of receipt2.c, one run per grammar table of the program
 * (-DTABLE=G_RS, G_CK, G_IN, G_OU, G_RF, G_RE, G_FA of receipt2.c; G_M of mandate2.c; G_CFG = the table of
 * config_use(), emitter2.c line 454, copied in b05_stubs.h because it is local to that function), on any buffer of
 * exactly n <= MAX_RLINE bytes. value() is replaced by its contract stub (b05_value_stub); the member loop is unwound
 * once per member. -DFIELD=j checks the per-member facts of member j only (one run per member keeps every formula
 * small; the runs for j = 0 .. NF-1 together give "every member"); n and the witness offset are 16-bit choices.
 *   success: the string is exactly { "k1":v1 , "k2":v2 , ... }: the spans follow each other with nothing before,
 *            between or after (b05_gram_chain, arithmetic only); for every member j: the braces, the comma, the
 *            quoted key, the colon and the value quotes are in place (b05_gram_struct), and the bytes of its value
 *            satisfy b05_value_bytes (witness byte, short values byte by byte, the option of an enumeration, the
 *            structure of an actions array). The members are checked one by one (a loop unrolled NF times), so the
 *            kind of each one is a constant and only its own facts are built.
 *   failure: nothing is promised (the spans may be partly written).
 * The stub b05_gram_match_stub assumes the chain and b05_value_bytes for every member. */
#ifdef FIELD
/* -DFIELD=j: this run checks member j only, and the value stub assumes the byte facts of member j only */
#define B05_BYTES_FOR(f) ((f) == &TABLE[FIELD])
#endif
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"
#include "b05_stubs.h"

#ifndef TABLE
#error "give -DTABLE=G_..."
#endif
#define NF ((int)(sizeof TABLE / sizeof *TABLE))

void harness(void) {
    b05_wit_k = b05_nd16();
    __CPROVER_assume(b05_wit_k <= MAX_RLINE);
    size_t n = b05_nd16();
    __CPROVER_assume(n <= MAX_RLINE);
    char *s = (char *)fresh(n);
    struct gspan *sp = (struct gspan *)fresh(NF * sizeof *sp);   /* exactly NF spans, unconstrained */

    int ok = gram_match(s, n, TABLE, NF, sp);

    __CPROVER_assert(ok == 0 || ok == 1, "P-R5 gram_match returns 0 or 1");
    if (ok) {
        __CPROVER_assert(b05_gram_chain(n, TABLE, NF, sp), "P-R5 gram_match: the members follow each other, nothing before, between or after");
#ifdef FIELD
        {   const int j = FIELD;
#else
        for (int j = 0; j < NF; j++) {           /* unrolled: the kind of every member is a constant */
#endif
            __CPROVER_assert(b05_gram_struct(s, n, TABLE, NF, sp, j), "P-R5 gram_match: braces, comma, key, colon and quotes around every member");
            __CPROVER_assert(b05_value_bytes(s, &TABLE[j], &sp[j]), "P-R5 gram_match: the bytes of every value (b05_value_bytes)");
        }
        B05_REACHED("gram_match accepted");
    }
    B05_REACHED("end");
}
