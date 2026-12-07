/* cose_harness.c -- P-C1 ... P-C4: cose_prefix() and signed_bytes() of receipt2.c, the COSE Sig_structure bytes
 * that every receipt, checkpoint, mandate and known-answer signature covers (SPEC-v0.3 6.4).
 *   P-C1  memory for every role (4) x alg (2) x kid (2^256) x cap: the local prot[96] is never overrun and out[]
 *         is written only below cap (out has exactly cap bytes);
 *   P-C2  when cap is large enough the length is EXACTLY the value of the table below (97 ... 101);
 *   P-C3  cose_prefix returns 0 exactly when cap is smaller than that value;
 *   P-C4  signed_bytes(P, plen, body, blen) = plen + head(blen) + blen when that fits in cap, else 0; no size_t
 *         wrap for blen <= BLMAX; the bytes are P, then the CBOR bstr head of blen, then the body.
 * BLMAX = 70000 covers all 4 branches of the bstr head; the program's largest body is 4096 (a mandate body). */
#include "b05_cbmc.h"
#include "config2.h"
#include "receipt2.h"

enum { BLMAX = 70000 };
static const size_t WANT[4][2] = {{97, 98}, {100, 101}, {98, 99}, {100, 101}};   /* [role][alg], counted by hand */

void harness(void) {
    int role = nondet_int(), alg = nondet_int();
    __CPROVER_assume(role >= R_RECEIPT && role <= R_KAT);
    __CPROVER_assume(alg == ALG_ED || alg == ALG_ML);
    uint8_t *kid = (uint8_t *)fresh(32);
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= 128);                       /* every caller passes a 128-byte buffer */
    uint8_t *out = (uint8_t *)fresh(cap);

    size_t plen = cose_prefix(out, cap, (enum role)role, (enum alg)alg, kid);

    size_t want = WANT[role][alg];
    __CPROVER_assert(plen <= cap, "P-C1 the prefix fits in cap");
    __CPROVER_assert(plen == (cap >= want ? want : 0), "P-C2 P-C3 exact prefix length, or 0 when cap is too small");
    if (plen) {
        __CPROVER_assert(out[0] == 0x84 && out[1] == 0x6a && out[12] == 0x58 && out[plen - 1] == 0x40,
                         "P-C2 array(4), tstr(10), bstr head, empty external_aad");
        __CPROVER_assert(out[13] == plen - 15, "P-C2 the bstr head carries the protected header length");
        B05_REACHED("cose_prefix");

        size_t blen = nondet_size_t();
        __CPROVER_assume(blen <= BLMAX);
        char *body = (char *)fresh(blen);
        size_t ocap = nondet_size_t();
        __CPROVER_assume(ocap <= 101 + 5 + BLMAX);
        uint8_t *sb = (uint8_t *)fresh(ocap);

        size_t tot = signed_bytes(sb, ocap, out, plen, body, blen);

        size_t hl = blen < 24 ? 1 : blen < 0x100 ? 2 : blen < 0x10000 ? 3 : 5;
        __CPROVER_assert(tot == (plen + hl + blen <= ocap ? plen + hl + blen : 0), "P-C4 exact length, or 0 when cap is too small");
        if (tot) {
            size_t k = nondet_size_t();
            __CPROVER_assume(k < plen);
            __CPROVER_assert(sb[k] == out[k], "P-C4 the signed bytes start with the prefix");
            if (blen < 24) __CPROVER_assert(sb[plen] == (0x40 | blen), "P-C4 bstr head, 1 byte");
            else if (blen < 0x100) __CPROVER_assert(sb[plen] == 0x58 && sb[plen + 1] == blen, "P-C4 bstr head, 2 bytes");
            else if (blen < 0x10000)
                __CPROVER_assert(sb[plen] == 0x59 && sb[plen + 1] == (blen >> 8) && sb[plen + 2] == (blen & 0xff), "P-C4 bstr head, 3 bytes");
            else __CPROVER_assert(sb[plen] == 0x5a && sb[plen + 1] == 0 && sb[plen + 2] == (blen >> 16), "P-C4 bstr head, 5 bytes");
            if (blen) {
                size_t m = nondet_size_t();
                __CPROVER_assume(m < blen);
                __CPROVER_assert(sb[plen + hl + m] == (uint8_t)body[m], "P-C4 the signed bytes end with the body");
            }
            B05_REACHED("signed_bytes");
        }
    }
    B05_REACHED("end");
}
