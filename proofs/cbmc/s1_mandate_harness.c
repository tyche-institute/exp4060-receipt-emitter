/* s1_mandate_harness.c -- S-1, proof M: P-M1 for mandate_parse() of mandate2.c (S-1) at FULL size: any
 * bundle of exactly n bytes, n any 16-bit value (MAX_BUNDLE = 8639; the caller reads at most MAX_BUNDLE + 2).
 * Replaced by contract stubs, each proved on its own:
 *   gram_match  b05_gram_match_stub (b05_stubs.h; rows gram_match-G_M-00 .. 18, G_M-00 on the S-1 contract: proof GM0)
 *   actions_split  b05_actions_split_stub (s1_contracts.h; proof AS)
 *   int_value   b05_int_value_stub_s1 (row int_value-full)      hexdec  b05_hexdec_stub (rows hex-32, hex-64)
 *   bytewise_less  b05_bytewise_less_stub (proof BL)            mandate_lists  b05_mandate_lists_stub (proof ML)
 *   memchr, memcpy  C library contracts (s1_contracts.h); sha256 is the real code over the libcrypto stub of
 *               b05_libcrypto_stubs.c, as in the other rows.
 * The 5 scanning loops (body, ED line, 128 hex, ML line, 4412 base64url) are replaced by their invariants
 * (inv/mandate_parse.json, DFCC engine); the rest is the real code, unwound (19 members, at most 16 actions,
 * the actions loop).
 *   memory: no read or write outside data[0..n) and *m; no overflow;
 *   result: CR_OK, CR_MALFORMED or CR_BAD_FORM; n > MAX_BUNDLE gives CR_MALFORMED;
 *   CR_OK:  body = data[0..blen), 1 <= blen <= 4096, blen < n; has_ed, has_ml are 0 or 1, and an ML signature is
 *           4412 characters inside data; every INT member <= 2^53-1, mseq >= 1, not_before <= not_after; pqd 0..3,
 *           test 0 or 1, sigs one of 3; 0 <= nact <= 16, and for the witness action j = b05_wit_field: act[j] is the
 *           j-th name of the array (its length, its NUL, its byte at the witness offset b05_wit_k, which is in
 *           [a-z0-9_]), and the program compared act[j-1] < act[j] with bytewise_less and got 1 (proof BL: that is
 *           the definition "proper prefix, or smaller byte at the first difference").
 * The gram_match stub assumes the byte facts of the INT, PQD and B01 members only (B05_BYTES_FOR; assuming less is
 * sound), and of an INT only the witness digit (B05_SHORT_FOR). Bet B05, 08.12.2026. */
#define B05_BYTES_FOR(f) ((f)->kind == V_INT || (f)->kind == V_PQD || (f)->kind == V_B01)
#define B05_SHORT_FOR(f) ((f)->kind != V_INT)
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"
#include "b05_stubs.h"
#include "s1_contracts.h"

void harness(void) {
    b05_wit_k = b05_nd16();
    __CPROVER_assume(b05_wit_k <= MAX_RLINE);
    b05_wit_field = nondet_int();
    b05_as_ghost_r = -1;
    size_t n = b05_nd16();
    uint8_t *d = (uint8_t *)fresh(n);
    /* an ordinary (not heap) object with unconstrained content; CBMC checks m->act[i][k] through the pointer m against
     * the object, never against the 33-byte row (README, H-28): the row bound of a copy is asserted by the memcpy model */
    struct mandate mm;
    struct mandate *m = &mm;
    b05_m = m;

    int r = mandate_parse(d, n, m);

    __CPROVER_assert(r == CR_OK || r == CR_MALFORMED || r == CR_BAD_FORM, "P-M1 mandate_parse returns C2, C3 or OK");
    if (n > MAX_BUNDLE) __CPROVER_assert(r == CR_MALFORMED, "P-M1 n > MAX_BUNDLE is C2");
    if (r == CR_OK) {
        __CPROVER_assert(m->body == (const char *)d && m->blen >= 1 && m->blen <= 4096 && m->blen < n,
                         "P-M1 the body is data[0..blen), 1 <= blen <= 4096, blen < n");
        __CPROVER_assert((m->has_ed == 0 || m->has_ed == 1) && (m->has_ml == 0 || m->has_ml == 1), "P-M1 has_ed and has_ml are 0 or 1");
        __CPROVER_assert(!m->has_ml || (m->mllen == 4412 && __CPROVER_same_object(m->ml, d) &&
                                        __CPROVER_POINTER_OFFSET(m->ml) + 4412 < n),
                         "P-M1 an ML signature is 4412 characters inside data");
        __CPROVER_assert(m->feat <= INT_MAX53 && m->fr_id <= INT_MAX53 && m->max_actions <= INT_MAX53 && m->mseq <= INT_MAX53 &&
                         m->not_after <= INT_MAX53 && m->not_before <= INT_MAX53 && m->sdr_bw <= INT_MAX53 &&
                         m->sdr_dur <= INT_MAX53 && m->sdr_fmax <= INT_MAX53 && m->sdr_fmin <= INT_MAX53,
                         "P-M1 every INT member <= 2^53-1");
        __CPROVER_assert(m->mseq >= 1 && m->not_before <= m->not_after, "P-M1 mseq >= 1 and not_before <= not_after");
        __CPROVER_assert(m->pqd <= 3 && m->test <= 1 && (m->sigs == SIGS_ED || m->sigs == SIGS_ML || m->sigs == SIGS_BOTH),
                         "P-M1 pqd 0..3, test 0 or 1, sigs one of 3");
        __CPROVER_assert(m->nact >= 0 && m->nact <= 16 && m->nact == b05_as_ghost_r, "P-M1 nact = the number of names of the array, at most 16");
        int j = b05_wit_field;
        if (j >= 0 && j < m->nact) {
            const struct gspan *g = &b05_as_ghost[j];
            __CPROVER_assert(g->len >= 1 && g->len <= 32 && m->act[j][g->len] == 0, "P-M1 act[j] is NUL-terminated after its 1..32 bytes");
            if (b05_wit_k < g->len)
                __CPROVER_assert(m->act[j][b05_wit_k] == m->body[g->off + b05_wit_k] && spec_name(m->act[j][b05_wit_k]),
                                 "P-M1 every byte of act[j] is the byte of the j-th name, in [a-z0-9_]");
            if (j > 0) __CPROVER_assert(b05_bl_pair == 1, "P-M1 the actions are strictly increasing (bytewise_less(act[j-1], act[j]) gave 1)");
        }
        B05_REACHED("mandate ok");
        if (m->nact == 16) B05_REACHED("ok with 16 actions");
        if (m->has_ml) B05_REACHED("ok with an ML signature");
    }
    if (r == CR_BAD_FORM && b05_as_ghost_r >= 2) B05_REACHED("bad form after a split of 2 or more names");
    if (r == CR_MALFORMED) B05_REACHED("malformed");
    B05_REACHED("end");
}
