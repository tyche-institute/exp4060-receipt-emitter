/* receipt_parse_harness.c -- P-R6: receipt_parse() of receipt2.c on ANY line of exactly n <= MAX_RLINE bytes (the
 * callers: parse_line of store2.c, line buffer of MAX_RLINE bytes; emitter2.c lines 311, 320, 567). Replaced by
 * contract stubs, each proved on its own: gram_match() (b05_gram_match_stub; rows gram_match-<table>-<member>),
 * f_rules() (b05_f_rules_stub; rows f_rules-t0 .. t6) and int_value() (b05_int_value_stub; row int_value-full).
 * The 4 scanning loops (last space, printable body, 128 hex, 4412 base64url) are replaced by their invariants
 * (inv/receipt_parse.json); the rest is the real code, unwound (7 grammars, their members, cpy).
 *   memory: no read or write outside line[0..n) and *r; no overflow;
 *   success (0): body and signature split at the last space, 128 hex or 4412 base64url signature
 *            (b05_rline_split); what fold_line and parse_line rely on (b05_rline_fields): a receipt type; seq, mseq,
 *            iseq <= 2^53-1; kgen 0 or 1; every text member NUL-terminated; the reason of a run_start and the role
 *            and decision of a check are options of their grammar; prev, and the mandate of a check, intent or refusal,
 *            are 64 hex characters (b05_rline_hex_at at the witness offset);
 *   otherwise -1.
 * f_rules() only reads (const struct rline *) and returns 0 or -1, so its stub returns either; its proof shows that it
 * is memory safe on every layout the grammar allows. n and the witness offset are 16-bit choices (n <= MAX_RLINE < 2^16
 * anyway). */
#ifndef RPTYPE
#error "give -DRPTYPE=0..6 (the first grammar that matches is GR[RPTYPE]) or -DRPTYPE=7 (no grammar matches)"
#endif
/* case split: the runs RPTYPE = 0 .. 7 together cover every outcome of the 7 gram_match calls (receipt_parse returns
 * after the first grammar that matches) */
#define B05_GM_SUCCEED_ONLY (RPTYPE < T_NTYPES ? GR[RPTYPE].f : (const struct gfield *)0)
/* the byte facts that receipt_parse and P-R6 need, for grammar RPTYPE; the stub assumes no others (assuming less is
 * sound): the witness digit of every INT (precondition of the int_value stub), the B01 byte of kgen, the witness byte
 * of prev and mandate (hex), the option of reason (run_start) and of role and decision (check) */
#define B05_BYTES_FOR(f) b05_rp_needed(f)
#define B05_SHORT_FOR(f) ((f)->kind != V_INT)
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"
/* the preprocessor cannot read the enum constant T_NTYPES (it would take it as 0), so the bound 7 is written out and
 * checked against the enum here (version 1.3.0: until 1.2.0 the point "receipt accepted" was compiled out by that) */
_Static_assert(T_NTYPES == 7, "receipt_parse_harness.c: RPTYPE 0..6 are the receipt types, 7 is no type");
static int b05_rp_needed(const struct gfield *f) {
    if (f->kind == V_INT) return 1;
    if (!strcmp(f->key, "kgen") || !strcmp(f->key, "prev") || !strcmp(f->key, "mandate")) return 1;
    if (RPTYPE == T_RUN_START && !strcmp(f->key, "reason")) return 1;
    if (RPTYPE == T_CHECK && (!strcmp(f->key, "role") || !strcmp(f->key, "decision"))) return 1;
    return 0;
}
/* ---- int_value(): what int_harness_full.c proves (1..16 digits at any offset of a buffer of <= MAX_RLINE bytes) */
int b05_int_value_stub(const char *s, const struct gspan *sp, uint64_t *v) {
    __CPROVER_assert(sp->len >= 1 && sp->len <= 16, "stub int_value: precondition 1..16 digits");
    __CPROVER_assert(__CPROVER_POINTER_OFFSET(s) == 0 && __CPROVER_OBJECT_SIZE(s) <= MAX_RLINE &&
                     sp->off + sp->len <= __CPROVER_OBJECT_SIZE(s), "stub int_value: precondition the span lies in a buffer of <= MAX_RLINE bytes");
    if (b05_wit_k < sp->len)
        __CPROVER_assert(spec_digit(s[sp->off + b05_wit_k]), "stub int_value: precondition every byte of the span is a digit (witness)");
    uint64_t x = nondet_u64();
    __CPROVER_assume(x <= 9999999999999999ull);
    *v = x;
    return x > INT_MAX53 ? -1 : 0;
}
/* ---- f_rules(): what f_rules_harness.c proves (memory safe on every layout of grammar t; returns 0 or -1) */
int b05_f_rules_stub(const struct rline *r, int t, const struct gspan *sp) {
    __CPROVER_assert(t >= 0 && t < T_NTYPES, "stub f_rules: precondition t is a receipt type");
    __CPROVER_assert(r->blen <= MAX_BODY && __CPROVER_POINTER_OFFSET(r->body) == 0 && __CPROVER_OBJECT_SIZE(r->body) >= r->blen &&
                     __CPROVER_OBJECT_SIZE(r->body) <= MAX_RLINE,
                     "stub f_rules: precondition body[0..blen) starts an object of <= MAX_RLINE bytes, blen <= MAX_BODY");
    __CPROVER_assert(b05_gram_chain(r->blen, GR[t].f, GR[t].n, sp), "stub f_rules: precondition the spans are a layout of grammar t");
    return nondet_int() ? 0 : -1;
}
#include "b05_stubs.h"

void harness(void) {
    b05_wit_k = b05_nd16();
    __CPROVER_assume(b05_wit_k <= MAX_RLINE);
    size_t n = b05_nd16();
    __CPROVER_assume(n <= MAX_RLINE);
    char *line = (char *)fresh(n);
    struct rline *r = (struct rline *)fresh(sizeof *r);

    int rc = receipt_parse(line, n, r);

    __CPROVER_assert(rc == 0 || rc == -1, "P-R6 receipt_parse returns 0 or -1");
    if (rc == 0) {
        __CPROVER_assert(b05_rline_split(line, n, r), "P-R6 body and signature split at the last space; signature form by length");
        __CPROVER_assert(b05_rline_fields(r), "P-R6 type; seq, mseq, iseq <= 2^53-1; kgen 0/1; strings terminated; reason, role, decision are options");
        __CPROVER_assert(b05_rline_hex_at(r, b05_wit_k), "P-R6 prev (and the mandate of a check, intent, refusal) are 64 hex characters");
#if RPTYPE < 7
        B05_REACHED("receipt accepted");          /* RPTYPE 7: no grammar matches, so no line is accepted */
#endif
    } else B05_REACHED("receipt refused");
    B05_REACHED("end");
}
