/* b05_modular.h -- what the modular proofs (loop invariants + contract stubs) share. Bet B05, 06.12.2026.
 *
 * The witness of b05_contracts.h, now defined: b05_wit_k is an OFFSET inside a span, picked once per harness and never
 * constrained beyond b05_wit_k <= MAX_RLINE. A loop invariant says "the byte at offset b05_wit_k of the part scanned so
 * far is in the class"; a callee's harness asserts "if b05_wit_k < len, the byte at off + b05_wit_k is in the class";
 * a stub assumes the same; a caller copies the span and asserts the fact for the copy at the same offset. The offset is
 * arbitrary, so every such conclusion holds for every byte, while each formula reads one byte per span instead of all.
 * b05_wit_field is the same idea for "every member of a grammar": one arbitrary member index.
 *
 * A fact that a caller needs for EVERY byte inside its own run (int_value reads every digit) cannot come from the
 * witness; for the short kinds it is stated byte by byte (b05_value_short_ok). */
#ifndef B05_MODULAR_H
#define B05_MODULAR_H
#include "b05_contracts.h"

int b05_wit_field;
size_t b05_wit_k;
uint16_t nondet_u16(void);

/* every byte of a SHORT span: INT (1..16 digits, no leading zero), LIT2, B01, PQD (1 byte) */
static inline int b05_kind_short(enum vkind k) { return k == V_INT || k == V_LIT2 || k == V_B01 || k == V_PQD; }
static inline int b05_value_short_ok(const char *s, enum vkind kind, const struct gspan *sp) {
    if (!b05_kind_short(kind)) return 1;
    for (size_t k = 0; k < 16; k++)
        if (k < sp->len && !b05_value_char(s, kind, sp, k)) return 0;
    return 1;
}
/* the facts about the bytes of ONE value (no layout): witness byte, short kinds byte by byte, the option of V_ENUM,
 * the structure of V_ACTIONS */
/* B05_SHORT_FOR(f): whether the byte-by-byte facts of a short kind (b05_value_short_ok) are part of the facts of member
 * f (default: yes). A harness that replaces int_value() by its stub needs only the witness byte of an INT. */
#ifndef B05_SHORT_FOR
#define B05_SHORT_FOR(f) 1
#endif
static inline int b05_value_bytes(const char *s, const struct gfield *f, const struct gspan *sp) {
    if (b05_wit_k < sp->len && !b05_value_char(s, f->kind, sp, b05_wit_k)) return 0;
    if (B05_SHORT_FOR(f) && !b05_value_short_ok(s, f->kind, sp)) return 0;
    if (f->kind == V_ENUM && !b05_enum_is_option(s, sp, f->opts)) return 0;
    /* S-1: an actions array is bracketed; its structure and the bounds of its names are the contract of actions_split
     * (s1-prototype/s1_contracts.h), which value(V_ACTIONS) calls -- no walk over the array in the contract of value() */
    if (f->kind == V_ACTIONS && (s[sp->off] != '[' || s[sp->off + sp->len - 1] != ']')) return 0;
    return 1;
}
/* b05_value_layout of b05_contracts.h, split: the arithmetic (no byte read) and the 2 quotes of a quoted kind */
static inline int b05_value_arith(size_t n, size_t p0, size_t p1, enum vkind k, const struct gspan *sp) {
    size_t q = b05_kind_quoted(k) ? 1 : 0;
    return p0 < n && p1 <= n && p1 > p0 && sp->off == p0 + q && sp->len >= b05_kind_lo(k) && sp->len <= b05_kind_hi(k) &&
           p1 == sp->off + sp->len + q;
}
static inline int b05_value_quotes(const char *s, size_t p0, size_t p1, enum vkind k) {
    return !b05_kind_quoted(k) || (s[p0] == '"' && s[p1 - 1] == '"');
}
/* the whole contract of value() on success: p0 = *p before, p1 = *p after (= b05_value_layout && b05_value_bytes) */
static inline int b05_value_post(const char *s, size_t n, size_t p0, size_t p1, const struct gfield *f, const struct gspan *sp) {
    return b05_value_arith(n, p0, p1, f->kind, sp) && b05_value_quotes(s, p0, p1, f->kind) && b05_value_bytes(s, f, sp);
}

/* A stub may assume LESS than the proved contract (more behaviours: still sound). To keep a formula small, a harness
 * names the member whose byte facts it needs: B05_BYTES_FOR(f) decides, per member f, whether the stubs assume the
 * quotes and b05_value_bytes (default: every member). */
#ifndef B05_BYTES_FOR
#define B05_BYTES_FOR(f) 1
#endif
/* a 16-bit choice: every position and length in these proofs is below MAX_RLINE < 2^16, so a nondet value widened
 * from 16 bits covers them all, and the index arithmetic stays narrow (much smaller formulas) */
static inline size_t b05_nd16(void) { return (size_t)nondet_u16(); }

/* ---- P-R6: what receipt_parse guarantees on success (return 0), and what fold_line and parse_line may assume.
 * Strings: cpy() leaves every text member NUL-terminated inside its array. */
static inline int b05_cstr_in(const char *buf, size_t cap, const char *const *opts) {
    for (const char *const *o = opts; *o; o++) {
        size_t l = strlen(*o);
        if (l < cap && memcmp(buf, *o, l + 1) == 0) return 1;
    }
    return 0;
}
static inline int b05_type_has_mandate(enum rtype t) { return t == T_CHECK || t == T_INTENT || t == T_REFUSAL; }
static const char *const B05_RSR[] = {"no_prior_state", "resumed", "recovered", "state_lost", "log_lost", "state_mismatch", 0};
static const char *const B05_ROLE[] = {"op", "test", 0};
static const char *const B05_DEC[] = {"accept", "refuse", 0};
static inline int b05_rline_fields(const struct rline *r) {
    if (!(r->type >= T_RUN_START && r->type < T_NTYPES)) return 0;
    if (!(r->seq <= INT_MAX53 && r->mseq <= INT_MAX53 && r->iseq <= INT_MAX53 && r->kgen <= 1)) return 0;
    if (!(r->form == ALG_ED || r->form == ALG_ML) || !(r->alg_field == ALG_ED || r->alg_field == ALG_ML)) return 0;
    if (r->prev[64] || r->mandate[64] || r->mlk[64] || r->reason[23] || r->role[7] || r->decision[7]) return 0;
    if (r->type == T_RUN_START && !b05_cstr_in(r->reason, sizeof r->reason, B05_RSR)) return 0;
    if (r->type == T_CHECK && !(b05_cstr_in(r->role, sizeof r->role, B05_ROLE) && b05_cstr_in(r->decision, sizeof r->decision, B05_DEC))) return 0;
    return 1;
}
/* the 64 characters of prev (every type) and of mandate (types with a mandate member), at offset k */
static inline int b05_rline_hex_at(const struct rline *r, size_t k) {
    if (k >= 64) return 1;
    return spec_hex(r->prev[k]) && (!b05_type_has_mandate(r->type) || spec_hex(r->mandate[k]));
}
/* where body and signature lie in the line (6.1) */
static inline int b05_rline_split(const char *line, size_t n, const struct rline *r) {
    return r->body == line && r->blen <= MAX_BODY && r->sig == line + r->blen + 1 &&
           ((r->slen == 128 && r->form == ALG_ED) || (r->slen == 4412 && r->form == ALG_ML)) && r->blen + 1 + r->slen == n;
}

#endif
