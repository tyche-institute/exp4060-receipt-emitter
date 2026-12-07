/* b05_contracts.h -- the contracts that tie the modular proofs together (bet B05, 05-06.12.2026).
 *
 * A long function is proved in pieces. A piece that calls value() or gram_match() is proved with that callee
 * replaced by a STUB (goto-instrument --replace-calls, the source file is not edited). The stub ASSUMES exactly the
 * predicate below; the callee's own harness ASSERTS the same predicate on the real code. Both sides use the very
 * same C function, so the two halves of an assume-guarantee step cannot drift apart.
 *
 * Facts about "every byte of a span" are carried by one unconstrained witness index: a harness picks (b05_wit_field,
 * b05_wit_k) once, without constraining them; the callee's harness proves the fact for every such pair, the stub
 * hands out the fact for the pair that was picked, and the caller's harness asserts its conclusion for that pair.
 * Since the pair is arbitrary, the conclusion holds for all pairs. This keeps the number of reads at symbolic
 * positions small, which is what makes the proofs run at the full sizes of config2.h. */
#ifndef B05_CONTRACTS_H
#define B05_CONTRACTS_H
#include <string.h>
#include "b05_cbmc.h"
#include "config2.h"
#include "receipt2.h"

/* ---- layout of one value by kind (SPEC-v0.3 section 1 and 6.2; receipt2.h enum vkind) */
static inline int b05_kind_quoted(enum vkind k) {
    return k == V_H64 || k == V_ENUM || k == V_LABEL || k == V_MLV || k == V_NAME || k == V_NAMEDASH || k == V_ARG ||
           k == V_ID || k == V_EXPLIT;
}
static inline size_t b05_kind_lo(enum vkind k) {
    switch (k) {
    case V_H64: return 64;
    case V_LABEL: return 0;
    case V_MLV: return 2;
    case V_EXPLIT: return 7;
    case V_ACTIONS: return 2;
    default: return 1;
    }
}
enum { B05_ACTIONS_MAX = 2 + 16 * 34 + 15, B05_ENUM_MAX = 16 };   /* [ + 16 quoted names of 32 + 15 commas + ] ; longest option */
static inline size_t b05_kind_hi(enum vkind k) {
    switch (k) {
    case V_INT: return 16;
    case V_H64: return 64;
    case V_LIT2: case V_B01: case V_PQD: return 1;
    case V_ENUM: return B05_ENUM_MAX;
    case V_LABEL: return 24;
    case V_MLV: return 2;
    case V_NAME: case V_NAMEDASH: case V_ID: return 32;
    case V_ARG: return 64;
    case V_ACTIONS: return B05_ACTIONS_MAX;
    case V_EXPLIT: return 7;
    }
    return 0;
}

/* layout part of the contract of value(): where the span is, how long, where *p ends. No byte is read here except
 * the 2 quotes. p0 = *p before the call, p1 = *p after it. */
static inline int b05_value_layout(const char *s, size_t n, size_t p0, size_t p1, enum vkind k, const struct gspan *sp) {
    size_t q = b05_kind_quoted(k) ? 1 : 0;
    if (!(p0 < n && p1 <= n && p1 > p0)) return 0;
    if (!(sp->off == p0 + q && sp->len >= b05_kind_lo(k) && sp->len <= b05_kind_hi(k))) return 0;
    if (!(p1 == sp->off + sp->len + q)) return 0;
    if (q && !(s[p0] == '"' && s[p1 - 1] == '"')) return 0;
    return 1;
}

/* content part, for ONE index k inside the span (the witness): the character class of the kind. For V_ENUM and
 * V_ACTIONS the class is the union of the characters that can occur; their exact structure is a separate predicate
 * (b05_enum_is_option, b05_actions_wellformed). */
static inline int b05_value_char(const char *s, enum vkind kind, const struct gspan *sp, size_t k) {
    char c = s[sp->off + k];
    switch (kind) {
    case V_INT: return spec_digit(c) && (k > 0 || sp->len == 1 || c != '0');
    case V_H64: return spec_hex(c);
    case V_LIT2: return c == '2';
    case V_B01: return c == '0' || c == '1';
    case V_PQD: return c >= '0' && c <= '3';
    case V_ENUM: return spec_lower(c) || spec_digit(c) || c == '_' || c == '-';
    case V_LABEL: return spec_label(c);
    case V_MLV: return spec_mlv(c);
    case V_NAME: return spec_name(c);
    case V_NAMEDASH: return spec_name(c) || (c == '-' && sp->len == 1);
    case V_ARG: case V_ID: return spec_arg(c);
    case V_ACTIONS: return spec_name(c) || c == '"' || c == ',' || c == '[' || c == ']';
    case V_EXPLIT: return c == "exp4060"[k];
    }
    return 0;
}

/* V_ENUM: the span is exactly one option of the NULL-terminated list */
static inline int b05_enum_is_option(const char *s, const struct gspan *sp, const char *const *opts) {
    for (const char *const *o = opts; *o; o++) {
        size_t l = strlen(*o);
        if (l == sp->len && memcmp(s + sp->off, *o, l) == 0) return 1;
    }
    return 0;
}

/* V_ACTIONS (SPEC-v0.3 4.2 row 1): the span s[off .. off+len) is  [ ]  or  [ "name" ( , "name" ){0,15} ]  with every
 * name in [a-z0-9_]{1,32}. A deterministic walk over the span; returns the number of names + 1, or 0 if malformed. */
static inline int b05_actions_wellformed(const char *s, size_t off, size_t len) {
    if (len < 2 || s[off] != '[' || s[off + len - 1] != ']') return 0;
    if (len == 2) return 1;
    size_t q = off + 1, end = off + len - 1;       /* end: position of ']' */
    for (int k = 0; k < 16; k++) {
        if (q >= end || s[q] != '"') return 0;
        q++;
        size_t st = q;
        while (q < end && q - st < 33 && spec_name(s[q])) q++;
        if (q - st < 1 || q - st > 32 || q >= end || s[q] != '"') return 0;
        q++;
        if (q == end) return k + 2;
        if (s[q] != ',') return 0;
        q++;
    }
    return 0;
}

/* ---- contract of gram_match(s, n, f, nf, sp) on success: the string is EXACTLY
 *        { "k1":v1 , "k2":v2 , ... }     with nothing before, between or after,
 * every value laid out as its kind says. Pure arithmetic over the spans: no byte of s is read here. */
static inline int b05_gram_chain(size_t n, const struct gfield *f, int nf, const struct gspan *sp) {
    size_t pos = 1;                                   /* after '{' */
    for (int i = 0; i < nf; i++) {
        size_t q = b05_kind_quoted(f[i].kind) ? 1 : 0;
        if (i) pos++;                                 /* ',' */
        size_t kl = strlen(f[i].key);
        if (sp[i].off != pos + kl + 3 + q) return 0;  /* "key": and the opening quote of the value */
        if (sp[i].len < b05_kind_lo(f[i].kind) || sp[i].len > b05_kind_hi(f[i].kind)) return 0;
        pos = sp[i].off + sp[i].len + q;
    }
    return pos + 1 == n;                              /* '}' is the last byte */
}
/* the structural bytes around ONE field j (the witness): , "key": and the quotes of a quoted value */
static inline int b05_gram_struct(const char *s, size_t n, const struct gfield *f, int nf, const struct gspan *sp, int j) {
    size_t q = b05_kind_quoted(f[j].kind) ? 1 : 0;
    size_t kl = strlen(f[j].key);
    size_t ks = sp[j].off - q - kl - 3;               /* position of the opening quote of the key */
    if (s[0] != '{' || s[n - 1] != '}') return 0;
    if (j > 0 && s[ks - 1] != ',') return 0;
    if (j == 0 && ks != 1) return 0;
    if (s[ks] != '"' || memcmp(s + ks + 1, f[j].key, kl) != 0 || s[ks + 1 + kl] != '"' || s[ks + 2 + kl] != ':') return 0;
    if (q && (s[sp[j].off - 1] != '"' || s[sp[j].off + sp[j].len] != '"')) return 0;
    return 1;
}

/* the witness pair, picked once per harness and never constrained */
extern int b05_wit_field;
extern size_t b05_wit_k;

#endif
