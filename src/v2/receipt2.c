/* receipt2.c -- receipt v2 grammars, body builder, COSE signed bytes, Ed25519 (lane I-board, 02.12.2026).
 * Section numbers: SPEC-v0.3.md revision 4 (F5 cut rule: lane J-board, 03.12.2026). Every grammar is a hand-written whole-string matcher (S17, 1):
 * musl regcomp is never used. The COSE prefix follows the K9 construction (lane K9-cose-sign1, c/cose_prefix.c,
 * bstr_head) with the protected header of 6.4 (alg -19 / -49, content type, kid, CWT claims iss/sub). */
#include <string.h>
#include <openssl/evp.h>
#include "config2.h"
#include "receipt2.h"

const uint8_t Z32[32];

void sha256(const void *p, size_t n, uint8_t out[32]) {
    unsigned int l = 0;
    if (EVP_Digest(p, n, out, &l, EVP_sha256(), NULL) != 1 || l != 32) memset(out, 0, 32);
}

void hexenc(const uint8_t *in, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = d[in[i] >> 4]; out[2 * i + 1] = d[in[i] & 15]; }
    out[2 * n] = 0;
}

/* 4.3: decoding only through a table of the allowed characters (defect 7: no sscanf("%2x")) */
static int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;                                   /* upper case, sign, space: refused */
}
int hexdec(const char *in, size_t nbytes, uint8_t *out) {
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hexval((unsigned char)in[2 * i]), lo = hexval((unsigned char)in[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}
static int b64val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}
int b64u_dec(const char *in, size_t nchars, uint8_t *out) {   /* nchars multiple of 4 (4412 = 4 x 1103) */
    if (nchars % 4) return -1;
    for (size_t i = 0, o = 0; i < nchars; i += 4, o += 3) {
        int a = b64val((unsigned char)in[i]), b = b64val((unsigned char)in[i + 1]);
        int c = b64val((unsigned char)in[i + 2]), d = b64val((unsigned char)in[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        uint32_t v = (uint32_t)a << 18 | (uint32_t)b << 12 | (uint32_t)c << 6 | (uint32_t)d;
        out[o] = (uint8_t)(v >> 16); out[o + 1] = (uint8_t)(v >> 8); out[o + 2] = (uint8_t)v;
    }
    return 0;
}
void b64u_enc(const uint8_t *in, size_t n, char *out) {
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63]; out[o++] = t[(v >> 6) & 63]; out[o++] = t[v & 63];
    }
    out[o] = 0;
}

/* ---------------------------------------------------------------- grammar walker (S17) */
static int cls_name(unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; }
static int cls_arg(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}
static int cls_label(unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; }
static int cls_hex(unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
static int cls_mlv(unsigned char c) { return c == 'v' || c == 'i' || c == 'c' || c == 't' || c == '-'; }

/* "<cls>{lo,hi}" at s[*p]; on success advances *p past the closing quote and sets the span */
static int quoted(const char *s, size_t n, size_t *p, int (*cls)(unsigned char), size_t lo, size_t hi,
                  struct gspan *sp) {
    size_t q = *p;
    if (q >= n || s[q] != '"') return 0;
    q++;
    size_t st = q;
    while (q < n && q - st <= hi && cls((unsigned char)s[q])) q++;
    size_t len = q - st;
    if (len < lo || len > hi || q >= n || s[q] != '"') return 0;
    sp->off = st; sp->len = len; *p = q + 1;
    return 1;
}

/* 4.2 row 1, the actions array \[("[a-z0-9_]{1,32}"(,"[a-z0-9_]{1,32}"){0,15})?\] at s[*p]: the only walk over it (S-1).
 * On a match: returns the number of names (0..16), names[0..count) are their spans (inside the quotes) and *p is past
 * the ']'. Otherwise -1, *p unchanged. value(V_ACTIONS) and mandate_parse both use it. */
int actions_split(const char *s, size_t n, size_t *p, struct gspan names[16]) {
    size_t q = *p;
    if (q >= n || s[q] != '[') return -1;
    q++;
    if (q < n && s[q] == ']') { *p = q + 1; return 0; }
    for (int k = 0; k < 16; k++) {
        if (!quoted(s, n, &q, cls_name, 1, 32, &names[k])) return -1;
        if (q < n && s[q] == ']') { *p = q + 1; return k + 1; }
        if (q >= n || s[q] != ',') return -1;
        q++;
    }
    return -1;                                       /* a 17th element */
}

static int value(const char *s, size_t n, size_t *p, const struct gfield *f, struct gspan *sp) {
    size_t q = *p;
    switch (f->kind) {
    case V_INT:                                      /* 0|[1-9][0-9]{0,15} */
        if (q >= n) return 0;
        if (s[q] == '0') { sp->off = q; sp->len = 1; *p = q + 1; return 1; }
        if (s[q] < '1' || s[q] > '9') return 0;
        sp->off = q;
        while (q < n && q - sp->off < 16 && s[q] >= '0' && s[q] <= '9') q++;
        sp->len = q - sp->off; *p = q;               /* a 17th digit then fails the next structural byte */
        return 1;
    case V_H64:   return quoted(s, n, p, cls_hex, 64, 64, sp);
    case V_LABEL: return quoted(s, n, p, cls_label, 0, 24, sp);
    case V_MLV:   return quoted(s, n, p, cls_mlv, 2, 2, sp);
    case V_NAME:  return quoted(s, n, p, cls_name, 1, 32, sp);
    case V_ARG:   return quoted(s, n, p, cls_arg, 1, 64, sp);
    case V_ID:    return quoted(s, n, p, cls_arg, 1, 32, sp);   /* [A-Za-z0-9_.-] is the same class */
    case V_NAMEDASH:
        if (q <= n && n - q >= 3 && s[q] == '"' && s[q + 1] == '-' && s[q + 2] == '"') {
            sp->off = q + 1; sp->len = 1; *p = q + 3; return 1;
        }
        return quoted(s, n, p, cls_name, 1, 32, sp);
    case V_LIT2:
        if (q < n && s[q] == '2') { sp->off = q; sp->len = 1; *p = q + 1; return 1; }
        return 0;
    case V_B01:
        if (q < n && (s[q] == '0' || s[q] == '1')) { sp->off = q; sp->len = 1; *p = q + 1; return 1; }
        return 0;
    case V_PQD:
        if (q < n && s[q] >= '0' && s[q] <= '3') { sp->off = q; sp->len = 1; *p = q + 1; return 1; }
        return 0;
    case V_EXPLIT:
        if (q <= n && n - q >= 9 && memcmp(s + q, "\"exp4060\"", 9) == 0) { sp->off = q + 1; sp->len = 7; *p = q + 9; return 1; }
        return 0;
    case V_ENUM:
        if (q >= n || s[q] != '"') return 0;
        for (const char *const *o = f->opts; *o; o++) {
            size_t l = strlen(*o);
            if (q + 1 + l < n && memcmp(s + q + 1, *o, l) == 0 && s[q + 1 + l] == '"') {
                sp->off = q + 1; sp->len = l; *p = q + 2 + l; return 1;
            }
        }
        return 0;
    case V_ACTIONS: {                                /* 4.2 row 1 (S-1: the walk is actions_split) */
        struct gspan d[16];
        if (actions_split(s, n, &q, d) < 0) return 0;
        sp->off = *p; sp->len = q - *p; *p = q;
        return 1;
    }
    }
    return 0;
}

int gram_match(const char *s, size_t n, const struct gfield *f, int nf, struct gspan *sp) {
    size_t p = 0;
    if (n < 2 || s[p++] != '{') return 0;
    for (int i = 0; i < nf; i++) {
        if (i && (p >= n || s[p++] != ',')) return 0;
        size_t kl = strlen(f[i].key);
        if (p + kl + 3 > n || s[p] != '"' || memcmp(s + p + 1, f[i].key, kl) || s[p + 1 + kl] != '"' ||
            s[p + 2 + kl] != ':') return 0;
        p += kl + 3;
        if (!value(s, n, &p, &f[i], &sp[i])) return 0;
    }
    return p + 1 == n && s[p] == '}';
}

int int_value(const char *s, const struct gspan *sp, uint64_t *v) {
    uint64_t x = 0;
    for (size_t i = 0; i < sp->len; i++) x = x * 10 + (uint64_t)(s[sp->off + i] - '0');  /* <= 16 digits */
    *v = x;
    return x > INT_MAX53 ? -1 : 0;
}

/* ---------------------------------------------------------------- receipt grammars (6.2) */
const char *const RTYPE_NAME[T_NTYPES] = {"run_start", "check", "intent", "outcome", "refusal", "run_end", "fault"};
static const char *const O_ALG[] = {"ed25519", "ml-dsa-65", NULL};
static const char *const O_RSR[] = {"no_prior_state", "resumed", "recovered", "state_lost", "log_lost", "state_mismatch", NULL};
static const char *const O_DEC[] = {"accept", "refuse", NULL};
static const char *const O_CHR[] = {"ok", "no_mandate", "malformed", "bad_mandate_form", "sig_set", "sig_policy",
                                    "wrong_role", "feat_unsupported", "bad_sig_ed", "verifier_crash", "bad_sig_ml",
                                    "stale_mandate", "mandate_conflict", "not_yet_valid", "expired", NULL};
static const char *const O_ROLE[] = {"op", "test", NULL};
static const char *const O_OUT[] = {"done", "failed", "interrupted", NULL};
static const char *const O_RFR[] = {"bad_line", "list_too_long", "unknown_action", "not_listed", "mandate_refused",
                                    "limit", "not_yet_valid", "expired", "out_of_bounds", "no_space", "feature_off", NULL};
static const char *const O_KIND[] = {"selfcheck", "sign_error", "rng", "verifier", NULL};
static const char *const O_T0[] = {"run_start", NULL}, *const O_T1[] = {"check", NULL}, *const O_T2[] = {"intent", NULL},
    *const O_T3[] = {"outcome", NULL}, *const O_T4[] = {"refusal", NULL}, *const O_T5[] = {"run_end", NULL},
    *const O_T6[] = {"fault", NULL};

#define A_ {"alg", V_ENUM, O_ALG}
#define PATT_ {"patt", V_INT, 0}
#define PREV_ {"prev", V_H64, 0}
#define SEQ_ {"seq", V_INT, 0}
#define T_ {"t", V_INT, 0}
#define UP_ {"up", V_INT, 0}
#define V_ {"v", V_LIT2, 0}
/* merged in bytewise key order (6.2) */
static const struct gfield G_RS[] = {
    {"act", V_H64, 0}, A_, {"bid", V_H64, 0}, {"bld", V_INT, 0}, {"boot", V_H64, 0}, {"cfg", V_H64, 0},
    {"cfgu", V_B01, 0}, {"cut", V_INT, 0}, {"edk", V_H64, 0}, {"exe", V_H64, 0}, {"feat", V_INT, 0},
    {"gek", V_H64, 0}, {"gmk", V_H64, 0}, {"kgen", V_B01, 0}, {"mlk", V_H64, 0}, {"mseq", V_INT, 0}, PATT_, PREV_,
    {"reason", V_ENUM, O_RSR}, {"rec", V_B01, 0}, SEQ_, T_, {"tst", V_H64, 0}, {"type", V_ENUM, O_T0}, UP_, V_};
static const struct gfield G_CK[] = {
    A_, {"decision", V_ENUM, O_DEC}, {"label", V_LABEL, 0}, {"mandate", V_H64, 0}, {"mlv", V_MLV, 0},
    {"mseq", V_INT, 0}, PATT_, PREV_, {"reason", V_ENUM, O_CHR}, {"role", V_ENUM, O_ROLE}, SEQ_, T_,
    {"type", V_ENUM, O_T1}, UP_, V_};
static const struct gfield G_IN[] = {
    {"action", V_NAME, 0}, A_, {"arg", V_ARG, 0}, {"cnt", V_INT, 0}, {"ln", V_INT, 0}, {"mandate", V_H64, 0},
    PATT_, PREV_, SEQ_, T_, {"type", V_ENUM, O_T2}, UP_, V_};
static const struct gfield G_OU[] = {
    A_, {"iseq", V_INT, 0}, {"out", V_ENUM, O_OUT}, PATT_, PREV_, {"res", V_H64, 0}, SEQ_, T_,
    {"type", V_ENUM, O_T3}, UP_, V_};
static const struct gfield G_RF[] = {
    {"action", V_NAMEDASH, 0}, A_, {"arg", V_ARG, 0}, {"ln", V_INT, 0}, {"mandate", V_H64, 0}, PATT_, PREV_,
    {"reason", V_ENUM, O_RFR}, SEQ_, T_, {"type", V_ENUM, O_T4}, UP_, V_};
static const struct gfield G_RE[] = {A_, {"n", V_INT, 0}, PATT_, PREV_, SEQ_, T_, {"type", V_ENUM, O_T5}, UP_, V_};
static const struct gfield G_FA[] = {
    A_, {"kind", V_ENUM, O_KIND}, {"lost", V_H64, 0}, PATT_, PREV_, SEQ_, T_, {"type", V_ENUM, O_T6}, UP_, V_};
static const struct { const struct gfield *f; int n; } GR[T_NTYPES] = {
    {G_RS, sizeof G_RS / sizeof *G_RS}, {G_CK, sizeof G_CK / sizeof *G_CK}, {G_IN, sizeof G_IN / sizeof *G_IN},
    {G_OU, sizeof G_OU / sizeof *G_OU}, {G_RF, sizeof G_RF / sizeof *G_RF}, {G_RE, sizeof G_RE / sizeof *G_RE},
    {G_FA, sizeof G_FA / sizeof *G_FA}};

static void cpy(char *dst, size_t cap, const char *s, const struct gspan *sp) {
    size_t l = sp->len < cap - 1 ? sp->len : cap - 1;
    memcpy(dst, s + sp->off, l); dst[l] = 0;
}

/* F2-F6 (6.2 line-local constraints; F1 is checked in receipt_parse). sp[] are the spans of GR[t]. */
static int fval(const struct rline *r, int t, const struct gspan *sp, const char *key, char *out, size_t cap) {
    for (int i = 0; i < GR[t].n; i++)
        if (!strcmp(GR[t].f[i].key, key)) { cpy(out, cap, r->body, &sp[i]); return 0; }
    out[0] = 0; return -1;
}
static uint64_t fnum(const struct rline *r, int t, const struct gspan *sp, const char *key) {
    char b[24]; fval(r, t, sp, key, b, sizeof b); return strtoull(b, NULL, 10);
}
static int is_h64(const char *s) {
    if (strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++) if (!cls_hex((unsigned char)s[i])) return 0;
    return 1;
}
static const char Z64S[] = "0000000000000000000000000000000000000000000000000000000000000000";
static int f_rules(const struct rline *r, int t, const struct gspan *sp) {
    char a[80], b[80], c[80];
    switch ((enum rtype)t) {
    case T_CHECK: {
        static const char *const C18[] = {"no_mandate", "malformed", "bad_mandate_form", "sig_set", "sig_policy",
                                          "wrong_role", "feat_unsupported", "bad_sig_ed"};
        fval(r, t, sp, "decision", a, sizeof a); fval(r, t, sp, "reason", b, sizeof b);
        if ((!strcmp(a, "accept")) != (!strcmp(b, "ok"))) return -1;                       /* F2 */
        fval(r, t, sp, "label", a, sizeof a); fval(r, t, sp, "role", c, sizeof c);
        if ((a[0] == 0) != (!strcmp(c, "op"))) return -1;
        fval(r, t, sp, "mlv", a, sizeof a);
        if (a[1] != '-') return -1;
        int c18 = 0; for (int i = 0; i < 8; i++) if (!strcmp(b, C18[i])) c18 = 1;
        if (c18 && a[0] != '-') return -1;
        if ((a[0] == 'i') != (!strcmp(b, "bad_sig_ml"))) return -1;
        if ((a[0] == 'c' || a[0] == 't') != (!strcmp(b, "verifier_crash"))) return -1;
        return 0; }
    case T_REFUSAL: {
        fval(r, t, sp, "action", a, sizeof a); fval(r, t, sp, "reason", b, sizeof b);
        int sent = !strcmp(b, "bad_line") || !strcmp(b, "list_too_long");                    /* F3 */
        if ((!strcmp(a, "-")) != sent) return -1;
        fval(r, t, sp, "arg", c, sizeof c);
        if (sent && !is_h64(c)) return -1;
        if ((fnum(r, t, sp, "ln") == 0) != (!strcmp(b, "list_too_long"))) return -1;
        return 0; }
    case T_INTENT:                                                                            /* F4 */
        return fnum(r, t, sp, "ln") >= 1 && fnum(r, t, sp, "cnt") >= 1 ? 0 : -1;
    case T_RUN_START: {                                                                       /* F5 */
        uint64_t feat = fnum(r, t, sp, "feat"), bld = fnum(r, t, sp, "bld");
        if ((feat >> 6) || (feat & 3) == 3 || (bld & ~(uint64_t)(63 | 256))) return -1;
        fval(r, t, sp, "reason", b, sizeof b); fval(r, t, sp, "prev", a, sizeof a);
        int nps = !strcmp(b, "no_prior_state");
        /* revision 4 F5 (D5): cut may be above 0 on a no_prior_state run_start (a log that held only a torn tail) */
        if (nps && (r->seq != 0 || strcmp(a, Z64S) || fnum(r, t, sp, "rec") != 0))
            return -1;
        if (r->seq == 0 && !nps) return -1;
        return 0; }
    case T_RUN_END:                                                                           /* F6 */
        return fnum(r, t, sp, "n") >= 1 ? 0 : -1;
    case T_OUTCOME:
        fval(r, t, sp, "out", a, sizeof a); fval(r, t, sp, "res", b, sizeof b);
        if ((!strcmp(a, "interrupted") || !strcmp(a, "failed")) && strcmp(b, Z64S)) return -1;
        return 0;
    default: return 0;
    }
}

int receipt_parse(const char *line, size_t n, struct rline *r) {
    memset(r, 0, sizeof *r);
    const char *sp_ = NULL;
    for (size_t i = n; i > 0; i--) if (line[i - 1] == ' ') { sp_ = line + i - 1; break; }   /* last space (6.1) */
    if (!sp_) return -1;
    r->body = line; r->blen = (size_t)(sp_ - line);
    r->sig = sp_ + 1; r->slen = n - r->blen - 1;
    if (r->blen > MAX_BODY) return -1;                                   /* F1 */
    for (size_t i = 0; i < r->blen; i++) if ((unsigned char)line[i] < 0x20 || (unsigned char)line[i] > 0x7e) return -1;
    if (r->slen == 128) {                                                /* 6.1 forms */
        for (size_t i = 0; i < 128; i++) if (!cls_hex((unsigned char)r->sig[i])) return -1;
        r->form = ALG_ED;
    } else if (r->slen == 4412) {
        for (size_t i = 0; i < 4412; i++) if (b64val((unsigned char)r->sig[i]) < 0) return -1;
        r->form = ALG_ML;
    } else return -1;
    struct gspan sp[32];
    for (int t = 0; t < T_NTYPES; t++) {
        if (!gram_match(r->body, r->blen, GR[t].f, GR[t].n, sp)) continue;
        r->type = (enum rtype)t;
        for (int i = 0; i < GR[t].n; i++) {
            const struct gfield *f = &GR[t].f[i];
            uint64_t v = 0;
            if (f->kind == V_INT && int_value(r->body, &sp[i], &v)) return -1;   /* INT <= 2^53-1 (1, F1) */
            if (!strcmp(f->key, "seq")) r->seq = v;
            else if (!strcmp(f->key, "mseq")) r->mseq = v;
            else if (!strcmp(f->key, "iseq")) r->iseq = v;
            else if (!strcmp(f->key, "kgen")) r->kgen = (uint64_t)(r->body[sp[i].off] - '0');
            else if (!strcmp(f->key, "prev")) cpy(r->prev, sizeof r->prev, r->body, &sp[i]);
            else if (!strcmp(f->key, "mandate")) cpy(r->mandate, sizeof r->mandate, r->body, &sp[i]);
            else if (!strcmp(f->key, "mlk")) cpy(r->mlk, sizeof r->mlk, r->body, &sp[i]);
            else if (!strcmp(f->key, "reason")) cpy(r->reason, sizeof r->reason, r->body, &sp[i]);
            else if (!strcmp(f->key, "role")) cpy(r->role, sizeof r->role, r->body, &sp[i]);
            else if (!strcmp(f->key, "decision")) cpy(r->decision, sizeof r->decision, r->body, &sp[i]);
            else if (!strcmp(f->key, "alg")) r->alg_field = sp[i].len == 7 ? ALG_ED : ALG_ML;
        }
        return f_rules(r, t, sp);                                         /* F2-F6 */
    }
    return -1;
}

/* ---------------------------------------------------------------- body builder (6.2: no white space, no escapes) */
static void jb_put(struct jb *j, const char *s, size_t l) {
    if (j->err || j->n + l >= sizeof j->b) { j->err = 1; return; }
    memcpy(j->b + j->n, s, l); j->n += l;
}
static void jb_key(struct jb *j, const char *k) {
    if (j->n > 1) jb_put(j, ",", 1);
    jb_put(j, "\"", 1); jb_put(j, k, strlen(k)); jb_put(j, "\":", 2);
}
void jb_begin(struct jb *j) { j->n = 0; j->err = 0; jb_put(j, "{", 1); }
void jb_int(struct jb *j, const char *k, uint64_t v) {
    char d[24]; int i = 23; d[i] = 0;
    if (v > INT_MAX53) j->err = 1;                                       /* F1 */
    do { d[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    jb_key(j, k); jb_put(j, d + i, strlen(d + i));
}
void jb_str(struct jb *j, const char *k, const char *v) {
    jb_key(j, k); jb_put(j, "\"", 1); jb_put(j, v, strlen(v)); jb_put(j, "\"", 1);
}
void jb_hex(struct jb *j, const char *k, const uint8_t h[32]) { char x[65]; hexenc(h, 32, x); jb_str(j, k, x); }
void jb_raw(struct jb *j, const char *k, const char *v) { jb_key(j, k); jb_put(j, v, strlen(v)); }
int jb_end(struct jb *j) {
    jb_put(j, "}", 1);
    if (j->err || j->n > MAX_BODY) return -1;
    j->b[j->n] = 0;
    return 0;
}

/* ---------------------------------------------------------------- COSE Sig_structure (6.4) */
static size_t bstr_head(uint8_t *h, size_t n) {                         /* K9 bstr_head, RFC 8949 s.3 */
    if (n < 24) { h[0] = (uint8_t)(0x40 | n); return 1; }
    if (n < 0x100) { h[0] = 0x58; h[1] = (uint8_t)n; return 2; }
    if (n < 0x10000) { h[0] = 0x59; h[1] = (uint8_t)(n >> 8); h[2] = (uint8_t)n; return 3; }
    h[0] = 0x5a; h[1] = (uint8_t)(n >> 24); h[2] = (uint8_t)(n >> 16); h[3] = (uint8_t)(n >> 8); h[4] = (uint8_t)n;
    return 5;
}
static size_t tstr(uint8_t *o, const char *s) {                         /* text strings here are < 24 bytes */
    size_t l = strlen(s); o[0] = (uint8_t)(0x60 | l); memcpy(o + 1, s, l); return l + 1;
}
size_t cose_prefix(uint8_t *out, size_t cap, enum role role, enum alg alg, const uint8_t kid[32]) {
    static const char *const ISS[] = {"exp4060-board", "exp4060-board", "exp4060-ground", "exp4060-kat"};
    static const char *const SUB[] = {"receipt", "checkpoint", "mandate", "known-answer"};
    uint8_t prot[96]; size_t n = 0;
    prot[n++] = 0xa4;                                                     /* map of 4, deterministic order */
    prot[n++] = 0x01;                                                     /* 1: alg */
    if (alg == ALG_ED) prot[n++] = 0x32;                                  /* -19 Ed25519 (RFC 9864) */
    else { prot[n++] = 0x38; prot[n++] = 0x30; }                          /* -49 ML-DSA-65 (RFC 9964) */
    prot[n++] = 0x03; n += tstr(prot + n, "application/json");           /* 3: content type */
    prot[n++] = 0x04; prot[n++] = 0x58; prot[n++] = 0x20;                 /* 4: kid, 32-byte bstr */
    memcpy(prot + n, kid, 32); n += 32;
    prot[n++] = 0x0f; prot[n++] = 0xa2;                                   /* 15: CWT claims {1: iss, 2: sub} */
    prot[n++] = 0x01; n += tstr(prot + n, ISS[role]);
    prot[n++] = 0x02; n += tstr(prot + n, SUB[role]);
    uint8_t h[5]; size_t hl = bstr_head(h, n);
    size_t total = 1 + 11 + hl + n + 1;
    if (total > cap) return 0;
    size_t o = 0;
    out[o++] = 0x84;                                                      /* array of 4 */
    out[o++] = 0x6a; memcpy(out + o, "Signature1", 10); o += 10;
    memcpy(out + o, h, hl); o += hl; memcpy(out + o, prot, n); o += n;
    out[o++] = 0x40;                                                      /* external_aad h'' */
    return o;
}
size_t signed_bytes(uint8_t *out, size_t cap, const uint8_t *P, size_t plen, const char *body, size_t blen) {
    uint8_t h[5]; size_t hl = bstr_head(h, blen);
    if (plen + hl + blen > cap) return 0;
    memcpy(out, P, plen); memcpy(out + plen, h, hl); memcpy(out + plen + hl, body, blen);
    return plen + hl + blen;
}

/* ---------------------------------------------------------------- Ed25519 through libcrypto (2.1 tier 1, 8.6) */
EVP_PKEY *ed_from_seed(const uint8_t seed[32]) {
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
}
int ed_pub(EVP_PKEY *k, uint8_t pub[32]) {
    size_t l = 32;
    return (EVP_PKEY_get_raw_public_key(k, pub, &l) == 1 && l == 32) ? 0 : -1;
}
int ed_sign(EVP_PKEY *k, const uint8_t *m, size_t n, uint8_t sig[64]) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); size_t l = 64; int ok = 0;
    if (c && EVP_DigestSignInit(c, NULL, NULL, NULL, k) == 1 && EVP_DigestSign(c, sig, &l, m, n) == 1 && l == 64) ok = 1;
    EVP_MD_CTX_free(c);
    return ok ? 0 : -1;
}
/* 8.6: the pinned key passed rule 1 when it was made; OpenSSL checks S < L and compares encode([S]B-[k]A) with R
 * as bytes (cofactorless), so this call implements rules 2-4 for a pinned key (8.6 last paragraph). */
int ed_verify(const uint8_t pub[32], const uint8_t *m, size_t n, const uint8_t sig[64]) {
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new(); int ok = 0;
    if (k && c && EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) == 1 && EVP_DigestVerify(c, sig, 64, m, n) == 1) ok = 1;
    EVP_MD_CTX_free(c); EVP_PKEY_free(k);
    return ok;
}
