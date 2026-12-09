/* receipt2.h -- receipt v2: grammars (hand-written matchers, S17), body builders, COSE signed bytes (6.4),
 * Ed25519 via the image libcrypto, hex/base64url tables. Section numbers: SPEC-v0.3.md revision 3. */
#ifndef RECEIPT2_H
#define RECEIPT2_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

/* ---------- small helpers ---------- */
void sha256(const void *p, size_t n, uint8_t out[32]);
void hexenc(const uint8_t *in, size_t n, char *out);              /* lower-case, NUL-terminated */
int  hexdec(const char *in, size_t nbytes, uint8_t *out);         /* table decode of [0-9a-f] only; 0 ok, -1 bad */
int  b64u_dec(const char *in, size_t nchars, uint8_t *out);       /* RFC 4648 s.5 table decode, no padding */
void b64u_enc(const uint8_t *in, size_t n, char *out);            /* n multiple of 3; NUL-terminated */
extern const uint8_t Z32[32];

/* ---------- closed grammars (S17: whole-string, hand-written; never regcomp) ---------- */
enum vkind {
    V_INT,      /* 0|[1-9][0-9]{0,15} */
    V_H64,      /* "[0-9a-f]{64}" */
    V_LIT2,     /* 2 */
    V_B01,      /* [01] */
    V_PQD,      /* [0-3] */
    V_ENUM,     /* "(a|b|...)" from a NULL-terminated list */
    V_LABEL,    /* "[a-z0-9-]{0,24}" */
    V_MLV,      /* "[vict-]{2}" */
    V_NAME,     /* "[a-z0-9_]{1,32}" */
    V_NAMEDASH, /* "([a-z0-9_]{1,32}|-)" */
    V_ARG,      /* "[A-Za-z0-9_.-]{1,64}" */
    V_ID,       /* "[A-Za-z0-9_.-]{1,32}" */
    V_ACTIONS,  /* \[("[a-z0-9_]{1,32}"(,"[a-z0-9_]{1,32}"){0,15})?\] */
    V_EXPLIT    /* "exp4060" */
};
struct gfield { const char *key; enum vkind kind; const char *const *opts; };
struct gspan { size_t off, len; };   /* value bytes; for quoted kinds, inside the quotes */
/* matches s[0..n) against { "k1":v1,"k2":v2,... } exactly; returns 1 on match and fills sp[i] */
int gram_match(const char *s, size_t n, const struct gfield *f, int nf, struct gspan *sp);
int int_value(const char *s, const struct gspan *sp, uint64_t *v);  /* 0 ok, -1 above 2^53-1 */
/* the V_ACTIONS array at s[*p]: number of names (0..16) and their spans, *p past ']'; -1 if it does not match (S-1) */
int actions_split(const char *s, size_t n, size_t *p, struct gspan names[16]);

/* ---------- receipt types (6.2) ---------- */
enum rtype { T_RUN_START, T_CHECK, T_INTENT, T_OUTCOME, T_REFUSAL, T_RUN_END, T_FAULT, T_NTYPES };
extern const char *const RTYPE_NAME[T_NTYPES];
enum alg { ALG_ED = 0, ALG_ML = 1 };

struct rline {                 /* what the start-up scan needs from one parsed line (7.2 steps 2-3) */
    enum rtype type;
    enum alg form;             /* algorithm of the signature form (6.1) */
    const char *body; size_t blen;
    const char *sig;  size_t slen;
    uint64_t seq, mseq, iseq, kgen;
    char prev[65], mandate[65], mlk[65];
    char reason[24], role[8], decision[8];
    int  alg_field;            /* ALG_ED / ALG_ML from the "alg" member */
};
/* 6.1 + 6.2: split at the last space, signature form, type by suffix, whole-string grammar, INT <= 2^53-1
 * and body <= MAX_BODY (F1), F2-F6. Returns 0 if the line (without LF) matches a v2 grammar. */
int receipt_parse(const char *line, size_t n, struct rline *r);

/* ---------- body builder ---------- */
struct jb { char b[1400]; size_t n; int err; };
void jb_begin(struct jb *j);
void jb_int(struct jb *j, const char *k, uint64_t v);
void jb_str(struct jb *j, const char *k, const char *v);           /* v already within its grammar */
void jb_hex(struct jb *j, const char *k, const uint8_t h[32]);
void jb_raw(struct jb *j, const char *k, const char *v);           /* unquoted literal (v 2, [01]) */
int  jb_end(struct jb *j);                                         /* 0 ok; -1 overflow or > MAX_BODY (F1) */

/* ---------- COSE signed bytes (6.4) ---------- */
enum role { R_RECEIPT, R_CHECKPOINT, R_MANDATE, R_KAT };
/* constant prefix P for (role, alg, kid); returns its length (97..101), 0 on error */
size_t cose_prefix(uint8_t *out, size_t cap, enum role role, enum alg alg, const uint8_t kid[32]);
/* signed bytes = P || h(len(BODY)) || BODY; returns total length, 0 if cap too small */
size_t signed_bytes(uint8_t *out, size_t cap, const uint8_t *P, size_t plen, const char *body, size_t blen);

/* ---------- Ed25519 (image libcrypto) ---------- */
EVP_PKEY *ed_from_seed(const uint8_t seed[32]);
int ed_pub(EVP_PKEY *k, uint8_t pub[32]);
int ed_sign(EVP_PKEY *k, const uint8_t *m, size_t n, uint8_t sig[64]);        /* 0 ok */
int ed_verify(const uint8_t pub[32], const uint8_t *m, size_t n, const uint8_t sig[64]);  /* 1 valid */

#endif
