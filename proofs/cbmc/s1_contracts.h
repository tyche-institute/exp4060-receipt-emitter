/* s1_contracts.h -- S-1 (bet B05, 08.12.2026; src/v2 since lab revision 15): the contract of actions_split() of receipt2.c,
 * and the contract stubs that the S-1 proofs use. Include it after b05_modular.h, receipt2.c and mandate2.c.
 * Research code on test keys; nothing here is flight code.
 *
 * actions_split(s, n, p, names), p0 = *p before the call, p1 = *p after it:
 *   success, r = number of names >= 0:
 *     arithmetic (b05_as_arith, no byte read): 0 <= r <= 16; p0 < p1 <= n; r == 0: p1 == p0 + 2; r > 0: the names
 *       follow each other -- names[0].off == p0 + 2, names[i].off == names[i-1].off + names[i-1].len + 3,
 *       p1 == names[r-1].off + names[r-1].len + 2 -- and 1 <= names[i].len <= 32;
 *     bytes (b05_as_bytes): s[p0] == '[' and s[p1-1] == ']'; the byte at ARRAY offset b05_wit_k, if inside, is one of
 *       [a-z0-9_",[]] (the class that b05_value_char gives V_ACTIONS); for the WITNESS NAME j = b05_wit_field, if
 *       j < r: the quotes around it, the byte after its closing quote (',' or, for the last name, ']'), and its byte
 *       at offset b05_wit_k, if inside, is in [a-z0-9_].
 *     j and k are arbitrary, so together: the span is exactly \[("name"(,"name"){0,15})?\] (SPEC 4.2 row 1, the
 *     V_ACTIONS grammar of receipt2.h) and names[] are the bounds of its names. This is the structure that the old
 *     contract of value(V_ACTIONS) stated as one walk over the array (b05_actions_wellformed), now in witness form.
 *   failure: r == -1 and *p unchanged (names[] may be partly written).
 */
#ifndef S1_CONTRACTS_H
#define S1_CONTRACTS_H
#include "b05_modular.h"


static inline int b05_actions_byte(char c) { return spec_name(c) || c == '"' || c == ',' || c == '[' || c == ']'; }

static inline int b05_as_arith(size_t n, size_t p0, size_t p1, int r, const struct gspan *nm) {
    if (!(r >= 0 && r <= 16 && p0 < n && p1 <= n && p1 > p0)) return 0;
    if (r == 0) return p1 == p0 + 2;
    for (int i = 0; i < 16; i++) {                    /* every sum below uses spans already checked: no wrap */
        if (i >= r) break;
        size_t want = i == 0 ? p0 + 2 : nm[i - 1].off + nm[i - 1].len + 3;
        if (nm[i].off != want || nm[i].len < 1 || nm[i].len > 32) return 0;
    }
    return p1 == nm[r - 1].off + nm[r - 1].len + 2;
}
/* only after b05_as_arith holds (every index below is then inside s[p0 .. p1)) */
static inline int b05_as_bytes(const char *s, size_t p0, size_t p1, int r, const struct gspan *nm) {
    if (s[p0] != '[' || s[p1 - 1] != ']') return 0;
    if (b05_wit_k < p1 - p0 && !b05_actions_byte(s[p0 + b05_wit_k])) return 0;
    if (b05_wit_field >= 0 && b05_wit_field < r) {
        const struct gspan *d = &nm[b05_wit_field];
        if (s[d->off - 1] != '"' || s[d->off + d->len] != '"') return 0;
        if (s[d->off + d->len + 1] != (b05_wit_field + 1 == r ? ']' : ',')) return 0;
        if (b05_wit_k < d->len && !spec_name(s[d->off + b05_wit_k])) return 0;
    }
    return 1;
}

/* ghost copy of the last successful split (the M proof reads it to name the span of each action) */
struct gspan b05_as_ghost[16];
int b05_as_ghost_r;

/* ---- actions_split(): proof AS (s1_split_harness.c). Asserts the precondition of that proof; returns any result the
 * contract allows. An entry of names[] either keeps its value or gets a new one (on failure, and beyond r on success,
 * the real function writes some entries and leaves the rest), so the stub allows both. */
int b05_actions_split_stub(const char *s, size_t n, size_t *p, struct gspan names[16]) {
    __CPROVER_assert(n <= MAX_RLINE, "stub actions_split: precondition n <= MAX_RLINE");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(s, n), "stub actions_split: precondition s[0..n) readable");
    __CPROVER_assert(__CPROVER_w_ok(names, 16 * sizeof *names), "stub actions_split: precondition room for 16 spans");
    size_t p0 = *p;
    for (int i = 0; i < 16; i++)
        if (nondet_int()) { names[i].off = b05_nd16(); names[i].len = b05_nd16(); }
    if (nondet_int()) return -1;
    int r = nondet_int();
    size_t p1 = b05_nd16();
    __CPROVER_assume(b05_as_arith(n, p0, p1, r, names));
    __CPROVER_assume(b05_as_bytes(s, p0, p1, r, names));
    for (int i = 0; i < 16; i++) b05_as_ghost[i] = names[i];
    b05_as_ghost_r = r;
    *p = p1;
    return r;
}

/* ---- the stubs below serve the M proof (s1_mandate_harness.c) */
#ifdef MANDATE2_H
const struct mandate *b05_m;     /* the mandate of the M proof (set by its harness) */
#endif

/* int_value(): row int_value-full proves it on a span of 1..16 digits at any offset of an object of exactly
 * n <= MAX_RLINE bytes that starts at s. An object of exactly off + len bytes is one of those, so int_value reads
 * only s[off .. off+len): the larger object here (the bundle) is covered when off + len <= MAX_RLINE. */
int b05_int_value_stub_s1(const char *s, const struct gspan *sp, uint64_t *v) {
    __CPROVER_assert(sp->len >= 1 && sp->len <= 16, "stub int_value: precondition 1..16 digits");
    __CPROVER_assert(__CPROVER_POINTER_OFFSET(s) == 0 && sp->off + sp->len <= MAX_RLINE && __CPROVER_r_ok(s + sp->off, sp->len),
                     "stub int_value: precondition the span is readable and ends within MAX_RLINE bytes of the object start");
    if (b05_wit_k < sp->len)
        __CPROVER_assert(spec_digit(s[sp->off + b05_wit_k]), "stub int_value: precondition every byte of the span is a digit (witness)");
    uint64_t x = nondet_u64();
    __CPROVER_assume(x <= 9999999999999999ull);
    *v = x;
    return x > INT_MAX53 ? -1 : 0;
}

/* hexdec(): rows hex-32 and hex-64 of proofs.tsv prove it with buffers of exactly 2*nbytes and nbytes bytes (reads
 * only in[0..2*nbytes), writes only out[0..nbytes)). Its result does not matter to P-M1: 0 or -1, out arbitrary. */
int b05_hexdec_stub(const char *in, size_t nbytes, uint8_t *out) {
    __CPROVER_assert(nbytes == 32 || nbytes == 64, "stub hexdec: precondition nbytes is 32 or 64 (rows hex-32, hex-64)");
    __CPROVER_assert(__CPROVER_r_ok(in, 2 * nbytes), "stub hexdec: precondition in[0..2*nbytes) readable");
    __CPROVER_assert(__CPROVER_w_ok(out, nbytes), "stub hexdec: precondition out[0..nbytes) writable");
    __CPROVER_havoc_slice(out, nbytes);
    return nondet_int() ? 0 : -1;
}

/* memchr(): C library (tier C of property-list.md, like libcrypto; CBMC 6.11.0 has no body for it). The program owes
 * it s[0..n) readable; it returns NULL or a pointer to a byte c inside s[0..n). */
void *b05_memchr_stub(const void *s, int c, size_t n) {
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(s, n), "libc contract: memchr may read s[0..n)");
    if (nondet_int()) return NULL;
    size_t i = b05_nd16();
    __CPROVER_assume(i < n && ((const unsigned char *)s)[i] == (unsigned char)c);
    return (void *)((const unsigned char *)s + i);
}

/* memcpy(): C library. The program owes it both ranges inside their objects (asserted). This model writes exactly
 * d[0..l) (havoc of that slice), and at the WITNESS offset b05_wit_k it copies the source byte: every conclusion that
 * rests on the copy is drawn at that one arbitrary offset, so it holds at every offset, and the formula does not hold a
 * copy of symbolic length at a symbolic offset (the cost noted in b05_memcpy_stub.h). */
void *b05_memcpy_s1(void *d, const void *s, size_t l) {
    __CPROVER_assert(l == 0 || __CPROVER_w_ok(d, l), "memcpy contract: the destination range is inside its object");
    __CPROVER_assert(l == 0 || __CPROVER_r_ok(s, l), "memcpy contract: the source range is inside its object");
    if (l == 0) return d;
#ifdef MANDATE2_H
    /* a copy into a name row of the mandate stays inside that row: CBMC checks the range above only against the whole
     * object (README, H-28) */
    if (b05_m && __CPROVER_same_object(d, b05_m) && (char *)d >= &b05_m->act[0][0] && (char *)d < &b05_m->act[0][0] + sizeof b05_m->act)
        __CPROVER_assert(((size_t)((char *)d - &b05_m->act[0][0])) % 33 + l <= 33,
                         "memcpy model of the M proof: a copy into a name row stays inside its 33 bytes");
#endif
    __CPROVER_havoc_slice(d, l);
    if (b05_wit_k < l) __CPROVER_assume(((char *)d)[b05_wit_k] == ((const char *)s)[b05_wit_k]);
    return d;
}

#ifdef MANDATE2_H   /* the 2 stubs of mandate2.c helpers need struct mandate */
/* bytewise_less(): proof BL (s1_aux_harness.c -DPART=1): on 2 rows of 33 bytes whose byte 32 is NUL it reads only
 * those rows, returns 0 or 1, and agrees with the definition of the strict bytewise order. Ghost: the result for the
 * pair (act[j-1], act[j]) of the witness action j = b05_wit_field of the mandate b05_m (set by the M harness). */
int b05_bl_pair = -1;
int b05_bytewise_less_stub(const char *a, const char *b) {
    __CPROVER_assert(__CPROVER_r_ok(a, 33) && __CPROVER_r_ok(b, 33) && a[32] == 0 && b[32] == 0,
                     "stub bytewise_less: precondition 2 rows of 33 bytes, byte 32 NUL (proof BL)");
    int r = nondet_int() ? 1 : 0;
    if (b05_m && b05_wit_field >= 1 && b05_wit_field < 16 && a == b05_m->act[b05_wit_field - 1] && b == b05_m->act[b05_wit_field])
        b05_bl_pair = r;
    return r;
}

/* mandate_lists(): proof ML (s1_aux_harness.c -DPART=2): memory and a result 0 or 1 when 0 <= nact <= 16, byte 32 of
 * every name is NUL, and nl = strlen(name) <= 32. */
int b05_mandate_lists_stub(const struct mandate *m, const char *name, size_t nl) {
    __CPROVER_assert(m->nact >= 0 && m->nact <= 16, "stub mandate_lists: precondition 0 <= nact <= 16 (proof ML)");
    for (int i = 0; i < 16; i++)
        __CPROVER_assert(m->act[i][32] == 0, "stub mandate_lists: precondition byte 32 of every name is NUL (proof ML)");
    __CPROVER_assert(nl <= 32 && __CPROVER_r_ok(name, nl + 1) && strlen(name) == nl,
                     "stub mandate_lists: precondition nl = strlen(name) <= 32 (proof ML)");
    return nondet_int() ? 1 : 0;
}
#endif
#endif
