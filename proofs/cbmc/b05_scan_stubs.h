/* b05_scan_stubs.h -- contract stubs for the start-up scan proofs (P-S6): receipt_parse() as P-R6 proves it, and
 * parse_line() as parseline_harness.c proves it. Bet B05, 06.12.2026. Include after store2.c and receipt2.c; the calls
 * are swapped by goto-instrument --replace-calls (the source is not edited). Every stub asserts the precondition of the
 * function it stands for, and assumes no more than that function's own proof shows. */
#ifndef B05_SCAN_STUBS_H
#define B05_SCAN_STUBS_H
/* ---- the long-run condition of the start-up scan: after a chunk of n bytes that starts with ll0 bytes after the last
 * line feed, more than 2^32 - 1 bytes may follow the last line feed. The same expression in every machine model. The
 * contract stub of scan_chunk() sets its ghost by it (s2_logscan_harness.c), and row scan_chunk-old-ll32-run-below-2e32
 * assumes its negation (s2_chunk_harness.c), so the 2 sides of the argument are one expression. */
#define B05_LONG_RUN(ll0, n) ((uint64_t)(ll0) + (uint64_t)(n) > 4294967295ull)
/* ---- receipt_parse(): what P-R6 proves (receipt_parse_harness.c, rows receipt_parse-t0 .. t7). P-R6 runs on an object
 * of exactly n bytes, so receipt_parse reads only line[0..n): the larger buffers here (line[], sc->last) are covered.
 * The hex facts of P-R6 are not assumed (assuming less is sound; parse_line does not need them). */
int b05_receipt_parse_stub(const char *line, size_t n, struct rline *r) {
    __CPROVER_assert(n <= MAX_RLINE, "stub receipt_parse: precondition n <= MAX_RLINE");
    __CPROVER_assert(n == 0 || __CPROVER_r_ok(line, n), "stub receipt_parse: line[0..n) readable");
    __CPROVER_assert(__CPROVER_w_ok(r, sizeof *r), "stub receipt_parse: room for the result");
    struct rline x;                              /* unconstrained */
    *r = x;
    if (nondet_int()) return -1;
    /* the lengths first: b05_rline_split forms line + blen + 1, which stays inside the n-byte line only once
     * blen + 1 + slen == n is known (assuming it first adds nothing that the split itself does not say) */
    __CPROVER_assume(r->blen <= MAX_BODY && (r->slen == 128 || r->slen == 4412) && r->blen + 1 + r->slen == n);
    __CPROVER_assume(b05_rline_split(line, n, r) && b05_rline_fields(r));
    return 0;
}

/* ---- parse_line(): what parseline_harness.c proves (row parse_line). On -1 it has written nothing (receipt_parse
 * refused the line, and that is its first statement); on 0 it has counted one more line, recorded its length and a
 * seq <= 2^53-1, kept sc->size, and may have changed anything else in *sc, *cur, prevhash and *linkbad (all made
 * unconstrained here). */
int b05_parse_line_stub(struct scan *sc, const char *line, size_t len, uint8_t prevhash[32], uint64_t *prevseq,
                        int *linkbad, struct bstate *cur) {
    __CPROVER_assert(len <= MAX_RLINE - 1, "stub parse_line: precondition len <= MAX_RLINE - 1");
    __CPROVER_assert(len == 0 || __CPROVER_r_ok(line, len), "stub parse_line: precondition line[0..len) readable");
    __CPROVER_assert(*prevseq <= INT_MAX53, "stub parse_line: precondition *prevseq <= 2^53-1 (parse_line adds 1)");
    __CPROVER_assert(sc->nlines < UINT64_MAX, "stub parse_line: precondition nlines + 1 does not wrap");
    __CPROVER_assert(__CPROVER_w_ok(sc, sizeof *sc) && __CPROVER_w_ok(prevhash, 32) && __CPROVER_w_ok(linkbad, sizeof *linkbad) &&
                     __CPROVER_w_ok(cur, sizeof *cur), "stub parse_line: precondition its outputs are writable");
    if (nondet_int()) return -1;
    uint64_t n0 = sc->nlines, sz0 = sc->size;
    struct scan xs; struct bstate xc; uint8_t xh[32]; int xl;     /* unconstrained */
    *sc = xs; *cur = xc; memcpy(prevhash, xh, 32); *linkbad = xl;
    __CPROVER_assume(sc->nlines == n0 + 1 && sc->lastlen == len);
    __CPROVER_assume(sc->size == sz0);          /* row parse_line asserts "P-S6 parse_line keeps sc->size" */
    uint64_t q = nondet_u64();
    __CPROVER_assume(q <= INT_MAX53);
    *prevseq = q;
    return 0;
}
#endif
