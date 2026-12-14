/* inlined-contract-loop.c -- H-30 (docs/tool-notes/README.md): a loop that goto-instrument has replaced by its
 * invariant can be left, in a caller, as a loop of 2 passes. Whether it is left depends on the order in which
 * goto-instrument meets the 2 functions. CBMC 6.11.0. Research code; nothing here is flight code. */
int nondet_int(void);

static int count(int n) {
    int i = 0;
    while (i < n)
        __CPROVER_loop_invariant(0 <= i && i <= n)
        __CPROVER_decreases(n - i)
    {
        i++;
    }
    return i;
}

/* the caller holds 1 backward jump of its own (a do-while that runs once), so goto-instrument inlines count into it */
void with_jump(void) {
    int n = nondet_int(), seen = 0;
    __CPROVER_assume(n >= 0 && n <= 1000);
    do { seen++; } while (0);
    __CPROVER_assert(count(n) == n, "count gives n");
}

void entry(void) { with_jump(); }
