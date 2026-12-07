/* jb_harness.c -- P-J1: the receipt body builder jb_begin / jb_int / jb_str / jb_hex / jb_raw / jb_end of receipt2.c.
 * The proof is inductive, so it covers ANY number of calls in ANY order (jb_put_harness.c proves the one writer,
 * jb_put, for ANY length; this harness proves the 4 callers on keys and values of up to 8 chars from ANY state, so
 * the overflow boundary n0 + len >= 1400 is reached from every n0 < 1400):
 *   base  jb_begin gives n = 1, err = 0;
 *   step  from ANY builder state with n < 1400 (the invariant), ONE call of any of the 4 writers, with any key of
 *         up to KMAX chars and any value of up to VMAX chars, keeps n < 1400, never writes outside b[1400], and once err is set nothing is written;
 *   end   jb_end from any state with n < 1400 returns 0 or -1; 0 implies n <= MAX_BODY (F1), err = 0, the body
 *         ends with '}' and is NUL-terminated inside b. */
#include <string.h>
#include "b05_cbmc.h"
#include "b05_memcpy_stub.h"
#include "receipt2.c"   /* included after the memcpy contract stub, so that its calls use the stub */

enum { KMAX = 8, VMAX = 8 };   /* a first run with VMAX = 1500 ran the SAT solver out of memory (06.12.2026) */

void harness(void) {
    {
        struct jb j;
        jb_begin(&j);
        __CPROVER_assert(j.n == 1 && j.err == 0 && j.b[0] == '{', "P-J1 base: jb_begin");
    }
    {
        struct jb *h = (struct jb *)fresh(sizeof *h);
        __CPROVER_assume(h->n < sizeof h->b);
        size_t n0 = h->n; int err0 = h->err;
        char *k = fresh_str(KMAX);
        int op = nondet_int();
        if (op == 0) jb_int(h, k, nondet_u64());
        else if (op == 1) { char *v = fresh_str(VMAX); jb_str(h, k, v); }
        else if (op == 2) { uint8_t *hh = (uint8_t *)fresh(32); jb_hex(h, k, hh); }
        else { char *v = fresh_str(VMAX); jb_raw(h, k, v); }
        __CPROVER_assert(h->n < sizeof h->b, "P-J1 step: n stays below the buffer size");
        __CPROVER_assert(h->n >= n0, "P-J1 step: n never decreases");
        if (err0) __CPROVER_assert(h->err && h->n == n0, "P-J1 step: after an error nothing more is written");
        B05_REACHED("step");
    }
    {
        struct jb *e = (struct jb *)fresh(sizeof *e);
        __CPROVER_assume(e->n < sizeof e->b);
        int r = jb_end(e);
        __CPROVER_assert(r == 0 || r == -1, "P-J1 end: jb_end returns 0 or -1");
        __CPROVER_assert(e->n < sizeof e->b, "P-J1 end: n stays below the buffer size");
        if (r == 0) {
            __CPROVER_assert(e->err == 0 && e->n >= 1 && e->n <= MAX_BODY, "P-J1 end: an accepted body is at most MAX_BODY");
            __CPROVER_assert(e->b[e->n - 1] == '}' && e->b[e->n] == 0, "P-J1 end: closed and NUL-terminated");
            B05_REACHED("jb_end accepted");
        }
    }
    B05_REACHED("end");
}
