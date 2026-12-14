/* refine_common.c -- the replay of a contract stub against the function it stands for (rows refine-*, version 1.4.0).
 * Included by every refine_*_harness.c: after b05_cbmc.h and BEFORE the file that holds the stub under test.
 * Research code on test keys; nothing here is flight code.
 *
 * What a refinement row shows. A caller's proof replaces a function F by a stub S. That is sound if, in every state in
 * which S accepts the call, every result of F is a result that S can give. A row refine-<F> shows it for one stub:
 *   1. the harness makes any state and ASSUMES the precondition of S, by running the text of S in mode PRE: there the
 *      assertions of S are assumptions, its own assumptions are skipped, and its choices are fixed (1, 0 and 0). In all
 *      9 stub texts every assertion comes before the first choice, so the call assumes the whole precondition. What S
 *      writes in this call is written (a stub may make its outputs unconstrained before its first branch): the harness
 *      runs the call on copies, or makes its copies after it, so that F starts in the state in which the precondition
 *      was assumed;
 *   2. it runs the real F;
 *   3. it REPLAYS the text of S on a copy of the first state in mode CHECK: the nondeterministic choices of S are
 *      taken from what F did, and every assumption of S is an assertion;
 *   4. it asserts that the replay returns what F returned and leaves every object as F left it.
 * If 3 and 4 hold in every state, the choices of 3 are a run of S that ends exactly as F ended: the result of F is one
 * of the results of S. Whatever the harness feeds as choices, a wrong choice can only make an assertion fail.
 * The text of S is the text that the other rows use: it is included, not copied.
 *
 * What a row does NOT show: that F computes the right value. A stub that lets its function return any 0 or 1, or store
 * any number up to a bound, is satisfied by a function that returns the wrong one. What F computes is the claim of the
 * row of F; a refinement row shows that the callers were told no more than F keeps.
 *
 * How the text of S is steered. The macros at the end of this file change, in every file included after it:
 *   __CPROVER_assert        mode PRE: an assumption; otherwise as it is
 *   __CPROVER_assume        mode CHECK: an assertion ("REFINE replay: ..."); mode PRE: nothing; otherwise as it is
 *   nondet_int, nondet_u64, nondet_u16 (b05_nd16 calls it)    mode CHECK: the next choice of the harness (for
 *                           nondet_int 0 or 1, which is how all 9 stub texts use it; a stub that needed another value
 *                           would fail its row); mode PRE: 1, 0 and 0; otherwise as they are
 *   __CPROVER_havoc_slice   mode CHECK: the bytes that F left in that slice; otherwise as it is
 * A stub that makes an object unconstrained through a local without a value ("struct scan xs; *sc = xs;") gets, in its
 * harness, a macro for that local: in mode CHECK the local reads what F left in the object, otherwise an unconstrained
 * value, as the text says.
 * These are all the sources of nondeterminism of the 9 stub texts. Another source (nondet_size_t, a local without a
 * macro) would stay free in the replay; the row could then fail where it should pass, never pass where it should fail.
 * b05_rf_mode is B05_RF_NORMAL except inside the calls of the stub under test (the calls of step 1: 1, or 16 for the 2
 * stubs of int_value; and the 1 call of step 3), so every other stub and model of the same file behaves as in the
 * other rows. The property list of a refine row shows the assertion "REFINE replay: this assumption of the stub holds
 * ..." also inside the other stubs of the file; they are never run in mode CHECK.
 *
 * Limits, the same in every refine row:
 *   - each pointer argument points to the start of an object of its own (no pointer into the middle of an object, no 2
 *     arguments in 1 object, unless the harness says so);
 *   - what is compared: an output object at 1 arbitrary byte offset, so at every offset, or member by member; an input
 *     object at 1 arbitrary byte against its value before the call. Data behind a pointer that is a member of such an
 *     object is not compared (in these harnesses such a pointer is unconstrained, so a write through it fails a
 *     pointer check);
 *   - data that is not reached through an argument is not compared. In the proof build receipt2.c, store2.c and
 *     mandate2.c define no writable object at file scope (the 3 variables of the test hooks of store2.c are compiled
 *     out; the 2 static buffers of log_scan reach scan_chunk as arguments), which leaves errno (strtoull) and the
 *     internal state of libcrypto (sha256 in parse_line; a stub without state in the proofs);
 *   - a precondition that the callers establish at a witness offset is assumed at every offset (the harness says
 *     where);
 *   - the function runs with the stubs of its own callees and with its loops replaced by their invariants, as in the
 *     row of the function: a row shows that S allows what F does in that setting;
 *   - a row compares the results of the runs of F that end (its loops are unwound with unwinding assertions or carry
 *     a measure, as in the row of the function). */
#ifndef B05_REFINE_COMMON_C
#define B05_REFINE_COMMON_C
#include <string.h>
#include "b05_cbmc.h"

enum { B05_RF_NORMAL = 0, B05_RF_PRE = 1, B05_RF_CHECK = 2 };
int b05_rf_mode;

/* the builtin and the nondet functions as they are, for the wrappers below (defined before the macros) */
uint16_t nondet_u16(void);
void b05_rf_raw_assume(_Bool c) { __CPROVER_assume(c); }

/* the choices of the replay, in the order in which the text of the stub asks for them */
enum { B05_RF_CHOICES = 4 };
uint64_t b05_rf_choice[B05_RF_CHOICES];
int b05_rf_given, b05_rf_taken;
uint64_t b05_rf_next(void) {
    __CPROVER_assert(b05_rf_taken < b05_rf_given, "REFINE replay: the stub asks for no more choices than the harness gives");
    uint64_t v = b05_rf_choice[b05_rf_taken < B05_RF_CHOICES ? b05_rf_taken : 0];
    b05_rf_taken++;
    return v;
}
int b05_rf_nondet_int(void) { return b05_rf_mode == B05_RF_CHECK ? (int)(b05_rf_next() != 0) : b05_rf_mode == B05_RF_PRE ? 1 : nondet_int(); }
uint64_t b05_rf_nondet_u64(void) { return b05_rf_mode == B05_RF_CHECK ? b05_rf_next() : b05_rf_mode == B05_RF_PRE ? 0 : nondet_u64(); }
uint16_t b05_rf_nondet_u16(void) {
    if (b05_rf_mode == B05_RF_PRE) return 0;
    if (b05_rf_mode != B05_RF_CHECK) return nondet_u16();
    uint64_t v = b05_rf_next();
    __CPROVER_assert(v <= 65535, "REFINE replay: the value that the real function gave is one that a 16-bit choice of the stub can take");
    return (uint16_t)v;
}
/* the one slice that the stub under test may havoc: where (in the copy), how long, and where the real function left
 * its bytes */
void *b05_rf_slice; const void *b05_rf_slice_real; size_t b05_rf_slice_len;
void b05_rf_havoc_slice(void *p, size_t n) {
    if (b05_rf_mode != B05_RF_CHECK) { __CPROVER_havoc_slice(p, n); return; }
    __CPROVER_assert(p == b05_rf_slice && n == b05_rf_slice_len, "REFINE replay: the stub havocs the slice that the harness names");
    if (n > 0) memcpy(p, b05_rf_slice_real, n);
}

/* the first statement of every refine harness: a row with a loop contract starts with every writable file-scope
 * variable unconstrained (the contract step of goto-instrument 6.11.0 does it; the classic engine says so with
 * "Adding nondeterministic initialization of static/global variables", DFCC prints nothing), so the state of the
 * replay is set here */
#define B05_RF_START() (b05_rf_mode = B05_RF_NORMAL, b05_rf_given = 0, b05_rf_taken = 0, b05_rf_slice = 0, b05_rf_slice_real = 0, b05_rf_slice_len = 0)
/* the special calls of the stub under test (steps 1 and 3); an assumption of the harness itself */
#define B05_RF_BEGIN_PRE() (b05_rf_mode = B05_RF_PRE)
#define B05_RF_BEGIN_CHECK() (b05_rf_taken = 0, b05_rf_mode = B05_RF_CHECK)
#define B05_RF_END() (b05_rf_mode = B05_RF_NORMAL)
#define B05_RF_ASSUME(c) b05_rf_raw_assume(c)
/* byte k of 2 objects of n bytes is the same; k is arbitrary, so every byte is */
#define B05_RF_SAME(a, b, n, msg) do { size_t b05_rf_k = nondet_size_t(); \
        if (b05_rf_k < (size_t)(n)) __CPROVER_assert(((const unsigned char *)(a))[b05_rf_k] == ((const unsigned char *)(b))[b05_rf_k], msg); } while (0)

#define __CPROVER_assert(c, msg) do { if (b05_rf_mode == B05_RF_PRE) b05_rf_raw_assume(c); else __CPROVER_assert(c, msg); } while (0)
#define __CPROVER_assume(c) do { if (b05_rf_mode == B05_RF_CHECK) __CPROVER_assert(c, "REFINE replay: this assumption of the stub holds for what the real function did: " #c); \
        else if (b05_rf_mode == B05_RF_NORMAL) __CPROVER_assume(c); } while (0)
#define __CPROVER_havoc_slice(p, n) b05_rf_havoc_slice((p), (n))
#define nondet_int b05_rf_nondet_int
#define nondet_u64 b05_rf_nondet_u64
#define nondet_u16 b05_rf_nondet_u16
#endif
