/* b05_memcpy_stub.h -- used by the 2 body-builder proofs only (jb_put_harness.c, jb_harness.c), included BEFORE
 * receipt2.c. memcpy is the C library's; what the program owes it is that both ranges lie inside their objects.
 * The stub asserts exactly that and copies only 1-byte calls (the closing brace of jb_end), so the solver does not
 * have to encode a copy of symbolic length at a symbolic offset (2 first runs with the real copy took 13-17 GB of
 * memory each and were stopped on 06.12.2026). */
#ifndef B05_MEMCPY_STUB_H
#define B05_MEMCPY_STUB_H
#include <string.h>
static inline void *b05_memcpy(void *d, const void *s, size_t l) {
    __CPROVER_assert(l == 0 || __CPROVER_w_ok(d, l), "memcpy contract: the destination range is inside its object");
    __CPROVER_assert(l == 0 || __CPROVER_r_ok(s, l), "memcpy contract: the source range is inside its object");
    if (l == 1) *(char *)d = *(const char *)s;
    return d;
}
#define memcpy(d, s, l) b05_memcpy((d), (s), (l))
#endif
