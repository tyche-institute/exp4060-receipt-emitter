/* b05_cbmc.h -- shared helpers of the B05 proof harnesses (exp4060 receipt emitter, format 2).
 * Bet B05 of "Tyche 2027"; written 05.12.2026. Research code on test keys; nothing here is flight code.
 *
 * fresh(n)      a new heap object of EXACTLY n bytes with unconstrained content. Any read or write at index >= n
 *               is reported by the bounds and pointer checks, which a larger fixed array would hide.
 * B05_REACHED   with -DB05_SANITY this is an assertion that MUST FAIL: it shows that the harness reaches the point
 *               under its assumptions, so a green run is not green because the assumptions contradict each other. */
#ifndef B05_CBMC_H
#define B05_CBMC_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#ifndef __CPROVER__
#define __CPROVER_assume(x) ((void)0)
#define __CPROVER_assert(x, m) ((void)(x))
#endif

size_t nondet_size_t(void);
int nondet_int(void);
uint8_t nondet_u8(void);
char nondet_char(void);
uint64_t nondet_u64(void);

static inline void *fresh(size_t n) {
    void *p = malloc(n);
    __CPROVER_assume(p != NULL);
    return p;
}
/* any NUL-terminated string of length <= maxlen (an object of maxlen + 1 bytes whose last byte is NUL; the
 * content is unconstrained, so the string may end anywhere before) */
static inline char *fresh_str(size_t maxlen) {
    char *s = (char *)fresh(maxlen + 1);
    s[maxlen] = 0;
    return s;
}

#ifdef B05_SANITY
#define B05_REACHED(tag) __CPROVER_assert(0, "SANITY " tag ": this assertion must FAIL (the point is reachable)")
#else
#define B05_REACHED(tag) ((void)0)
#endif

/* independent character classes (SPEC-v0.3 section 1), written from the text, not copied from the program */
static inline int spec_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
static inline int spec_digit(char c) { return c >= '0' && c <= '9'; }
static inline int spec_lower(char c) { return c >= 'a' && c <= 'z'; }
static inline int spec_upper(char c) { return c >= 'A' && c <= 'Z'; }
static inline int spec_name(char c) { return spec_lower(c) || spec_digit(c) || c == '_'; }
static inline int spec_arg(char c) { return spec_lower(c) || spec_upper(c) || spec_digit(c) || c == '_' || c == '.' || c == '-'; }
static inline int spec_label(char c) { return spec_lower(c) || spec_digit(c) || c == '-'; }
static inline int spec_mlv(char c) { return c == 'v' || c == 'i' || c == 'c' || c == 't' || c == '-'; }
static inline int spec_b64u(char c) { return spec_lower(c) || spec_upper(c) || spec_digit(c) || c == '-' || c == '_'; }

#endif
