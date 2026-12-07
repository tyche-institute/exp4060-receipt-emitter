/* emitter_statics_harness.c -- P-E1: well_formed(), dec10(), arg_ok() (with is_name, is_arg) of emitter2.c.
 * emitter2.c is included because these functions are static; its main() is not the entry point of the proof.
 *   well_formed: memory on any buffer of n <= MAX_LINE + 8 bytes (exactly n bytes long), name[33], arg[65];
 *                n > MAX_LINE is refused; an accepted line is EXACTLY name SP arg LF with name in [a-z0-9_]{1,32}
 *                and arg in [A-Za-z0-9_.-]{1,64} (whole string: nothing skipped, nothing left over);
 *   arg_ok:      memory for each of the 4 names it knows and any argument in [A-Za-z0-9_.-]{1,64}, any mandate;
 *                returns 0 or 1 (an unknown name: 0);
 * 3 runs: -DPART=1 well_formed, -DPART=2 arg_ok (with dec10 inside), -DPART=3 dec10 alone.
 *   dec10:       memory on any buffer; an accepted number has 1..10 digits, no leading zero unless it is "0",
 *                and its value is at most 9999999999 (no wrap: the unsigned overflow check is on). */
#include "b05_cbmc.h"
#include "emitter2.c"

static const char *const NAMES[] = {"hash_file", "write_file", "sdr_request", "known_answer", "sdr_requesx"};

void harness(void) {
#if PART == 1
    {
        size_t n = nondet_size_t();
        __CPROVER_assume(n <= MAX_LINE + 8);
        char *s = (char *)fresh(n);
        char *name = (char *)fresh(33), *arg = (char *)fresh(65);
        int ok = well_formed(s, n, name, arg);
        __CPROVER_assert(ok == 0 || ok == 1, "P-E1 well_formed returns 0 or 1");
        if (n > MAX_LINE) __CPROVER_assert(!ok, "P-E1 a line above MAX_LINE is refused");
        if (ok) {
            size_t nl = strlen(name), al = strlen(arg);
            __CPROVER_assert(nl >= 1 && nl <= 32, "P-E1 name has 1..32 chars");
            __CPROVER_assert(al >= 1 && al <= 64, "P-E1 arg has 1..64 chars");
            __CPROVER_assert(nl + 1 + al + 1 == n, "P-E1 whole string: name SP arg LF, nothing else");
            __CPROVER_assert(s[nl] == ' ' && s[n - 1] == '\n', "P-E1 one space, one final LF");
            for (size_t i = 0; i < nl; i++) __CPROVER_assert(spec_name(name[i]) && name[i] == s[i], "P-E1 name is [a-z0-9_] and copied exactly");
            for (size_t i = 0; i < al; i++) __CPROVER_assert(spec_arg(arg[i]) && arg[i] == s[nl + 1 + i], "P-E1 arg is [A-Za-z0-9_.-] and copied exactly");
            B05_REACHED("well_formed accepted");
        }
    }
#elif PART == 2
    {   /* arg_ok on every name it knows (and 1 near miss), any accepted argument, any mandate */
        int k = nondet_int();
        __CPROVER_assume(k >= 0 && k < 5);
        char *arg = fresh_str(64);
        for (int i = 0; i < 64; i++) __CPROVER_assume(arg[i] == 0 || spec_arg(arg[i]));
        __CPROVER_assume(arg[0] != 0);
        struct mandate *m = (struct mandate *)fresh(sizeof *m);
        int a = arg_ok(NAMES[k], arg, m);
        __CPROVER_assert(a == 0 || a == 1, "P-E1 arg_ok returns 0 or 1");
        if (k == 4) __CPROVER_assert(a == 0, "P-E1 arg_ok refuses an unknown name");
        B05_REACHED("arg_ok");
    }
#else
    {
        size_t dn = nondet_size_t();
        __CPROVER_assume(dn <= 12);
        char *d = (char *)fresh(dn);
        uint64_t v0 = nondet_u64(), v = v0;
        int ok = dec10(d, dn, &v);
        __CPROVER_assert(ok == 0 || ok == 1, "P-E1 dec10 returns 0 or 1");
        if (ok) {
            __CPROVER_assert(dn >= 1 && dn <= 10 && v <= 9999999999ull, "P-E1 dec10: 1..10 digits, value at most 9999999999");
            for (size_t i = 0; i < dn; i++) __CPROVER_assert(spec_digit(d[i]), "P-E1 dec10: digits only");
            __CPROVER_assert(dn == 1 || d[0] != '0', "P-E1 dec10: no leading zero");
            B05_REACHED("dec10 accepted");
        } else __CPROVER_assert(v == v0, "P-E1 dec10 changes nothing on failure");
    }
#endif
    B05_REACHED("end");
}
