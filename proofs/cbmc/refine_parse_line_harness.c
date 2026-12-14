/* refine_parse_line_harness.c -- row refine-parse_line: the stub of parse_line() (b05_parse_line_stub of
 * b05_scan_stubs.h, used by the rows of scan_chunk and log_scan) against parse_line() of store2.c, in the setting of row
 * parse_line: receipt_parse() is replaced by its contract stub (P-R6) and sha256 by the libcrypto stub; fold_line,
 * hexdec, strcmp, memcmp and memcpy are the real code. Method and limits: refine_common.c.
 * The state: a line in an object of any size below 2^16, any len, any *sc, prevhash[0..32), *prevseq, *linkbad and
 * *cur, each an object of its own. The precondition of the stub then leaves len <= MAX_RLINE - 1 inside the line
 * object, *prevseq <= 2^53-1 and nlines < 2^64-1.
 * On its success branch the stub makes *sc, *cur, prevhash and *linkbad unconstrained through 4 locals without a value
 * ("struct scan xs; ... *sc = xs;"). The 4 macros below steer those locals: in the replay each reads what parse_line
 * left in the object, otherwise an unconstrained value, as the text says ("struct scan xs;" then declares the function
 * b05_rf_xs, and "xs" reads through the pointer that it returns).
 * Choices of the replay: whether parse_line returned a value other than 0; the *prevseq that it left. */
#include "b05_cbmc.h"
#include "refine_common.c"
#include "b05_modular.h"
#include "store2.c"
#include "receipt2.c"
#include "b05_libcrypto_stubs.c"

static struct scan *b05_rf_sc_real; static struct bstate *b05_rf_cur_real;
static uint8_t (*b05_rf_ph_real)[32]; static int *b05_rf_lb_real;
struct scan *b05_rf_xs(void) { return b05_rf_mode == B05_RF_CHECK ? b05_rf_sc_real : (struct scan *)fresh(sizeof(struct scan)); }
struct bstate *b05_rf_xc(void) { return b05_rf_mode == B05_RF_CHECK ? b05_rf_cur_real : (struct bstate *)fresh(sizeof(struct bstate)); }
uint8_t (*b05_rf_xh(void))[32] { return b05_rf_mode == B05_RF_CHECK ? b05_rf_ph_real : (uint8_t (*)[32])fresh(32); }
int *b05_rf_xl(void) { return b05_rf_mode == B05_RF_CHECK ? b05_rf_lb_real : (int *)fresh(sizeof(int)); }
#define xs (*b05_rf_xs())
#define xc (*b05_rf_xc())
#define xh (*b05_rf_xh())
#define xl (*b05_rf_xl())
#include "b05_scan_stubs.h"
#undef xs
#undef xc
#undef xh
#undef xl

void harness(void) {
    B05_RF_START();
    size_t n_line = b05_nd16(), len = nondet_size_t();
    const char *line = (const char *)fresh(n_line);
    struct scan *sc = (struct scan *)fresh(sizeof *sc), *sc_s = (struct scan *)fresh(sizeof *sc_s);          /* real, replay */
    uint8_t *prevhash = (uint8_t *)fresh(32), *ph_s = (uint8_t *)fresh(32);
    uint64_t *prevseq = (uint64_t *)fresh(sizeof *prevseq), *ps_s = (uint64_t *)fresh(sizeof *ps_s);
    int *linkbad = (int *)fresh(sizeof *linkbad), *lb_s = (int *)fresh(sizeof *lb_s);
    struct bstate *cur = (struct bstate *)fresh(sizeof *cur), *cur_s = (struct bstate *)fresh(sizeof *cur_s);

    /* in mode PRE the stub leaves at its first branch, before it writes: the precondition is assumed on the real objects */
    B05_RF_BEGIN_PRE(); b05_parse_line_stub(sc, line, len, prevhash, prevseq, linkbad, cur); B05_RF_END();
    *sc_s = *sc; memcpy(ph_s, prevhash, 32); *ps_s = *prevseq; *lb_s = *linkbad; *cur_s = *cur;
    size_t k_line = nondet_size_t();
    char line_before = k_line < n_line ? line[k_line] : 0;

    int r = parse_line(sc, line, len, prevhash, prevseq, linkbad, cur);

    b05_rf_sc_real = sc; b05_rf_cur_real = cur; b05_rf_ph_real = (uint8_t (*)[32])prevhash; b05_rf_lb_real = linkbad;
    b05_rf_choice[0] = (r != 0); b05_rf_choice[1] = *prevseq; b05_rf_given = 2;
    B05_RF_BEGIN_CHECK(); int rs = b05_parse_line_stub(sc_s, line, len, ph_s, ps_s, lb_s, cur_s); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE parse_line: the replayed stub returns what parse_line returned");
    B05_RF_SAME(sc_s, sc, sizeof *sc, "REFINE parse_line: the replayed stub leaves *sc as parse_line left it");
    B05_RF_SAME(cur_s, cur, sizeof *cur, "REFINE parse_line: the replayed stub leaves *cur as parse_line left it");
    B05_RF_SAME(ph_s, prevhash, 32, "REFINE parse_line: the replayed stub leaves prevhash as parse_line left it");
    __CPROVER_assert(*ps_s == *prevseq && *lb_s == *linkbad, "REFINE parse_line: the replayed stub leaves *prevseq and *linkbad as parse_line left them");
    __CPROVER_assert(k_line >= n_line || line[k_line] == line_before, "REFINE parse_line: parse_line does not change the line");
    if (r == 0) B05_REACHED("refine parse_line: line accepted");
    if (r == -1) B05_REACHED("refine parse_line: line refused");
}
