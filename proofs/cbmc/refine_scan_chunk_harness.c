/* refine_scan_chunk_harness.c -- row refine-scan_chunk: the stub of scan_chunk() (b05_scan_chunk_stub of
 * s2_logscan_harness.c, used by the rows of log_scan) against scan_chunk() of store2.c, in the setting of row
 * scan_chunk: parse_line() and receipt_parse() are replaced by their contract stubs, the byte loop by its invariant
 * (inv/scan_chunk.json, DFCC). Method and limits: refine_common.c.
 * The state: any *sc and *cs, a line buffer of exactly MAX_RLINE - 1 bytes (what the stub asks for; row scan_chunk
 * gives MAX_RLINE), a chunk buffer of any size up to 131,072 bytes, any n. The precondition of the stub then leaves
 * 1 <= n <= 65,536 inside the chunk buffer and the bounds of row scan_chunk on *sc and *cs.
 * The stub makes *sc, *cs and line[0..MAX_RLINE-1) unconstrained through 3 locals without a value, before its first
 * branch. The 3 macros below steer those locals: in the replay each reads what scan_chunk left in the object, otherwise
 * an unconstrained value, as the text says. So the precondition is assumed on copies (the stub overwrites them), and
 * the copies are made again before the real call.
 * Choice of the replay: whether scan_chunk returned a value other than 0. The stub also sets its ghost b05_long_run,
 * which belongs to the proof of log_scan and has no counterpart in the program. */
#include "b05_cbmc.h"
#include "refine_common.c"
/* the stubs of receipt_parse and parse_line first, as they are: the 3 macros must not reach their text. They need the
 * declarations of the program (store2.h), not its code. The system headers of the program files are read here as
 * well, so that the macros never meet their text. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include "b05_modular.h"
#include "b05_io_stubs.h"
#include "store2.h"
#include "b05_scan_stubs.h"
#define xs (*b05_rf_xs())
#define xc (*b05_rf_xc())
#define xl (*b05_rf_xl())
#define harness b05_rf_harness_of_log_scan      /* the harness of that file is not run here */
#pragma push_macro("B05_REACHED")
#undef B05_REACHED
#define B05_REACHED(tag) ((void)0)              /* nor are its reachability points points of this row */
#include "s2_logscan_harness.c"
#pragma pop_macro("B05_REACHED")
#undef harness
#undef xs
#undef xc
#undef xl

static struct scan *b05_rf_sc_real; static struct chunk_st *b05_rf_cs_real; static char (*b05_rf_line_real)[MAX_RLINE - 1];
struct scan *b05_rf_xs(void) { return b05_rf_mode == B05_RF_CHECK ? b05_rf_sc_real : (struct scan *)fresh(sizeof(struct scan)); }
struct chunk_st *b05_rf_xc(void) { return b05_rf_mode == B05_RF_CHECK ? b05_rf_cs_real : (struct chunk_st *)fresh(sizeof(struct chunk_st)); }
char (*b05_rf_xl(void))[MAX_RLINE - 1] { return b05_rf_mode == B05_RF_CHECK ? b05_rf_line_real : (char (*)[MAX_RLINE - 1])fresh(MAX_RLINE - 1); }

void harness(void) {
    B05_RF_START();
    struct scan *sc = (struct scan *)fresh(sizeof *sc), *sc_s = (struct scan *)fresh(sizeof *sc_s);              /* real, replay */
    struct chunk_st *cs = (struct chunk_st *)fresh(sizeof *cs), *cs_s = (struct chunk_st *)fresh(sizeof *cs_s);
    char *line = (char *)fresh(MAX_RLINE - 1), *line_s = (char *)fresh(MAX_RLINE - 1);
    size_t n = nondet_size_t(), n_buf = nondet_size_t();
    B05_RF_ASSUME(n_buf <= 131072);
    char *buf = (char *)fresh(n_buf);

    *sc_s = *sc; *cs_s = *cs; memcpy(line_s, line, MAX_RLINE - 1);
    B05_RF_BEGIN_PRE(); b05_scan_chunk_stub(sc_s, cs_s, line_s, buf, n); B05_RF_END();
    *sc_s = *sc; *cs_s = *cs; memcpy(line_s, line, MAX_RLINE - 1);     /* the call above made the copies unconstrained */
    size_t k_buf = nondet_size_t();
    char buf_before = k_buf < n_buf ? buf[k_buf] : 0;

    int r = scan_chunk(sc, cs, line, buf, n);

    b05_rf_sc_real = sc; b05_rf_cs_real = cs; b05_rf_line_real = (char (*)[MAX_RLINE - 1])line;
    b05_rf_choice[0] = (r != 0); b05_rf_given = 1;
    B05_RF_BEGIN_CHECK(); int rs = b05_scan_chunk_stub(sc_s, cs_s, line_s, buf, n); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE scan_chunk: the replayed stub returns what scan_chunk returned");
    B05_RF_SAME(sc_s, sc, sizeof *sc, "REFINE scan_chunk: the replayed stub leaves *sc as scan_chunk left it");
    B05_RF_SAME(cs_s, cs, sizeof *cs, "REFINE scan_chunk: the replayed stub leaves *cs as scan_chunk left it");
    B05_RF_SAME(line_s, line, MAX_RLINE - 1, "REFINE scan_chunk: the replayed stub leaves the line buffer as scan_chunk left it");
    __CPROVER_assert(k_buf >= n_buf || buf[k_buf] == buf_before, "REFINE scan_chunk: scan_chunk does not change the chunk");
    if (r == 0) B05_REACHED("refine scan_chunk: chunk ok");
    if (r == 2) B05_REACHED("refine scan_chunk: chunk refused");
}
