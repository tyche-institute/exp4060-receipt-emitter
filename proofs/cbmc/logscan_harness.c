/* logscan_harness.c -- P-S6: log_scan() of store2.c (the start-up scan of SPEC-v0.3 7.2 steps 2-3) on ANY file the
 * stubs of b05_io_stubs.h can produce: any length up to 2^40 bytes, any bytes, read in pieces of any size, read errors
 * and EINTR. parse_line() and receipt_parse() are replaced by their contract stubs (b05_scan_stubs.h; proved by rows
 * parse_line and receipt_parse-t0 .. t7). The 2 loops of log_scan (the read loop and the byte loop) are replaced by
 * their invariants (inv/log_scan.json, DFCC engine), so no file length is unwound.
 *   memory: no read or write outside the line buffer, the read buffer, *sc and the locals; no overflow;
 *   result: 0, 2 or 5 (store2.h); on 0 the last line and the torn tail fit their bounds.
 * Termination of the 2 loops is not proved (no decreases clause; read() may return EINTR for ever). */
#include "b05_modular.h"
#include "b05_io_stubs.h"
#include "store2.c"
#include "receipt2.c"
#include "b05_libcrypto_stubs.c"
#include "b05_scan_stubs.h"

void harness(void) {
    b05_read_total = 0;
    struct scan *sc = (struct scan *)fresh(sizeof *sc);
    int rc = log_scan("receipts.log", sc);
    __CPROVER_assert(rc == 0 || rc == 2 || rc == 5, "P-S6 log_scan returns 0, 2 or 5");
    if (rc == 0) {
        __CPROVER_assert(sc->lastlen <= MAX_RLINE - 1 && sc->cut <= MAX_RLINE - 1, "P-S6 the last line and the torn tail fit MAX_RLINE - 1");
        B05_REACHED("scan ok");
    }
    B05_REACHED("end");
}
