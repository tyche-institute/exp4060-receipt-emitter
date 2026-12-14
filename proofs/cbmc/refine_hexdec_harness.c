/* refine_hexdec_harness.c -- row refine-hexdec: the stub of hexdec() (b05_hexdec_stub, s1_contracts.h; used by the rows
 * of mandate_parse) against hexdec() of receipt2.c. Method and limits: refine_common.c.
 * The state: any nbytes; buffers in and out of any size below 2^16, each an object of its own. The precondition of
 * the stub then leaves nbytes 32 or 64 and buffers of at least 2 * nbytes and nbytes bytes.
 * Choices of the replay: the bytes that hexdec left in out[0..nbytes) (the stub havocs that slice); whether hexdec
 * returned 0. */
#include "b05_cbmc.h"
#include "refine_common.c"
#include "b05_modular.h"
#include "receipt2.c"
#include "mandate2.c"
#include "s1_contracts.h"

void harness(void) {
    B05_RF_START();
    size_t nbytes = nondet_size_t(), n_in = b05_nd16(), n_out = b05_nd16();
    char *in = (char *)fresh(n_in);
    uint8_t *out = (uint8_t *)fresh(n_out);          /* hexdec works here */
    uint8_t *out_s = (uint8_t *)fresh(n_out);        /* the stub is replayed here */
    if (n_out > 0) memcpy(out_s, out, n_out);

    B05_RF_BEGIN_PRE(); b05_hexdec_stub(in, nbytes, out_s); B05_RF_END();
    if (n_out > 0) memcpy(out_s, out, n_out);        /* the call above havocked the copy */
    size_t k_in = nondet_size_t();                   /* in[] is an input: 1 arbitrary byte of it, before and after */
    char in_before = k_in < n_in ? in[k_in] : 0;

    int r = hexdec(in, nbytes, out);

    b05_rf_slice = out_s; b05_rf_slice_real = out; b05_rf_slice_len = nbytes;
    b05_rf_choice[0] = (r == 0); b05_rf_given = 1;
    B05_RF_BEGIN_CHECK(); int rs = b05_hexdec_stub(in, nbytes, out_s); B05_RF_END();

    __CPROVER_assert(rs == r, "REFINE hexdec: the replayed stub returns what hexdec returned");
    B05_RF_SAME(out_s, out, n_out, "REFINE hexdec: the replayed stub leaves out[] as hexdec left it (every byte of the object)");
    __CPROVER_assert(k_in >= n_in || in[k_in] == in_before, "REFINE hexdec: hexdec does not change in[]");
    if (r == 0) B05_REACHED("refine hexdec: decoded");
    if (r == -1) B05_REACHED("refine hexdec: refused");
}
