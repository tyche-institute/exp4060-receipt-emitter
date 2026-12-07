/* b05_libcrypto_stubs.c -- contract stubs for the 2 libcrypto calls that the proved functions reach through
 * sha256() of receipt2.c. libcrypto itself is NOT proved (tier C of property-list.md): the stub states what the
 * program relies on, and checks what the program owes to the library.
 *   EVP_Digest(data, count, md, size, type, impl):
 *     the caller owes: data[0..count) readable, md[0..32) writable (both asserted here);
 *     the library gives: either failure (return 0, md and *size in any state), or return 1 with 32 unconstrained
 *     bytes in md and *size = 32.
 *   EVP_sha256(): some non-NULL handle. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/evp.h>

int nondet_int(void);
unsigned nondet_uint(void);

static int b05_md_handle;
const EVP_MD *EVP_sha256(void) { return (const EVP_MD *)&b05_md_handle; }

int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const EVP_MD *type, ENGINE *impl) {
    (void)impl;
    __CPROVER_assert(type == (const EVP_MD *)&b05_md_handle, "libcrypto contract: the digest handle comes from EVP_sha256");
    __CPROVER_assert(count == 0 || __CPROVER_r_ok(data, count), "libcrypto contract: EVP_Digest may read data[0..count)");
    __CPROVER_assert(__CPROVER_w_ok(md, 32), "libcrypto contract: EVP_Digest may write md[0..32)");
    unsigned char h[32];                       /* unconstrained */
    if (nondet_int()) {                        /* failure: partial output allowed */
        if (nondet_int()) memcpy(md, h, 32);
        if (size) *size = nondet_uint();
        return 0;
    }
    memcpy(md, h, 32);
    if (size) *size = 32;
    return 1;
}
