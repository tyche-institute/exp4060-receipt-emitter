/* model_probe.c -- which machine model CBMC uses for the proofs (version 1.3.0). tools/run-modular.sh builds this file
 * exactly as it builds a row (ARCH=x86_64: goto-cc on the host; ARCH=arm: the armhf preprocessor, then
 * goto-cc -mcpu=cortex-a9), runs cbmc on it before the job list and reads the verdict of each assertion below: SUCCESS
 * means the fact holds in the model. Exactly one assertion of each group holds. Nothing here is a property of the
 * program. */
#include <stddef.h>
#include <stdint.h>

void harness(void) {
    __CPROVER_assert(sizeof(size_t) == 4, "MODEL size_t 4");
    __CPROVER_assert(sizeof(size_t) == 8, "MODEL size_t 8");
    __CPROVER_assert(sizeof(void *) == 4, "MODEL pointer 4");
    __CPROVER_assert(sizeof(void *) == 8, "MODEL pointer 8");
    __CPROVER_assert(sizeof(long) == 4, "MODEL long 4");
    __CPROVER_assert(sizeof(long) == 8, "MODEL long 8");
    char c = (char)-1;
    __CPROVER_assert(c < 0, "MODEL char signed");
    __CPROVER_assert(c > 0, "MODEL char unsigned");
    union { uint32_t u; uint8_t b[4]; } x;
    x.u = 0x01020304u;
    __CPROVER_assert(x.b[0] == 4, "MODEL little-endian");
    __CPROVER_assert(x.b[0] == 1, "MODEL big-endian");
}
