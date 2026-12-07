/* pq65_mldsa_config.h - the mldsa-native 2.1.0 configuration of the tier-2 board program (SPEC v0.3 2.1, S26).
 *
 * Selected with -DMLD_CONFIG_FILE='"pq65_mldsa_config.h"' (the mechanism documented in the library's
 * mldsa/mldsa_native_config.h, entry MLD_CONFIG_FILE). It sets exactly the 2 non-default options of
 * SPEC 2.1 and then includes the library's own default configuration file unchanged, so every other
 * option keeps its default. The parameter set (65) and the namespace prefix (mldsa) are passed as -D
 * flags exactly as the lab's default measurement build did (lab/pqc/build_mldsa_native.sh); see
 * CHOICES.md C2.
 *
 * The library source is never edited (pinned list pqc/v2/mldsa-native-2.1.0.sha256). */
#ifndef PQ65_MLDSA_CONFIG_H
#define PQ65_MLDSA_CONFIG_H

/* Option 1 of 2 (SPEC 2.1): the library calls mld_sign_hook_finish(attempt) once per successful
 * signature, attempt = 0-based number of the attempt that succeeded. Observe only. */
#define MLD_CONFIG_SIGN_HOOK_FINISH

/* Option 2 of 2 (SPEC 2.1): required by src/context.h whenever a signing hook is enabled; leaves out
 * keypair, signature and signature_extmu (the calls that draw randomness themselves). */
#define MLD_CONFIG_NO_RANDOMIZED_API

#if !defined(__ASSEMBLER__)
#include <stdint.h>
/* Provided by src/v2/pq65.c. The library's call site is src/sign.c (mld_sign_finish -> mld_sign_hook_finish). */
void mld_sign_hook_finish(uint16_t attempt);
#endif

/* The library's default configuration (found through -I<library>/mldsa). */
#include "mldsa_native_config.h"

#endif /* PQ65_MLDSA_CONFIG_H */
