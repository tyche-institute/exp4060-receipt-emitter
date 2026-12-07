/* pq65.h - tier-2 ML-DSA-65 signing module of the format-2 board program (SPEC v0.3, revision 3).
 *
 * ML-DSA-65 per FIPS 204, pure mode, EMPTY context (SPEC 6.4 "ML-DSA context: empty"), through
 * mldsa-native 2.1.0 compiled into the program with exactly the 2 non-default options of SPEC 2.1 (S26):
 * MLD_CONFIG_SIGN_HOOK_FINISH and MLD_CONFIG_NO_RANDOMIZED_API (see pq65_mldsa_config.h).
 *
 * The 32-byte seed (FIPS 204 KeyGen_internal input, SPEC 3.1 keys/board_ml.seed) is the only secret the
 * caller keeps; every call derives the expanded key on the stack and wipes it before returning (SPEC 7.12).
 * No function here allocates heap memory (the library's default MLD_ALLOC puts its buffers on the stack).
 *
 * The first 2 functions are the interface fixed by the orchestrator's brief; everything after the marked
 * line is an addition, listed in INTERFACE.md. */
#ifndef PQ65_H
#define PQ65_H
#include <stddef.h>

#define PQ65_PK_BYTES 1952
#define PQ65_SIG_BYTES 3309
#define PQ65_SEED_BYTES 32
#define PQ65_RND_BYTES 32

/* Longest wait for getrandom to become ready, polled with GRND_NONBLOCK (SPEC 3.2 RNG_WAIT_MS, 7.8).
 * The board program may override it with -DPQ65_RNG_WAIT_MS=<config2.h value>; the text's value is 10 000. */
#ifndef PQ65_RNG_WAIT_MS
#define PQ65_RNG_WAIT_MS 10000
#endif

/* Return codes (0 = success). */
#define PQ65_OK 0
#define PQ65_ERR_SIGN (-1)           /* library error other than the ones below (should not happen) */
#define PQ65_ERR_RNG (-2)            /* no 32 random bytes within PQ65_RNG_WAIT_MS: SPEC 7.6/7.8 fault `rng` (or exit 6) */
#define PQ65_ERR_ATTEMPTS (-3)       /* MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED: SPEC 7.8 `sign_error` fault */
#define PQ65_ERR_HOOK (-4)           /* signature returned but the finish hook was not called exactly once */
#define PQ65_ERR_ARG (-5)            /* NULL pointer, hedged not 0/1, or a length the module refuses */
#define PQ65_ERR_KEYGEN (-6)         /* keypair_internal failed (should not happen) */

/* Public key from the 32-byte seed: keypair_internal (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal).
 * Returns 0, or PQ65_ERR_ARG / PQ65_ERR_KEYGEN (pk is then all zero). */
int pq65_pk_from_seed(const unsigned char seed[32], unsigned char pk[PQ65_PK_BYTES]);

/* Pure ML-DSA-65 signature with the empty context over msg[0..msglen).
 * hedged = 1: rnd = 32 bytes from getrandom(GRND_NONBLOCK), polled for at most PQ65_RNG_WAIT_MS (SPEC 7.8);
 * hedged = 0: deterministic variant, rnd = 0^32 (FIPS 204 Algorithm 2 line 5; SPEC 7.11 known answers).
 * *attempts (if attempts != NULL) = attempt + 1, where attempt is the 0-based number the library passed
 * to mld_sign_hook_finish for this signature (SPEC 2.1, 6.3 patt).
 * Returns 0 on success; otherwise a PQ65_ERR_* code, sig is all zero and *attempts is 0. */
int pq65_sign(const unsigned char seed[32], const unsigned char *msg, size_t msglen, int hedged,
              unsigned char sig[PQ65_SIG_BYTES], unsigned int *attempts);

/* ---------------------------------------------------------------- additions (INTERFACE.md) */

/* Same as pq65_sign, with the 32 bytes rnd supplied by the caller. Used by the board for the first
 * ML-DSA signature of a run, whose rnd is drawn before run_start (SPEC 7.2 step 6a), and by the tests
 * (third-party known answers with a given rnd). rnd = 32 zero bytes gives the deterministic variant. */
int pq65_sign_rnd(const unsigned char seed[32], const unsigned char *msg, size_t msglen,
                  const unsigned char rnd[PQ65_RND_BYTES], unsigned char sig[PQ65_SIG_BYTES],
                  unsigned int *attempts);

/* 32 random bytes from getrandom(GRND_NONBLOCK), polled for at most PQ65_RNG_WAIT_MS on CLOCK_MONOTONIC
 * (SPEC 3.2, 7.2 step 6a, 7.8). Returns 0, or PQ65_ERR_RNG (out is then all zero). */
int pq65_random32(unsigned char out[PQ65_RND_BYTES]);

/* In-process FIPS 204 ML-DSA.Verify, empty context. Used for the self-check fuse (SPEC 7.8) and the
 * known-answer self-verification (SPEC 7.11), and by the child of child_verify.c.
 * Returns 1 valid, 0 invalid (including siglen != PQ65_SIG_BYTES or a NULL pointer). */
int pq65_verify(const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen,
                const unsigned char pk[PQ65_PK_BYTES]);

/* Number of calls of mld_sign_hook_finish since program start (tests, SPEC 2.1 "once for each
 * successful signature"). */
unsigned long pq65_hook_calls(void);

#endif /* PQ65_H */
