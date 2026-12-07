/* pq65.c - tier-2 ML-DSA-65 signing module (SPEC v0.3 revision 3, sections 2.1, 6.4, 7.8, 7.10, 7.11, 7.12).
 *
 * Built against mldsa-native 2.1.0 with -DMLD_CONFIG_FILE='"pq65_mldsa_config.h"',
 * -DMLD_CONFIG_PARAMETER_SET=65 -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa (library names below without the
 * namespace prefix in comments, with it in code).
 *
 * Hedged signing replicates what the library's randomized signature function does around
 * signature_internal (mldsa/src/sign.c, mld_sign_signature, read in the pinned source):
 *   1. pre_len = prepare_domain_separation_prefix(pre, NULL, 0, ctx, ctxlen, MLD_PREHASH_NONE),
 *      here ctx empty (SPEC 6.4), and pre_len == 0 -> MLD_ERR_INVALID_ARG;
 *   2. 32 bytes rnd from the RNG (here getrandom with the bounded wait of SPEC 7.8);
 *   3. signature_internal(sig, m, mlen, pre, pre_len, rnd, sk, externalmu = 0);
 *   4. on any error the signature buffer is zeroized; pre and rnd are zeroized at the end.
 * The deterministic variant (SPEC 7.11) is step 3 with rnd = 0^32. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/random.h>

#include "mldsa_native.h" /* includes MLD_CONFIG_FILE = pq65_mldsa_config.h */
#include "pq65.h"

#if !defined(MLD_CONFIG_SIGN_HOOK_FINISH) || !defined(MLD_CONFIG_NO_RANDOMIZED_API)
#error "pq65.c must be built with the S26 configuration (pq65_mldsa_config.h through MLD_CONFIG_FILE)"
#endif
#if MLD_CONFIG_PARAMETER_SET != 65
#error "pq65.c is ML-DSA-65 only"
#endif

/* Compile-time agreement of the interface sizes with the library's (FIPS 204 Table 2). */
typedef char pq65_pk_size_ok[(PQ65_PK_BYTES == MLDSA65_PUBLICKEYBYTES) ? 1 : -1];
typedef char pq65_sig_size_ok[(PQ65_SIG_BYTES == MLDSA65_BYTES) ? 1 : -1];
typedef char pq65_seed_size_ok[(PQ65_SEED_BYTES == MLDSA_SEEDBYTES) ? 1 : -1];
typedef char pq65_rnd_size_ok[(PQ65_RND_BYTES == MLDSA_RNDBYTES) ? 1 : -1];

/* ---------------------------------------------------------------- finish hook (SPEC 2.1, 6.3 patt) */
/* The library calls this once per successful signature with the 0-based number of the attempt that
 * succeeded. It only records; it never influences signing. Single-threaded program: plain statics. */
static unsigned long g_hook_calls;   /* calls since program start */
static uint16_t g_hook_attempt;      /* argument of the latest call */

void mld_sign_hook_finish(uint16_t attempt)
{
  g_hook_attempt = attempt;
  g_hook_calls++;
}

unsigned long pq65_hook_calls(void)
{
  return g_hook_calls;
}

/* ---------------------------------------------------------------- randomness (SPEC 3.2 RNG_WAIT_MS, 7.8) */
static uint64_t mono_ms(void)
{
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return UINT64_MAX; /* treated as "deadline passed" by the caller */
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

int pq65_random32(unsigned char out[PQ65_RND_BYTES])
{
  size_t got = 0;
  uint64_t start, now;
  if (out == NULL)
    return PQ65_ERR_ARG;
  start = mono_ms();
  if (start == UINT64_MAX)
    goto fail;
  while (got < PQ65_RND_BYTES)
  {
    /* SPEC 7.8: getrandom(..., GRND_NONBLOCK), polled; never the blocking form, never /dev/urandom. */
    ssize_t r = getrandom(out + got, PQ65_RND_BYTES - got, GRND_NONBLOCK);
    if (r > 0)
    {
      got += (size_t)r;
      continue;
    }
    if (r < 0 && errno != EAGAIN && errno != EINTR)
      goto fail; /* ENOSYS, EFAULT, ...: no randomness */
    /* R7-03 (lane J-board): EAGAIN and EINTR both count against the same CLOCK_MONOTONIC bound */
    now = mono_ms();
    if (now == UINT64_MAX || now - start >= (uint64_t)PQ65_RNG_WAIT_MS)
      goto fail; /* bounded wait of SPEC 3.2 RNG_WAIT_MS */
    if (r < 0 && errno == EINTR)
      continue; /* retry at once, deadline checked above */
    {
      struct timespec d = {0, 10 * 1000 * 1000}; /* 10 ms between polls */
      nanosleep(&d, NULL);
    }
  }
  return PQ65_OK;
fail:
  explicit_bzero(out, PQ65_RND_BYTES);
  return PQ65_ERR_RNG;
}

/* ---------------------------------------------------------------- key from seed (SPEC 7.10, 7.11) */
/* keypair_internal writes pk and the expanded secret key sk; sk lives on the stack only for this call
 * and is wiped before return (SPEC 7.12). */
int pq65_pk_from_seed(const unsigned char seed[32], unsigned char pk[PQ65_PK_BYTES])
{
  uint8_t sk[MLDSA65_SECRETKEYBYTES];
  int rc;
  if (seed == NULL || pk == NULL)
    return PQ65_ERR_ARG;
  rc = mldsa_keypair_internal(pk, sk, seed);
  explicit_bzero(sk, sizeof sk);
  if (rc != 0)
  {
    explicit_bzero(pk, PQ65_PK_BYTES);
    return PQ65_ERR_KEYGEN;
  }
  return PQ65_OK;
}

/* ---------------------------------------------------------------- signing (SPEC 2.1, 7.8, 7.11) */
int pq65_sign_rnd(const unsigned char seed[32], const unsigned char *msg, size_t msglen,
                  const unsigned char rnd[PQ65_RND_BYTES], unsigned char sig[PQ65_SIG_BYTES],
                  unsigned int *attempts)
{
  uint8_t pk[MLDSA65_PUBLICKEYBYTES];         /* by-product of keypair_internal, not used */
  uint8_t sk[MLDSA65_SECRETKEYBYTES];         /* expanded key, wiped below (SPEC 7.12) */
  uint8_t pre[MLD_DOMAIN_SEPARATION_MAX_BYTES];
  static const uint8_t empty_msg[1] = {0};    /* stands in for msg == NULL with msglen == 0 */
  unsigned long calls_before;
  size_t pre_len;
  int rc, ret;

  if (attempts != NULL)
    *attempts = 0;
  if (sig == NULL)
    return PQ65_ERR_ARG;
  if (seed == NULL || rnd == NULL || (msg == NULL && msglen != 0))
  {
    explicit_bzero(sig, PQ65_SIG_BYTES);
    return PQ65_ERR_ARG;
  }
  if (msg == NULL)
    msg = empty_msg;

  /* Key: KeyGen_internal from the seed, the only secret kept (SPEC 3.1, 7.10). */
  rc = mldsa_keypair_internal(pk, sk, seed);
  if (rc != 0)
  {
    ret = PQ65_ERR_KEYGEN;
    goto out;
  }

  /* Pure-mode prefix for the empty context, exactly as the library's randomized signature does
   * (SPEC 2.1; FIPS 204 Algorithm 2 line 10: M' = IntegerToBytes(0,1) || IntegerToBytes(|ctx|,1) || ctx || M). */
  pre_len = mldsa_prepare_domain_separation_prefix(pre, NULL, 0, NULL, 0, MLD_PREHASH_NONE);
  if (pre_len == 0)
  {
    ret = PQ65_ERR_SIGN;
    goto out;
  }

  calls_before = g_hook_calls;
  rc = mldsa_signature_internal(sig, msg, msglen, pre, pre_len, rnd, sk, 0);
  if (rc == MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED)
  {
    ret = PQ65_ERR_ATTEMPTS; /* SPEC 7.8: a sign_error fault; never retried (7.6) */
    goto out;
  }
  if (rc != 0)
  {
    ret = PQ65_ERR_SIGN;
    goto out;
  }
  /* SPEC 2.1: exactly 1 hook call per successful signature; the attempt count of SPEC 6.3 patt is
   * attempt + 1. Anything else means the count is unknown: refuse the signature. */
  if (g_hook_calls != calls_before + 1)
  {
    ret = PQ65_ERR_HOOK;
    goto out;
  }
  if (attempts != NULL)
    *attempts = (unsigned int)g_hook_attempt + 1u;
  ret = PQ65_OK;

out:
  if (ret != PQ65_OK)
    explicit_bzero(sig, PQ65_SIG_BYTES); /* as the library's signature does on error */
  explicit_bzero(sk, sizeof sk);
  explicit_bzero(pk, sizeof pk);
  explicit_bzero(pre, sizeof pre);
  return ret;
}

int pq65_sign(const unsigned char seed[32], const unsigned char *msg, size_t msglen, int hedged,
              unsigned char sig[PQ65_SIG_BYTES], unsigned int *attempts)
{
  uint8_t rnd[PQ65_RND_BYTES];
  int ret;
  if (attempts != NULL)
    *attempts = 0;
  if (sig == NULL)
    return PQ65_ERR_ARG;
  if (hedged != 0 && hedged != 1)
  {
    explicit_bzero(sig, PQ65_SIG_BYTES);
    return PQ65_ERR_ARG;
  }
  memset(rnd, 0, sizeof rnd); /* hedged = 0: rnd = 0^32 (FIPS 204 Algorithm 2 line 5, SPEC 7.11) */
  if (hedged)
  {
    /* SPEC 7.8: hedged signing takes rnd from getrandom; no fallback to deterministic signing. */
    if (pq65_random32(rnd) != PQ65_OK)
    {
      explicit_bzero(sig, PQ65_SIG_BYTES);
      return PQ65_ERR_RNG;
    }
  }
  ret = pq65_sign_rnd(seed, msg, msglen, rnd, sig, attempts);
  explicit_bzero(rnd, sizeof rnd);
  return ret;
}

/* ---------------------------------------------------------------- verification (SPEC 7.8) */
int pq65_verify(const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen,
                const unsigned char pk[PQ65_PK_BYTES])
{
  static const uint8_t empty_msg[1] = {0};
  if (sig == NULL || pk == NULL || (msg == NULL && msglen != 0))
    return 0;
  if (siglen != PQ65_SIG_BYTES) /* SPEC 7.8: lengths checked before decoding */
    return 0;
  if (msg == NULL)
    msg = empty_msg;
  /* FIPS 204 Algorithm 3 ML-DSA.Verify with ctx = empty string (SPEC 6.4). */
  return mldsa_verify(sig, msg, msglen, NULL, 0, pk) == 0 ? 1 : 0;
}
