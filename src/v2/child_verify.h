/* child_verify.h - ML-DSA-65 verification of uplinked or file-read signatures in a child process
 * (SPEC v0.3 revision 4, section 7.8; tier 2 only).
 *
 * The first function is the interface fixed by the orchestrator's brief; the rest are additions
 * (INTERFACE.md). */
#ifndef CHILD_VERIFY_H
#define CHILD_VERIFY_H
#include <stddef.h>
#include "pq65.h"

/* Verifies sig over msg (the signed bytes of SPEC 6.4) with pk, FIPS 204 ML-DSA.Verify, empty context,
 * in a forked child with RLIMIT_CPU = {cpu_seconds, cpu_seconds}; the parent waits at most wall_ms
 * (CLOCK_MONOTONIC), then kills and reaps the child.
 * Returns 1 valid (mlv 'v'), 0 invalid (mlv 'i'), -1 child failed or timed out (mlv 'c' or 't'). */
int pq65_verify_in_child(const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen,
                         const unsigned char pk[PQ65_PK_BYTES], unsigned int cpu_seconds, unsigned int wall_ms);

/* ---------------------------------------------------------------- additions (INTERFACE.md) */

/* Same as pq65_verify_in_child, returning the verdict character of SPEC 7.8 for the first character
 * of `mlv`: 'v' valid, 'i' invalid, 't' wall limit hit, 'c' every other case (the 4-way verdict the
 * check line needs; the brief's 1/0/-1 merges 't' and 'c'). */
char pq65_verify_in_child_mlv(const unsigned char *msg, size_t msglen, const unsigned char *sig, size_t siglen,
                              const unsigned char pk[PQ65_PK_BYTES], unsigned int cpu_seconds,
                              unsigned int wall_ms);

/* Registers a private-key buffer of the parent (seed or expanded key) that every child wipes with
 * explicit_bzero right after fork (SPEC 7.8 child step 4, 7.12). At most PQ65_CHILD_MAX_SECRETS
 * buffers; returns 0, or -1 if the table is full or p is NULL. Registering the same buffer twice is
 * harmless. pq65_child_forget_secrets() empties the table. */
#define PQ65_CHILD_MAX_SECRETS 8
int pq65_child_register_secret(void *p, size_t n);
void pq65_child_forget_secrets(void);

/* The child protocol with a replaceable child body (the tests use it to make the child misbehave; the
 * production path above calls it with the real verification body). In the child, after the steps of
 * SPEC 7.8 up to and including "close the read end", body(wfd, arg) runs; it is expected to write
 * the verdict byte to wfd and _exit. If body returns, the child does _exit(3).
 * Returns the verdict character as pq65_verify_in_child_mlv. */
typedef void (*pq65_child_body)(int wfd, void *arg);
char pq65_child_run(pq65_child_body body, void *arg, unsigned int cpu_seconds, unsigned int wall_ms);

/* Raw waitpid status of the last child reaped by pq65_child_run (diagnostics and tests: e.g. which
 * signal ended a child that hit RLIMIT_CPU); -1 if no child was reaped by the last call. */
int pq65_child_last_status(void);

/* R7B-01 (lane J-board, 03.12.2026): 1 if the last pq65_child_run (or pq65_verify_in_child*) call could not set the
 * child up (pipe() or fork() failed; verdict 'c' with no child), 0 if a child was forked. SPEC 7.6 and 7.9 tell
 * these apart: for a test bundle a set-up failure is a fault of kind verifier, a child that ran and failed is 'c'. */
int pq65_child_setup_failed(void);

#endif /* CHILD_VERIFY_H */
