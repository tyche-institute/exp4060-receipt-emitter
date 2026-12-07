/* config2.h -- compiled-in caps, build mask and trust anchors of the board program, format version 2.
 * Section numbers are those of SPEC-v0.3.md (revision 3, 02.12.2026). Nothing here is read from a file (2.3, 3.1). */
#ifndef CONFIG2_H
#define CONFIG2_H
#include <stdint.h>

/* 3.2 caps */
#define MAX_LIST_BYTES   16384u
#define MAX_LINES        128u
#define MAX_LINE         128u          /* incl. LF */
#define MAX_BUNDLE       8639u
#define MAX_BODY         1280u
#define MAX_TESTS        64u
#define MAX_CFG          256u
#define MAX_LOG          67108864ull
#define MAX_RECEIPTS_RUN 324u
#define MAX_RUN_BYTES    1844856ull    /* 324 x 5694 */
#define MIN_FREE         4194304ull
#define CHILD_CPU_S      5u
#define CHILD_WALL_MS    20000u
#define KAT_MAX          16u
#define RNG_WAIT_MS      10000u
#define MAX_RLINE        (MAX_BODY + 1u + 4412u + 1u)   /* largest receipt line incl. LF = 5694 (3.2, 7.8) */
#define INT_MAX53        9007199254740991ull            /* 2^53 - 1 (1) */
#define SPENT            INT_MAX53                      /* 7.2 step 3 */

/* 2.2 feature bits */
#define F_MODE_ML 1u
#define F_MODE_CK 2u
#define F_KAT     4u
#define F_NTEST   8u
#define F_ATT     16u
#define F_KGEN    32u
#define F_REQ_ML  256u

/* 2.1 build mask: tier 1 = 0; tier 2 = 319 (bits 0-5 and 8). Chosen at compile time only (2.3). */
#ifdef EXP4060_TIER2
#define BLD 319u
#else
#define BLD 0u
#endif

/* 3.1 trust anchors: the ground public keys, compiled in. The header named by EXP4060_ANCHORS (default
 * anchors2.h beside this file) defines GROUND_ED_PUB (32 bytes) and, for tier 2, GROUND_ML_PUB (1952 bytes).
 * A test build points EXP4060_ANCHORS at a header generated from its own test keys. */
#ifndef EXP4060_ANCHORS
#define EXP4060_ANCHORS "anchors2.h"
#endif
#include EXP4060_ANCHORS

#endif
