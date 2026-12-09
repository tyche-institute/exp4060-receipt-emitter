/* s1_value_actions_harness.c -- S-1, proof V: the contract of value() for the kind V_ACTIONS of receipt2.c (S-1), where
 * value(V_ACTIONS) is a call of actions_split(). The harness is gram_value_inv_harness.c of proofs/cbmc (-DKIND=V_ACTIONS
 * -DB05_NARROW: any buffer of exactly n <= MAX_RLINE bytes, *p <= n, asserts b05_value_post on success and an
 * unchanged *p on failure), with actions_split() replaced by its contract stub (s1_contracts.h; proof AS).
 * The contract is the one of b05_modular.h since S-1 (s1-prototype/contracts-s1.patch): for V_ACTIONS b05_value_bytes no longer walks the array
 * (b05_actions_wellformed); it states the brackets and the class of the witness byte. The structure of the array moved
 * to the contract of actions_split, which its own proof (AS) shows. Bet B05, 08.12.2026. */
#define KIND V_ACTIONS
#define B05_NARROW
#include "gram_value_inv_harness.c"
#include "s1_contracts.h"
