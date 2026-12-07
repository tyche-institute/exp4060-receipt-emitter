# Findings

No run found an error that the program can reach. The proofs did lead to 1 hardening patch, 1 observation and 2
proposals. The source in `src/v2/` is the revision that was proven; none of the changes below is applied to it.

## F-1: `value()` relies on its caller for `*p <= n`

`value()` in `receipt2.c` checks a length as `q + 9 <= n` (line 121) and `q + 3 <= n` (line 107). If the start
position `q` is close to 2^64 the sum wraps around, the check passes, and the function reads outside the buffer. CBMC
gives the counterexample `q = 2^64 - 6`, `n = 0`.

The program cannot reach this. The only caller, `gram_match`, establishes `*p <= n` before every call. With that
precondition both rows are proven (`value-EXPLIT-pre`, `value-NAMEDASH-pre`). The rows without the precondition
(`value-EXPLIT`, `value-NAMEDASH`) stay in the whole-function table as FAILED, as the record of this finding.

`docs/F-1-value-length-checks.patch` changes 2 lines to `q <= n && n - q >= 9` and `q <= n && n - q >= 3`: the same
logic with no wrap-around for any `q`. With the patch both rows are proven without the precondition on CBMC 6.11.0.

## O-1: the early length check of `receipt_parse` does not protect memory

`receipt_parse` refuses a body longer than 1,280 bytes before it parses. The longest body the grammar accepts is 1,085
bytes, so the check never refuses a line that would have passed the grammar. It is an early, cheap refusal. A copy of
the source without it is still proven. Nothing to change.

## S-1: a change that would make `mandate_parse` provable by parts

After the grammar has matched, `mandate_parse` (`mandate2.c`, lines 127 to 137) walks the action array a second time
with its own loop. That the walk is safe follows from the shape of the array, and the shape is proven only together
with the action-array kind of `value()`, whose formula the solver has not finished. Proposal: let `value()` record the
bounds of the names it already finds, and let `mandate_parse` use them. The second parse disappears, and the proof
rests on the proven contract of `quoted()`.

## S-2: a change that would make `log_scan` provable by parts

The loop over the bytes of a chunk sits inside `log_scan` (`store2.c`, lines 209 to 216), next to 2 static buffers of
65,536 and 5,694 bytes, so CBMC sees them only as a whole: 8 attempts gave 23.5 to 30.1 million variables and ran out
of memory or time. Proposal: move the chunk loop into a function of its own with its state in 1 structure. Then that
function is proven against a contract on a chunk of any length, and `log_scan` is proven with a stub in its place.
The behaviour does not change.

## Notes on the method

- **A single-witness invariant cannot prove "every byte at once".** The loop of `quoted()` is replaced by an invariant
  that speaks about 1 witness byte. That proves "every byte is in its class" for 1 call. The contract of the
  action-array kind walks every byte of every name, and under that invariant CBMC reports a counterexample that the
  real program cannot produce. The right form replaces `quoted()` in the caller by a stub that grants the class of
  every byte (`proofs/cbmc/value_actions_harness.c`).
- **A harness wider than the caller gives a failure that looks like a bug.** F-1 is the example. Every FAILED row was
  read through its counterexample trace, and the callers were checked, before the word "error" was used.
- **A checksum-gated tool.** CBMC is installed from 1 file whose SHA-256 is pinned (`tools/get-cbmc.sh`, the CI
  job). The recorded runs used that file.
- **`b64u_enc` and lengths that are not a multiple of 3.** The function drops the last 1 or 2 bytes silently. Its
  header requires a multiple of 3, and the program calls it only with 3,309 bytes. The behaviour is proven as it is.
