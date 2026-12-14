# Properties

The board program has 6 C files, 2,277 lines (2,260 in version 1.0.0; S-1 and S-2 add 1 function each; F-1 in 1.2.0
changes 2 lines; the fix of F-2 in 1.3.0 changes 1 line), and no call to `malloc`. Every limit is a compile-time
constant of
`src/v2/config2.h`: a mandate bundle is at most 8,639 bytes, a receipt body at most 1,280 bytes, a receipt line at
most 5,694 bytes including the line feed; a scan refuses a log longer than `MAX_LOG - MAX_RUN_BYTES` = 65,264,008
bytes.

The source of 1.4.0 is that of 1.3.0, byte for byte.

The codes below are the ones used in the `properties` column of `proofs/cbmc/modular.tsv` and of the tables in
`results/`. Since 1.3.0 every row runs in 2 machine models: x86_64 (8-byte `size_t`, `long` and pointers) and arm
(32-bit little-endian ARM, 4-byte `size_t`, `long` and pointers; `docs/tool-notes/machine-model.md`).

## Tier A: functions without input or output

| Code | Functions | Property |
|---|---|---|
| P-R1 | `hexdec`, `hexenc` | memory: reads exactly 2n characters, writes n bytes |
| P-R2 | `hexdec`, `hexenc` | success exactly on `[0-9a-f]`; the round trip returns the same text |
| P-R3 | `b64u_dec`, `b64u_enc` | memory up to 4,412 characters; refusal when the length is not a multiple of 4 or a character is foreign |
| P-R4 | `int_value` | no overflow for up to 16 digits (the grammar guarantees no more); the answer is at most 2^53 - 1, or a refusal |
| P-R5 | `gram_match`, `value`, `quoted`, `actions_split` | memory on any line up to the maximum; an accepted line lies wholly in the grammar; a 64-character hash value is exactly 64 characters of `[0-9a-f]` |
| P-R6 | `receipt_parse` | success implies the preconditions of `fold_line`: sequence numbers at most 2^53 - 1, flags 0 or 1, strings terminated, enumerated members are options |
| P-J1 | `jb_begin`, `jb_int`, `jb_key`, `jb_put`, `jb_end` | the 1,400-byte buffer does not overflow for any keys; `jb_end` refuses a body above the maximum |
| P-C1 to P-C4 | `cose_prefix`, `signed_bytes` | the internal 96-byte buffer does not overflow; the length of the output is 97 to 101; 0 on a small buffer; no `size_t` overflow |
| P-M1 | `mandate_parse`, `bytewise_less`, `mandate_lists` | memory for any bundle up to 65,535 bytes; a bundle above the maximum is refused; every integer is at most 2^53 - 1, `mseq` is at least 1 and `not_before` is not after `not_after`; the action list is exactly the names of the array, each 1 to 32 characters of `[a-z0-9_]`, strictly increasing |
| P-E1 | `well_formed`, `dec10`, `arg_ok`, `is_arg` (static, `emitter2.c`) | memory; a name is at most 32 characters and an argument at most 64; radio bounds without overflow |

## Tier B: the chain

| Code | Functions | Property |
|---|---|---|
| P-S1 | `fold_line` | after a step the next sequence number is the line's number plus 1, and the stored hash is the hash of the line; no carry through 2^64 |
| P-S2 | `fold_line` | the action counter stays at or below its "spent" value |
| P-S3 | `fold_line` | the highest accepted mandate number does not decrease, except on a declared restart |
| P-S4 | `fold_line` | an accepted operational check with a higher mandate number sets that number and resets the counter |
| P-S5 | `fold_line` | an open intent is closed only by its own outcome |
| P-S6 | `parse_line`, `scan_chunk`, `log_scan` | memory on any input; the return code is one of {0, 2, 5}; on 0 the last line and the torn tail fit their bounds; `parse_line` and `scan_chunk` keep the file size `sc->size`; a scan that does not return 2 has read at most `MAX_LOG - MAX_RUN_BYTES` bytes; a scan in which more than 2^32 - 1 bytes may follow the last line feed returns 2 |
| P-S6 termination | `log_scan`, the read loop | it ends, ONLY under 2 assumptions on the environment: `read()` fails with `EINTR` only finitely often in one scan, and one scan reads at most 2^40 bytes |

Termination of the other loops: 11 of the 12 loops that the proofs replace by an invariant carry a measure that must
fall on every step (the loop of `quoted`, the 4 loops of `receipt_parse`, the byte loop of `scan_chunk`, the 5 loops
of `mandate_parse`), so the rows of P-R5, P-R6, P-S6, P-M1 and P-ST that use them check it. Every other loop is
unwound with an unwinding assertion.

## The stubs of the proofs (1.4.0)

A proof by parts replaces a called function by a stub in the proof of its caller. 12 functions of the program have
such a stub. This code is about the stubs, not about the program.

| Code | Stubs | Property |
|---|---|---|
| P-ST | the stubs of 8 functions, 9 stub texts: `int_value` (1 text for the rows of `receipt_parse`, 1 for `mandate_parse`), `f_rules`, `quoted`, `hexdec`, `bytewise_less`, `mandate_lists`, `parse_line`, `scan_chunk` | in every state in which the stub accepts a call, the function is memory safe, and what it returns and leaves in the objects of its arguments is a result that the stub can give |

A row of P-ST does not show that the function computes the right value: where a stub lets its function return any
0 or 1, or store any number up to a bound, a wrong value satisfies it. What a function computes is the claim of its
own code (P-R1, P-R2, P-R4, P-R5, P-R6, P-M1, P-S6).

How a row shows it (`proofs/cbmc/refine_common.c`): it assumes the precondition of the stub by running the text of
the stub with its assertions read as assumptions; it runs the function; it runs the text of the stub again on a copy
of the first state, with every free choice of the stub taken from what the function did and every assumption of the
stub read as an assertion; it asserts that this replay returns what the function returned and leaves every object as
the function left it. Whatever choices the row feeds to the replay, a wrong one can only make an assertion fail.

Limits: each pointer argument points to the start of an object of its own (`bytewise_less` is also run with 1
pointer for both arguments); an output object is compared at 1 arbitrary byte, so at every byte, or member by member,
and an input object at 1 arbitrary byte against its value before the call; state beyond the arguments is not compared
(in the proof build the 3 program files of these rows define no writable object at file scope, which leaves `errno`
and the internal state of libcrypto, a stub without state in the proofs);
each row runs its function as the row of the function does, with the stubs of its own callees.

The other 4 stubbed functions, `value`, `gram_match`, `receipt_parse` and `actions_split`, have no row of P-ST: the
stub of each assumes the predicate that the row of the function asserts, 1 C function used on both sides.

## Tier C: outside the proofs

- Calls into libcrypto (`EVP_Digest` and `EVP_sha256`, reached through `sha256()`) are replaced by stubs with the
  contract "may read the input, writes 32 bytes, returns 0 or 1". The library itself is not proven here.
- For mldsa-native its authors publish their own proofs. We would prove only our call into it; that proof is not
  written yet.
- `child_verify.c` (`fork`, `pipe`, `poll`) and `main()` of `emitter2.c`: CBMC does not model processes.
- The C library: in the arm model the proofs read the musl headers of the docker image of `tools/armhf/Dockerfile`, in
  the x86_64 model the headers of the host. The runner drops musl's asm labels (`__fstat_time64` and others), so the
  calls bind to CBMC's models of the POSIX names; of these only `fstat` is reached, and it is stubbed.
- A proof belongs to a revision of the source. Whether a given binary was built from that revision is a separate
  question.

## Status by code

Since 1.3.0 one table, `proofs/cbmc/modular.tsv`, holds every row, the 14 whole-function rows of P-R1 to P-R3, P-J1,
P-C1 to P-C4 and P-E1 included, and every row runs in both models. The column "1.4.0" counts its rows: the rows about
`src/v2/`, then in brackets the negative rows and the rows on a copy with the line counter of 1.2.0 (F-2). Each row
about `src/v2/` expects PROVEN in both models. The rows of every code but P-ST are those of 1.3.0, with every file
that they read unchanged: their results are those of the full run of 1.3.0, in which every row met its expect in
both models. The 24 rows of P-ST were run for 1.4.0 and meet theirs (`results/modular-6.11.0-x86_64/` and
`results/modular-6.11.0-arm/`). The 2 columns on the right are the record of earlier versions, x86_64 model only:
the modular run on the source of 1.2.0 (`results/modular-6.11.0-src-36c1d936/`, the same results as on the source of
1.1.0), with the source of 1.0.0 in brackets, and the whole-function run on the source of 1.0.0 (on the source of
1.2.0 its 4 rows of F-1 were run again, and all 4 are proven:
`results/modular-6.11.0-src-36c1d936/f1-whole-function.tsv`).

| Code | 1.4.0: rows of `modular.tsv` | Modular run, 1.2.0 (1.0.0) | Whole-function run, 1.0.0 (6.11.0) |
|---|---|---|---|
| P-R1, P-R2 | 3 | not needed | 3 of 3 |
| P-R3 | 4 (1 negative) | not needed | 4 of 4 |
| P-R4 | 1 (every length from 1 to 16 digits) | 1 of 1 | 1 of 1 |
| P-R5 | 151 (10 negative) | 151 of 151 (148 of 150) | 26 of 33 |
| P-R6 | 15 (1 negative) | 15 of 15 | not attempted |
| P-J1 | 3 (1 negative) | not needed | 3 of 3 |
| P-C1 to P-C4 | 1 | not needed | 1 of 1 |
| P-E1 | 3 | not needed | 3 of 3 |
| P-M1 | 3: `mandate_parse`, `bytewise_less`, `mandate_lists` (4 negative) | 3 of 3 (not assembled) | 0 of 1 |
| P-S1 to P-S5 | 1 (on the output of `receipt_parse`; 1 negative) | 1 of 1 | 1 of 1 (with an assumed precondition) |
| P-S6 | 4: `parse_line`, `scan_chunk`, `log_scan`, `log_scan-term-assume-finite-eintr` (9 negative; 2 proven rows on the copy with the counter of 1.2.0) | 3 of 3: `parse_line`, `scan_chunk`, `log_scan` (1 of 2) | not attempted |
| P-ST | 15: 2 for `int_value`, 7 for `f_rules`, 1 each for `quoted`, `hexdec`, `bytewise_less`, `mandate_lists`, `parse_line`, `scan_chunk` (9 negative) | no such rows | no such rows |

P-S6, row by row (as in 1.3.0):

- `parse_line`, `scan_chunk`, `log_scan`: expect PROVEN in both models. On the source of 1.2.0 `scan_chunk` failed in
  the arm model on the line counter of F-2 (`docs/FINDINGS.md`); version 1.3.0 makes that counter 64-bit.
- `log_scan-term-assume-finite-eintr`: termination of the read loop, under the 2 assumptions above, in both models.
  It is not unconditional termination.
- 2 rows on a copy of `src/v2/` with the `size_t` counter of 1.2.0 put back
  (`proofs/cbmc/old/ll-counter-size_t.patch`)
  expect PROVEN in both models: `scan_chunk-old-ll32-run-below-2e32` (a chunk after which at most 2^32 - 1 bytes
  follow the last line feed) and `log_scan-old-ll32`.
- 9 negative rows: 3 for `scan_chunk` (an ignored over-long line, a weak invariant, a wrong measure), 4 for `log_scan`
  (a removed check of the torn tail, of the file size, and of the bytes read against the size; and the measure without
  the `EINTR` assumption), and 2 on the copy with the old counter: `neg-scan_chunk-old-ll32` (PROVEN in the x86_64
  model; in the arm model the failure of the unsigned addition `cs->ll + 1u` at `store2.c` line 201 and nothing else)
  and `neg-scan_chunk-old-ll32-run-bound-2e32` (the bound 2^32 instead of 2^32 - 1: the same 2 results, which shows
  that the bound is tight).

P-ST, row by row:

- `refine-int_value`, `refine-int_value-s1`: the 2 stub texts of `int_value`. Each stub asks for a digit at a witness
  offset of the span; its callers leave that offset arbitrary, so the row assumes a digit at each of the 16 offsets.
- `refine-f_rules-t0` to `refine-f_rules-t6`: 1 row per receipt type, as the rows `f_rules-t<k>`, with the same
  contract model of `strtoull`.
- `refine-quoted`: the loop of `quoted` is replaced by its invariant, here with the 2 witness bytes whose class the
  stub assumes (`proofs/cbmc/inv/quoted-2-witnesses.json`).
- `refine-hexdec`, `refine-bytewise_less`, `refine-mandate_lists`: the 3 other stubs of the proof of
  `mandate_parse` that restate a contract by hand (its stubs of `gram_match` and `actions_split` share their
  predicate; `memchr` and `memcpy` are C library calls).
- `refine-parse_line`: with `receipt_parse` replaced by its stub, as in row `parse_line`.
- `refine-scan_chunk`: with `parse_line` and `receipt_parse` replaced by their stubs and the byte loop by its
  invariant, as in row `scan_chunk`.
- 9 negative rows, 1 for each stub text: a defect seeded into the function. 6 change a return value to one that the
  stub cannot give (`hexdec`, `int_value` for both texts, `f_rules`, `bytewise_less`, `mandate_lists`), 2 add a
  write that the stub does not make (`quoted` and `parse_line` on a refusal), 1 changes an output that the stub
  assumes unchanged (`scan_chunk` clears `sc->size`). Each must fail on its refinement assertion and on nothing else.
