# Properties

The board program has 6 C files, 2,277 lines (2,260 in version 1.0.0; S-1 and S-2 add 1 function each; F-1 in 1.2.0
changes 2 lines), and no call to `malloc`. Every limit is a compile-time constant of `src/v2/config2.h`: a mandate bundle is at most 8,639 bytes, a
receipt body at most 1,280 bytes, a receipt line at most 5,694 bytes including the line feed.

The codes below are the ones used in the `properties` column of the tables in `results/`.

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
| P-C1 to P-C4 | `cose_prefix`, `signed_bytes` | the 96-byte buffer does not overflow; the length is 97 to 101; 0 on a small buffer; no `size_t` overflow |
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
| P-S6 | `parse_line`, `scan_chunk`, `log_scan` | memory on any input; the return code is one of {0, 2, 5}; on 0 the last line and the torn tail fit their bounds |

## Tier C: outside the proofs

- Calls into libcrypto are replaced by stubs with the contract "writes 64 bytes, returns 0 or 1". The library itself
  is not proven here.
- mldsa-native is proven by its own authors. We would prove only our call into it; that proof is not written yet.
- `child_verify.c` (`fork`, `pipe`, `poll`) and `main()` of `emitter2.c`: CBMC does not model processes.
- A proof belongs to a revision of the source. Whether a given binary was built from that revision is a separate
  question.

## Status by code

Whole-function run: on the source of 1.0.0, not run again (the functions it alone covers are the same in 1.1.0 and
1.2.0); on the source of 1.2.0 only its 4 rows of F-1 were run again, and all 4 are proven
(`results/modular-6.11.0-src-36c1d936/f1-whole-function.tsv`).
Modular run: on the source of 1.2.0 (`results/modular-6.11.0-src-36c1d936/`), with the same results as on the source
of 1.1.0 (`results/modular-6.11.0-src-54287781/`); in brackets, on the source of 1.0.0.

| Code | Whole-function run (6.11.0) | Modular run (6.11.0) |
|---|---|---|
| P-R1, P-R2 | 3 of 3 | not needed |
| P-R3 | 4 of 4 | not needed |
| P-R4 | 1 of 1 | 1 of 1 (every length from 1 to 16 digits) |
| P-R5 | 26 of 33 | 151 of 151 (148 of 150) |
| P-R6 | not attempted | 15 of 15 |
| P-J1 | 3 of 3 | not needed |
| P-C1 to P-C4 | 1 of 1 | not needed |
| P-E1 | 3 of 3 | not needed |
| P-M1 | 0 of 1 | 3 of 3: `mandate_parse`, `bytewise_less`, `mandate_lists` (not assembled) |
| P-S1 to P-S5 | 1 of 1 (with an assumed precondition) | 1 of 1 (on the output of `receipt_parse`) |
| P-S6 | not attempted | 3 of 3: `parse_line`, `scan_chunk`, `log_scan` (1 of 2) |
