# Machine models: x86_64 and arm, and the 32-bit line counter of scan_chunk

## What differs between the 2 models

The board runs the program on 32-bit ARM (armhf). Until 1.2.0 every proof used the machine model of the host, x86_64.
From 1.3.0 on, `tools/run-modular.sh` runs the table in either model (`ARCH=x86_64` or `ARCH=arm`):

| | x86_64 | arm |
|---|---|---|
| `size_t`, pointer, `long` | 8 bytes | 4 bytes |
| `char` | signed | unsigned |
| byte order | little-endian | little-endian |
| C library headers | the host's | musl 1.2.5 for armhf (Alpine 3.21) |

`uint64_t`, `int` and `off_t` have the same size in both models.

## How the table is run in each model

- x86_64: `goto-cc` compiles the C files on the host, which selects CBMC's 64-bit model.
- arm: every C file is preprocessed for armhf beforehand by `tools/armhf-cpp.sh` (gcc 14.2.0 and the musl headers in the
  docker image of `tools/armhf/Dockerfile`, run under QEMU user emulation), then `goto-cc -mcpu=cortex-a9` reads the
  preprocessed files, which selects CBMC's 32-bit ARM model. CBMC itself runs on the host. The RESULTS.md of an arm run
  names the image (tag and local image id) and its gcc version line.
- In both models a probe (`proofs/cbmc/model_probe.c`) is built and checked exactly as a row before the job list, and
  the run stops if the measured model is not the one asked for.
- A row of `proofs/cbmc/modular.tsv` may give one expect per model: `x86_64=<expect>; arm=<expect>`. 2 rows do:
  `neg-scan_chunk-old-ll32` and `neg-scan_chunk-old-ll32-run-bound-2e32` (below).

## What failed in the arm model on the source of 1.2.0, and why the x86_64 model could not show it

Up to version 1.2.0 `store2.c` kept the length of the open line in `struct chunk_st { size_t ll; ... }`. Version 1.3.0
makes that counter a `uint64_t` (the last section). The rows of this section and the next run on a copy of `src/v2`
with the `size_t` put back (`proofs/cbmc/old/ll-counter-size_t.patch`; the patched `store2.c` is that of 1.2.0, byte
for byte), so they show the source of 1.2.0; their ids end in or contain `old-ll32`.

For every byte of a line that is
longer than `MAX_RLINE - 1` (5,693) bytes, line 201 does `cs->ll++` (`else { cs->over = 1; cs->ll++; }`). The proof
of `scan_chunk` (row `neg-scan_chunk-old-ll32`, harness `proofs/cbmc/s2_chunk_harness.c`) allows any state that `log_scan` can hand
over, with a line counter of up to 2^40 (`B05_MAX_FILE`, the limit of one scan in `proofs/cbmc/b05_io_stubs.h`).

- In the arm model `size_t` has 4 bytes. The counter can hold 2^32 - 1 = 4,294,967,295, and the next byte of the same
  over-long line wraps it to 0: the wrap comes at the 2^32-th byte after the last line feed. CBMC reports this as
  `arithmetic overflow on unsigned + in cs->ll + 1u` at `store2.c` line 201, under 2 property ids
  (`scan_chunk.overflow.2` and `scan_chunk.overflow.5`: the 2 copies of the loop body that the loop-contract step
  makes). A trace starts the chunk with `cs->ll = 4294967295` and `over = 1`.
- In the x86_64 model `size_t` has 8 bytes, and a counter of at most 2^40 plus at most 65,536 bytes of a chunk cannot
  wrap. The same property holds there. So no run in the host model could show this.
- On the path of the wrap the program stays memory safe: every write stays inside `line[0..MAX_RLINE-1)` (after the
  wrap the next 5,693 bytes are written again from `line[0]`), `over` stays 1, and the next line feed makes
  `scan_chunk` return 2. After the wrap the counter is wrong (too small).

What row `neg-scan_chunk-old-ll32` fails on, in the arm model: only that property of the program, and nothing else.
Its expect is

    x86_64=PROVEN; arm=FAILEDONLY~^\[scan_chunk\.overflow\.[0-9]+\] line 201 arithmetic overflow on unsigned \+ in cs->ll \+ 1u$

Every failed property line, with its property id, must be the unsigned addition of line 201 (the
guarded `line[cs->ll++]` of line 200 prints the same description, and so could a property of the harness; the id and
the line number tell them apart). CBMC does not cut a path at a failed overflow check, so every other property of
`scan_chunk` holds on wrapped states too. The sums that the proof itself forms with `ll` (the bound `ll0 + n` in the
harness, the same bound in the contract stub of `scan_chunk` in `proofs/cbmc/s2_logscan_harness.c`, and
`__CPROVER_loop_entry(cs->ll) + i` in the loop invariant of `tools/gen-loop-contracts.py`) are written in 64-bit
arithmetic in every model, so that they cannot overflow themselves. Before that change the arm run of `scan_chunk`
failed on 6 checks: 3 proof-side sums (`harness.overflow.1`, `_fn.overflow.5` and `_fn.overflow.7`), 1 step check of
the 32-bit invariant (`scan_chunk.loop_invariant_step.4`) and the 2 checks of the program at line 201; each `log_scan`
row failed on 1 check (the sum `ll0 + n` in the contract stub). In the x86_64 model the change leaves every verdict
and check count as it was.

Row `log_scan-old-ll32` (the read loop on the same copy, with `scan_chunk` replaced by its contract) is PROVEN in both
models. The contract stub assumes what proof A shows in each model; in the arm model proof A holds on that copy except
for the counter property above.

## A scan in which the old counter could wrap returned 2

What the rows show, in both models, under the assumptions of the file stubs of `proofs/cbmc/b05_io_stubs.h` (at most
2^40 bytes read in one scan):

- `parse_line` keeps `sc->size`: row `parse_line` asserts "P-S6 parse_line keeps sc->size" (`sc->size == sz0`), and
  its contract stub (`proofs/cbmc/b05_scan_stubs.h`) assumes `sc->size == sz0`. `scan_chunk` keeps it too: row
  `scan_chunk` asserts "S2-A scan_chunk keeps sc->size" (`sc->size == sz0`, on both results), and its contract stub in
  `proofs/cbmc/s2_logscan_harness.c` assumes `sc->size == sz0`. The loop invariants of `scan_chunk` and of the read
  loop carry `sc->size == __CPROVER_loop_entry(sc->size)`.
- Row `log_scan-old-ll32` (on the copy) and rows `log_scan` and `log_scan-term-assume-finite-eintr` (on the source)
  assert "P-S6 a scan that does not return 2 has read at most
  MAX_LOG - MAX_RUN_BYTES bytes" and "P-S6 a scan in which more than 2^32 - 1 bytes may follow the last line feed
  returns 2". The second uses a ghost variable of the harness, `b05_long_run`: the contract stub of `scan_chunk` sets it
  when `B05_LONG_RUN(ll0, n)` holds (`ll0 + n > 4294967295`, a macro of `proofs/cbmc/b05_scan_stubs.h`), that is,
  when after this chunk more than 2^32 - 1 bytes may follow the last line feed.
  The bound is the same in both models. Both assertions hold in both models, and the reachability point "long run
  possible" is reached in both. On the copy in the arm model this covers every chunk in which the 4-byte counter can
  wrap; on the source, and in the x86_64 model, it is a true statement about very long lines.
- The ghost condition is needed for a wrap: row `scan_chunk-old-ll32-run-below-2e32` (`-DB05_RUN_BELOW_2E32`: the harness
  assumes `!B05_LONG_RUN(ll0, n)`, the negation of the same macro, only under this define) is PROVEN in both models, the unsigned addition at
  `store2.c` line 201 included. So in a chunk without the ghost condition the counter does not wrap. The bound is
  tight: row `neg-scan_chunk-old-ll32-run-bound-2e32` (the bound 4294967296) is PROVEN in the x86_64 model and fails in the arm
  model on the addition at line 201 only.
- The 2 checks of `log_scan` that make this true are both needed: row `neg-log_scan-no-total-check` (without
  `if (total != sc->size) return 2;`, line 225) and row `neg-log_scan-no-size-check` (without the check of
  `MAX_LOG - MAX_RUN_BYTES`, line 213) each fail on both new assertions, in both models.
- Memory safety on wrapped states: in the arm model `neg-scan_chunk-old-ll32` fails only on the addition at line 201,
  and `log_scan-old-ll32` is PROVEN.

The condition of the ghost and the assumption of row `scan_chunk-old-ll32-run-below-2e32` are one macro, taken as it is in the
one and negated in the other, so the 2 halves of the argument cannot drift apart: a chunk in which the counter can
wrap sets the ghost, and a scan with the ghost set returns 2. What still rests on reading, as before: that
`parse_line` writes no object other than those its row checks (read off its 26 lines, `store2.c` 165-190). On its -1 path the row checks that `*sc`, `*cur`, `prevhash`, `*prevseq` and `*linkbad` are unchanged.

## The fix: a 64-bit counter (applied in 1.3.0)

Version 1.3.0 changes 1 line of `store2.c` (line 194): `struct chunk_st { uint64_t ll; ... }`. The counter cannot wrap
below 2^64 in either model. The 3 rows about `src/v2` that the old counter touched are PROVEN in both models, each
with its reachability run: `scan_chunk`, `log_scan` and `log_scan-term-assume-finite-eintr`.

Compiled with `gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -Wno-unused-parameter -O2 -c store2.c`:

- x86_64 host, gcc 13.3.0: no warning with either counter; the 2 object files are byte-identical (both types are
  64-bit there).
- armhf, gcc 14.2.0 in the image of `tools/armhf/Dockerfile`: no warning with either counter; the text section grows
  from 4,178 to 4,226 bytes (+48).

"No new warning" holds for these flags. With `-Wconversion` added, the armhf build of the new file reports 1
narrowing, at `store2.c` line 198: `cs->ll` (now `uint64_t`) is passed as the `size_t` length to `parse_line`. It is
harmless: that call happens only when `over == 0`, and then `ll` is at most 5,693 (the invariant). The file of 1.2.0
has no such warning. The fix stays at 1 line.

What the rows do and do not check about the fix:

- No row checks that narrowing as a property of its own: the runs have no conversion check. That the value fits rests
  on the loop invariant of `scan_chunk`, `over != 0 || ll <= 5693`, which the row `scan_chunk` checks on every step in
  both models.
- No reachability point marks the branch of an over-long line (line 201). That the harness reaches it is shown by the
  2 negative rows on the copy with the old counter, which fail exactly there in the arm model.
- In the x86_64 model the copy with the old counter is the same program as the source, because `size_t` and
  `uint64_t` have 8 bytes there. The rows on the copy say something new only in the arm model.
