#!/usr/bin/env python3
"""gen-loop-contracts.py -- writes the loop-invariant files that goto-instrument --loop-contracts-file reads
(proofs/cbmc/inv/*.json). Bet B05 of "Tyche 2027", 06.12.2026. Run: python3 -I -B tools/gen-loop-contracts.py

The emitter source is NOT edited: an invariant is attached to a loop by (function, loop number) and names the
function's variables through a symbol map. CBMC accepts only a side-effect-free C expression there (no call), so the
readable pieces are assembled here and the JSON is generated; both are kept in git. Loop numbers come from
goto-instrument --show-loops on the binary before the contracts are applied (receipt2.c, store2.c, mandate2.c lines
are given next to each loop, as of the source tree they were written for).

Rules in every invariant:
  * no subtraction: the expression parser turns a - b into a + -b, and the unsigned-overflow check then fails on it;
  * a byte of a buffer is read only under a guard that keeps the index inside the part already scanned, and only at
    the WITNESS OFFSET b05_wit_k (b05_modular.h): "every byte scanned so far is in the class" is carried by one
    arbitrary offset.
Termination (version 1.3.0): 11 of the 12 loops below carry a "decreases" measure, which goto-instrument
--loop-contracts-file of CBMC 6.11.0 reads from the JSON and checks on every step ("Check decreases clause on loop
iteration" in the classic engine, "Check variant decreases after step" in DFCC): the loop of quoted (1), the 4 loops
of receipt_parse, the byte loop of scan_chunk (1) and the 5 loops of mandate_parse. No subtraction in a measure either:
an increasing unsigned counter c gets ~c (bitwise not: strictly decreasing while c does not wrap), a decreasing
counter gets itself; "a, b" is a lexicographic measure.
The read loop of log_scan (LS below) has NO measure, and its termination is NOT checked in row log_scan: read() may
fail with EINTR again and again in the model (b05_io_stubs.h), and the loop then retries with no state changed, so no
function of the state falls on every step. Row neg-log_scan-term-no-measure shows that the best single measure (~total)
fails there. Row log_scan-term-assume-finite-eintr checks termination only under 2 assumptions on the environment:
finitely many EINTR (-DB05_EINTR_BUDGET: read() fails with EINTR only finitely often in one scan) and at most 2^40
bytes read in one scan (B05_MAX_FILE of b05_io_stubs.h: the measure ~total falls on a read of n > 0 bytes only because
total stays at most 2^40, and once 2^40 bytes were read the read stub returns only 0 bytes, EINTR or EIO). A file that
keeps growing would keep the loop running with no EINTR at all. It is not a termination proof of the loop as such.
"""
import json, os, sys

def cls_ok(cls, c):
    """the byte c is in the class of the function pointer cls (receipt2.c lines 67-74); written from SPEC section 1"""
    lower = f"({c} >= 'a' && {c} <= 'z')"
    upper = f"({c} >= 'A' && {c} <= 'Z')"
    digit = f"({c} >= '0' && {c} <= '9')"
    name = f"({lower} || {digit} || {c} == '_')"
    arg = f"({lower} || {upper} || {digit} || {c} == '_' || {c} == '.' || {c} == '-')"
    label = f"({lower} || {digit} || {c} == '-')"
    hexd = f"({digit} || ({c} >= 'a' && {c} <= 'f'))"
    mlv = f"({c} == 'v' || {c} == 'i' || {c} == 'c' || {c} == 't' || {c} == '-')"
    return (f"(({cls} != cls_name || {name}) && ({cls} != cls_arg || {arg}) && ({cls} != cls_label || {label}) && "
            f"({cls} != cls_hex || {hexd}) && ({cls} != cls_mlv || {mlv}) && "
            f"({cls} == cls_name || {cls} == cls_arg || {cls} == cls_label || {cls} == cls_hex || {cls} == cls_mlv))")

CLS_SYMS = "cls_name,cls_name;cls_arg,cls_arg;cls_label,cls_label;cls_hex,cls_hex;cls_mlv,cls_mlv"

# receipt2.c line 82, in quoted():  while (q < n && q - st <= hi && cls((unsigned char)s[q])) q++;
QUOTED_0 = {
    "loop_id": "0",
    "invariants": "st <= q && q <= n && (!(st + b05_wit_k < q) || " + cls_ok("cls", "s[st + b05_wit_k]") + ")",
    "decreases": "~q",
    "symbol_map": "q,quoted::1::q;st,quoted::1::st;n,quoted::n;s,quoted::s;cls,quoted::cls;b05_wit_k,b05_wit_k;" + CLS_SYMS,
}

# the same loop for row refine-quoted (version 1.4.0): the stub of quoted() in s1_split_harness.c assumes the class of 2
# bytes, the one at the witness offset b05_wit_k of the span and the one at the absolute position b05_wit_abs, and the
# replay of that stub asserts both, so the invariant carries both
QUOTED_2W = dict(QUOTED_0,
    invariants=QUOTED_0["invariants"] + " && (!(st <= b05_wit_abs && b05_wit_abs < q) || " + cls_ok("cls", "s[b05_wit_abs]") + ")",
    symbol_map=QUOTED_0["symbol_map"].replace("b05_wit_k,b05_wit_k;", "b05_wit_k,b05_wit_k;b05_wit_abs,b05_wit_abs;"))
assert QUOTED_2W["symbol_map"] != QUOTED_0["symbol_map"]

# receipt_parse(), receipt2.c lines 301-311 (source of version 1.2.0; the line numbers below are those lines)
RP = [
    # line 301:  for (size_t i = n; i > 0; i--) if (line[i - 1] == ' ') { sp_ = line + i - 1; break; }
    {"loop_id": "0", "invariants": "i <= n && sp_ == 0", "decreases": "i",
     "symbol_map": "i,receipt_parse::1::1::i;n,receipt_parse::n;sp_,receipt_parse::1::sp_"},
    # line 306:  for (size_t i = 0; i < r->blen; i++) if ((unsigned char)line[i] < 0x20 || (unsigned char)line[i] > 0x7e) return -1;
    {"loop_id": "1", "invariants": "i <= r->blen", "decreases": "~i", "symbol_map": "i,receipt_parse::1::2::i;r,receipt_parse::r"},
    # line 308:  for (size_t i = 0; i < 128; i++) if (!cls_hex((unsigned char)r->sig[i])) return -1;
    {"loop_id": "2", "invariants": "i <= 128", "decreases": "~i", "symbol_map": "i,receipt_parse::1::3::1::i"},
    # line 311:  for (size_t i = 0; i < 4412; i++) if (b64val((unsigned char)r->sig[i]) < 0) return -1;
    {"loop_id": "3", "invariants": "i <= 4412", "decreases": "~i", "symbol_map": "i,receipt_parse::1::4::1::i"},
]

# ---- S-2 (lab revision 15, 09.12.2026): the byte loop of log_scan() is scan_chunk() of store2.c, its state is
# struct chunk_st (cs). Proof A (row scan_chunk): the byte loop; proof B (row log_scan, P-S6): the read loop, with
# scan_chunk() replaced by the contract that A proves. Until revision 14 both loops were in log_scan() and 1 json held
# them (loop 0 = the byte loop, loop 1 = the read loop); that proof did not fit in memory (23.5-30.1 M variables).
# The invariants are those of the S-2 prototype (s2-prototype/, 08.12.2026), which had them in the source under
# B05_S2_CONTRACTS; since revision 15 they are here, so the board source carries no CBMC text. An "assigns" clause is
# given for both loops: DFCC did not infer that the parse_line stub writes into *cs (prototype, error 1), nor errno and
# the read counter of the read() stub (error 2).
# A: every scan of a chunk starts from a state that log_scan can hand it; ll and nlines grow by at most i (1 per byte),
# a line that is not "over" fits line[] (ll <= MAX_RLINE - 1 = 5693), prevseq <= INT_MAX53 (so prevseq + 1 cannot
# wrap in parse_line), lastlen is the length of a parsed line. The bound on ll is written in 64-bit arithmetic
# (unsigned long long) in every machine model: in the rows on the copy with the counter of version 1.2.0 (ids with
# old-ll32) ll is a size_t, 4 bytes in the arm model, and a 32-bit sum entry + i in the invariant itself could wrap
# (in the source of 1.3.0 ll is a uint64_t); only the program's own arithmetic on cs->ll is to be checked. The loop
# keeps sc->size (parse_line keeps it: row parse_line asserts it, and its contract stub assumes it).
SC = [{"loop_id": "0",
       "invariants": ("i <= n && (cs->over == 0 || cs->over == 1) && (cs->over != 0 || cs->ll <= 5693) && "
                      "(unsigned long long)cs->ll <= (unsigned long long)__CPROVER_loop_entry(cs->ll) + (unsigned long long)i && "
                      "sc->nlines <= __CPROVER_loop_entry(sc->nlines) + i && "
                      "cs->prevseq <= 9007199254740991 && sc->lastlen <= 5693 && sc->size == __CPROVER_loop_entry(sc->size)"),
       "decreases": "~i",
       "assigns": "i, *cs, *sc, __CPROVER_object_whole(line)",
       "symbol_map": "i,scan_chunk::1::1::i;n,scan_chunk::n;cs,scan_chunk::cs;sc,scan_chunk::sc;line,scan_chunk::line"}]
# B: total == bytes returned by read() so far (ghost b05_read_total of b05_io_stubs.h, at most B05_MAX_FILE = 2^40);
# every complete line and the open line came out of those bytes (nlines, ll <= total: no counter can wrap); sc->size
# keeps the file size from fstat (the contract stub of scan_chunk keeps it, as row scan_chunk asserts); and when the
# ghost b05_long_run of s2_logscan_harness.c is set (after some chunk more than 2^32 - 1 bytes may follow the last line
# feed), more than 2^32 - 1 bytes were read, so total > 4294967295.
LS = [{"loop_id": "0",
       "invariants": ("total == b05_read_total && b05_read_total <= 1099511627776 && (cs.over == 0 || cs.over == 1) && "
                      "(cs.over != 0 || cs.ll <= 5693) && cs.ll <= total && sc->nlines <= total && "
                      "cs.prevseq <= 9007199254740991 && sc->lastlen <= 5693 && sc->size == __CPROVER_loop_entry(sc->size) && "
                      "(b05_long_run == 0 || total > 4294967295)"),
       "assigns": ("total, cs, *sc, __CPROVER_object_whole(line), __CPROVER_object_whole(buf), b05_read_total, "
                   "__CPROVER_errno, b05_long_run"),
       "symbol_map": ("total,log_scan::1::total;b05_read_total,b05_read_total;cs,log_scan::1::cs;sc,log_scan::sc;"
                      "line,log_scan::1::line;buf,log_scan::1::buf;__CPROVER_errno,__CPROVER_errno;b05_long_run,b05_long_run")}]

# Row log_scan-term-assume-finite-eintr (NOT unconditional termination): the same loop with the lexicographic measure
# (~total, b05_eintr_left), under 2 assumptions on the environment: -DB05_EINTR_BUDGET of b05_io_stubs.h (read() fails
# with EINTR only finitely often) and B05_MAX_FILE (at most 2^40 bytes read in one scan; the invariant carries
# total <= 2^40). A step that reads n > 0 bytes lowers ~total; an EINTR keeps total and lowers the budget; EIO and
# n == 0 leave the loop.
LS_FINITE_EINTR = [dict(LS[0], decreases="~total, b05_eintr_left",
                        assigns=LS[0]["assigns"] + ", b05_eintr_left",
                        symbol_map=LS[0]["symbol_map"] + ";b05_eintr_left,b05_eintr_left")]
# row neg-log_scan-term-no-measure: without that assumption the best single measure, ~total, must FAIL (an EINTR step
# leaves total unchanged)
LS_NO_MEASURE = [dict(LS[0], decreases="~total")]

# ---- S-1 (lab revision 15): mandate_parse() of mandate2.c, row mandate_parse (P-M1, DFCC). The 5 long loops: the
# body (up to 4 097 bytes), the ED line and the ML line (up to n), the 128 hex digits and the 4 412 base64url characters.
# From the S-1 prototype (s1-prototype/inv-mandate_parse.json, 08.12.2026), unchanged.
MP = [
    {"loop_id": "0", "invariants": "p <= n && p <= 4097", "decreases": "~p", "symbol_map": "p,mandate_parse::1::p;n,mandate_parse::n"},
    {"loop_id": "1", "invariants": "e0 <= p && p <= n", "decreases": "~p",
     "symbol_map": "p,mandate_parse::1::p;n,mandate_parse::n;e0,mandate_parse::1::e0"},
    {"loop_id": "2", "invariants": "i <= 128", "decreases": "~i", "symbol_map": "i,mandate_parse::1::1::1::i"},
    {"loop_id": "3", "invariants": "m0 <= p && p <= n", "decreases": "~p",
     "symbol_map": "p,mandate_parse::1::p;n,mandate_parse::n;m0,mandate_parse::1::m0"},
    {"loop_id": "4", "invariants": "i <= 4412", "decreases": "~i", "symbol_map": "i,mandate_parse::1::2::1::i"},
]

# ---- negative tests (rows neg-* of modular.tsv): each must make CBMC FAIL, so the checks are not vacuous.
# too strong: "q < n" is false when the scan stops at the end of the buffer -> the invariant is not preserved
NEG_QUOTED_STRONG = dict(QUOTED_0, invariants=QUOTED_0["invariants"].replace("q <= n", "q < n", 1))
# too weak: without the class of the witness byte the span cannot be shown to be in the class after the loop
NEG_QUOTED_WEAK = dict(QUOTED_0, invariants="st <= q && q <= n")
# without "prevseq <= INT_MAX53" the step case cannot exclude prevseq + 1 wrapping in parse_line (since revision 15 on
# the byte loop of scan_chunk; until then on both loops of log_scan)
NEG_SC = [dict(x, invariants=x["invariants"].replace(" && cs->prevseq <= 9007199254740991", "")) for x in SC]
# wrong measure: q grows on every step, so "q decreases" must fail (the decreases check is not vacuous)
NEG_QUOTED_DEC = dict(QUOTED_0, decreases="q")
# the same for the DFCC engine: i grows on every step of the byte loop of scan_chunk
NEG_SC_DEC = [dict(SC[0], decreases="i")]
assert NEG_QUOTED_STRONG["invariants"] != QUOTED_0["invariants"] and all(a["invariants"] != b["invariants"] for a, b in zip(NEG_SC, SC))

FILES = {
    "quoted.json": {"quoted": [QUOTED_0]},
    "quoted-2-witnesses.json": {"quoted": [QUOTED_2W]},
    "receipt_parse.json": {"receipt_parse": RP},
    "scan_chunk.json": {"scan_chunk": SC},
    "log_scan.json": {"log_scan": LS},
    "mandate_parse.json": {"mandate_parse": MP},
    "neg-quoted-strong.json": {"quoted": [NEG_QUOTED_STRONG]},
    "neg-quoted-weak.json": {"quoted": [NEG_QUOTED_WEAK]},
    "neg-scan_chunk-noprevseq.json": {"scan_chunk": NEG_SC},
    "neg-quoted-decreases.json": {"quoted": [NEG_QUOTED_DEC]},
    "neg-scan_chunk-decreases.json": {"scan_chunk": NEG_SC_DEC},
    "log_scan-term-finite-eintr.json": {"log_scan": LS_FINITE_EINTR},
    "neg-log_scan-term-no-measure.json": {"log_scan": LS_NO_MEASURE},
}

def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    for name, funcs in FILES.items():
        doc = {"functions": [{fn: loops} for fn, loops in funcs.items()]}
        with open(os.path.join(outdir, name), "w") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        print("wrote", name)

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "proofs", "cbmc", "inv"))
