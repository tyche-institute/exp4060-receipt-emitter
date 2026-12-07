#!/usr/bin/env python3
"""gen-loop-contracts.py -- writes the loop-invariant files that goto-instrument --loop-contracts-file reads
(proofs/cbmc/inv/*.json). Bet B05 of "Tyche 2027", 06.12.2026. Run: python3 -I -B tools/gen-loop-contracts.py

The emitter source is NOT edited: an invariant is attached to a loop by (function, loop number) and names the
function's variables through a symbol map. CBMC accepts only a side-effect-free C expression there (no call), so the
readable pieces are assembled here and the JSON is generated; both are kept in git. Loop numbers come from
goto-instrument --show-loops on the binary before the contracts are applied (receipt2.c, store2.c, mandate2.c lines
are given next to each loop).

Rules in every invariant:
  * no subtraction: the expression parser turns a - b into a + -b, and the unsigned-overflow check then fails on it;
  * a byte of a buffer is read only under a guard that keeps the index inside the part already scanned, and only at
    the WITNESS OFFSET b05_wit_k (b05_modular.h): "every byte scanned so far is in the class" is carried by one
    arbitrary offset.
Termination of a loop with an invariant is NOT checked by CBMC 6.11.0 for these files (no decreases clause): the
proofs are partial-correctness proofs for those loops, which the README says.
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
    "symbol_map": "q,quoted::1::q;st,quoted::1::st;n,quoted::n;s,quoted::s;cls,quoted::cls;b05_wit_k,b05_wit_k;" + CLS_SYMS,
}

# receipt_parse(), receipt2.c lines 291-301
RP = [
    # line 291:  for (size_t i = n; i > 0; i--) if (line[i - 1] == ' ') { sp_ = line + i - 1; break; }
    {"loop_id": "0", "invariants": "i <= n && sp_ == 0",
     "symbol_map": "i,receipt_parse::1::1::i;n,receipt_parse::n;sp_,receipt_parse::1::sp_"},
    # line 296:  for (size_t i = 0; i < r->blen; i++) if (line[i] < 0x20 || line[i] > 0x7e) return -1;
    {"loop_id": "1", "invariants": "i <= r->blen", "symbol_map": "i,receipt_parse::1::2::i;r,receipt_parse::r"},
    # line 298:  for (size_t i = 0; i < 128; i++) if (!cls_hex(r->sig[i])) return -1;
    {"loop_id": "2", "invariants": "i <= 128", "symbol_map": "i,receipt_parse::1::3::1::i"},
    # line 301:  for (size_t i = 0; i < 4412; i++) if (b64val(r->sig[i]) < 0) return -1;
    {"loop_id": "3", "invariants": "i <= 4412", "symbol_map": "i,receipt_parse::1::4::1::i"},
]

# ---- log_scan() of store2.c (P-S6). Loop 0 = the byte loop (store2.c line 209), loop 1 = the read loop (line 204).
# total == bytes returned by read() so far (ghost b05_read_total of b05_io_stubs.h, at most B05_MAX_FILE = 2^40);
# every complete line and the current partial line came out of those bytes, so nlines + ll <= total (no counter can
# wrap); a line that is not "over" fits line[] with room for nothing more (ll <= MAX_RLINE - 1 = 5693); prevseq is the
# seq of a parsed line (<= INT_MAX53), so prevseq + 1 cannot wrap; lastlen is the length of a parsed line.
# The separate "<= total" conjuncts keep every sum below 2^41, so no sum in the invariant can wrap either.
LS_COMMON = ("total == b05_read_total && b05_read_total <= 1099511627776 && ll <= total && sc->nlines <= total && "
             "(over == 0 || over == 1) && (over != 0 || ll <= 5693) && prevseq <= 9007199254740991 && sc->lastlen <= 5693")
LS_SYMS = ("total,log_scan::1::total;b05_read_total,b05_read_total;ll,log_scan::1::ll;sc,log_scan::sc;"
           "over,log_scan::1::over;prevseq,log_scan::1::prevseq")
LS = [
    {"loop_id": "0",
     "invariants": "0 <= i && i <= n && n <= 65536 && sc->nlines + ll + n <= total + i && " + LS_COMMON,
     "symbol_map": "i,log_scan::1::4::1::2::i;n,log_scan::1::4::1::n;" + LS_SYMS},
    {"loop_id": "1",
     "invariants": "sc->nlines + ll <= total && " + LS_COMMON,
     "symbol_map": LS_SYMS},
]

# ---- negative tests (rows neg-* of modular.tsv): each must make CBMC FAIL, so the checks are not vacuous.
# too strong: "q < n" is false when the scan stops at the end of the buffer -> the invariant is not preserved
NEG_QUOTED_STRONG = dict(QUOTED_0, invariants=QUOTED_0["invariants"].replace("q <= n", "q < n", 1))
# too weak: without the class of the witness byte the span cannot be shown to be in the class after the loop
NEG_QUOTED_WEAK = dict(QUOTED_0, invariants="st <= q && q <= n")
# without "prevseq <= INT_MAX53" the step case cannot exclude prevseq + 1 wrapping in parse_line
NEG_LS = [dict(x, invariants=x["invariants"].replace(" && prevseq <= 9007199254740991", "")) for x in LS]
assert NEG_QUOTED_STRONG["invariants"] != QUOTED_0["invariants"] and all(a["invariants"] != b["invariants"] for a, b in zip(NEG_LS, LS))

FILES = {
    "quoted.json": {"quoted": [QUOTED_0]},
    "receipt_parse.json": {"receipt_parse": RP},
    "log_scan.json": {"log_scan": LS},
    "neg-quoted-strong.json": {"quoted": [NEG_QUOTED_STRONG]},
    "neg-quoted-weak.json": {"quoted": [NEG_QUOTED_WEAK]},
    "neg-log_scan-noprevseq.json": {"log_scan": NEG_LS},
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
