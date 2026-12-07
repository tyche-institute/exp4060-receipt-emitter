"""mk-modular-tsv.py -- writes proofs/cbmc/modular.tsv, the rows tools/run-modular.sh runs (bet B05, 06.12.2026).
Usage (from B05/): python3 -I -B tools/mk-modular-tsv.py proofs/cbmc/modular.tsv"""
import sys
out = sys.argv[1]
VUW = ("value@97:17,value@125:17,value@137:17,memcmp:18,strlen:18,b05_enum_is_option:17,b05_value_short_ok:17,"
       "b05_actions_wellformed@101:17,b05_actions_wellformed@105:34")
GUW = ("gram_match@152:28,harness:28,strlen:18,memcmp:18,b05_gram_chain:28,b05_gram_struct:18,b05_value_short_ok:17,"
       "b05_enum_is_option:17,b05_actions_wellformed@101:17,b05_actions_wellformed@105:34")
RUW = ("receipt_parse@305:8,receipt_parse@308:27,strcmp:18,strlen:66,memcmp:18,b05_gram_match_stub:27,b05_gram_chain:27,"
       "b05_value_short_ok:17,b05_enum_is_option:17,b05_actions_wellformed@101:17,b05_actions_wellformed@105:34,"
       "b05_cstr_in:8,b05_rp_needed:18")
FRUW = "harness:33,b05_gram_chain:27,strlen:81,fval:27,strcmp:66,is_h64:65,f_rules:9,strtoull:25"
LSUW = "strcmp:25,strlen:66,memcmp:33,hexdec:33,b05_cstr_in:8"
LSREP = "open:b05_open,fstat:b05_fstat,read:b05_read,close:b05_close,receipt_parse:b05_receipt_parse_stub"
LSREP_PL = LSREP + ",parse_line:b05_parse_line_stub"
RREP = "gram_match:b05_gram_match_stub,f_rules:b05_f_rules_stub,int_value:b05_int_value_stub"
FOLDUW = "harness:65,strlen:66,strcmp:25,memcmp:33,hexdec:33,b05_cstr_in:8"
H = ["id", "properties", "harness", "files", "defines", "patch", "json", "replace", "preunwind", "unwind", "xflags",
     "engine", "timeout_s", "sanity", "expect"]
rows = []
def row(**k):
    d = dict(files="-", defines="-", patch="-", json="-", replace="-", preunwind="-", unwind="-", xflags="-",
             engine="classic", timeout_s="1800", sanity="yes", expect="PROVEN")
    d.update(k); rows.append([d[h] for h in H])
# P-R5: quoted (the generic scanner, all 5 classes and bounds)
row(id="quoted", properties="P-R5", harness="gram_quoted_inv_harness.c", json="quoted.json")
# P-R5: value, one run per kind; V_ENUM one run per option list
KINDS = ["INT", "H64", "LIT2", "B01", "PQD", "LABEL", "MLV", "NAME", "NAMEDASH", "ARG", "ID", "EXPLIT"]
for k in KINDS:
    row(id=f"value-{k}", properties="P-R5", harness="gram_value_inv_harness.c", defines=f"-DKIND=V_{k}",
        json="quoted.json", unwind=VUW)
OPTS = ["ALG", "RSR", "DEC", "CHR", "ROLE", "OUT", "RFR", "KIND", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "FRSRC", "SIGS"]
for o in OPTS:
    row(id=f"value-ENUM-{o}", properties="P-R5", harness="gram_value_inv_harness.c", defines=f"-DKIND=V_ENUM -DOPTS=O_{o}",
        json="quoted.json", unwind=VUW, timeout_s="7200" if o == "CHR" else "3600")   # CHR: 1 457 s alone, > 3 600 s under load
row(id="value-ACTIONS", properties="P-R5", harness="gram_value_inv_harness.c", defines="-DKIND=V_ACTIONS -DB05_NARROW",
    json="quoted.json", unwind=VUW, timeout_s="3600")
# P-R5: gram_match, one run per table member (value() replaced by its contract stub)
TABLES = [("G_RS", 26), ("G_CK", 15), ("G_IN", 13), ("G_OU", 11), ("G_RF", 13), ("G_RE", 9), ("G_FA", 10), ("G_M", 19), ("G_CFG", 3)]
for t, nf in TABLES:
    for j in range(nf):
        row(id=f"gram_match-{t}-{j:02d}", properties="P-R5", harness="gram_match_harness.c", defines=f"-DTABLE={t} -DFIELD={j}",
            replace="value:b05_value_stub", unwind=GUW,
            # G_M: 1 298 s and 1 585 s alone (members 5, 18), > 3 600 s under load; its member 0 is V_ACTIONS (open), so the
            # sanity run of G_M goes on member 1
            timeout_s="7200" if t == "G_M" else "3600" if nf > 15 else "2400",
            sanity="yes" if j == (1 if t == "G_M" else 0) else "no")
# P-R4 at full size (backs the int_value stub of receipt_parse)
row(id="int_value-full", properties="P-R4", harness="int_harness_full.c", unwind="harness:17,int_value:17")
# P-R6: f_rules per type (backs the f_rules stub), receipt_parse per case
for t in range(7):
    row(id=f"f_rules-t{t}", properties="P-R6", harness="f_rules_harness.c", defines=f"-DFRT={t}", unwind=FRUW)
for t in range(8):
    row(id=f"receipt_parse-t{t}", properties="P-R6", harness="receipt_parse_harness.c", defines=f"-DRPTYPE={t}",
        json="receipt_parse.json", replace=RREP, unwind=RUW, xflags="--object-bits 12", timeout_s="3600")
# P-S1..P-S5 from exactly what P-R6 proves
row(id="fold-from-parse", properties="P-S1 P-S2 P-S3 P-S4 P-S5", harness="fold_harness.c", files="receipt2.c store2.c",
    defines="-DFROM_PARSE", unwind=FOLDUW)
# P-S6: parse_line on any line (receipt_parse stub), then the start-up scan on any file (file system stubs, parse_line
# and receipt_parse stubs, DFCC loop contracts)
row(id="parse_line", properties="P-S6", harness="parseline_harness.c", replace="receipt_parse:b05_receipt_parse_stub",
    unwind=LSUW, timeout_s="3600")
row(id="log_scan", properties="P-S6", harness="logscan_harness.c", json="log_scan.json", replace=LSREP_PL,
    unwind=LSUW, engine="dfcc", timeout_s="5400")
# negative tests: each must FAIL on the named property (the checks above are not vacuous)
row(id="neg-quoted-inv-too-strong", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-strong.json",
    sanity="no", expect="FAILED:invariant")
row(id="neg-quoted-inv-too-weak", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-weak.json",
    sanity="no", expect="FAILED:P-R5")
row(id="neg-quoted-no-end-check", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", patch="neg/quoted-no-end-check.patch",
    json="quoted.json", sanity="no", expect="FAILED:dereference failure")
# one more unwinding of the digit loop, so the run fails on the contract (17 digits), not on the unwinding bound
row(id="neg-value-INT-17-digits", properties="P-R5 (neg)", harness="gram_value_inv_harness.c", defines="-DKIND=V_INT",
    patch="neg/int-17-digits.patch", json="quoted.json", unwind=VUW.replace("value@97:17", "value@97:18"), sanity="no",
    expect="FAILED:P-R5")
# the class in inv/quoted.json is written from SPEC section 1, not from cls_hex: a wider class breaks the invariant
row(id="neg-value-H64-hex-accepts-g", properties="P-R5 (neg)", harness="gram_value_inv_harness.c", defines="-DKIND=V_H64",
    patch="neg/hex-accepts-g.patch", json="quoted.json", unwind=VUW, sanity="no", expect="FAILED:loop invariant is preserved")
# receipt_parse ignores the refusal of int_value: a seq above 2^53-1 would reach fold_line
row(id="neg-receipt_parse-int-refusal-ignored", properties="P-R6 (neg)", harness="receipt_parse_harness.c", defines="-DRPTYPE=5",
    patch="neg/rp-int-refusal-ignored.patch", json="receipt_parse.json", replace=RREP, unwind=RUW, xflags="--object-bits 12",
    timeout_s="3600", sanity="no", expect="FAILED:P-R6")
row(id="neg-log_scan-no-tail-check", properties="P-S6 (neg)", harness="logscan_harness.c", patch="neg/ls-no-tail-check.patch",
    json="log_scan.json", replace=LSREP_PL, unwind=LSUW, engine="dfcc", timeout_s="5400", sanity="no",
    expect="FAILED:P-S6")
row(id="neg-log_scan-inv-no-prevseq-bound", properties="P-S6 (neg)", harness="logscan_harness.c", json="neg-log_scan-noprevseq.json",
    replace=LSREP_PL, unwind=LSUW, engine="dfcc", timeout_s="5400", sanity="no", expect="FAILED:precondition *prevseq <= 2^53-1")   # the parse_line stub; not run: see README
with open(out, "w") as f:
    f.write("# " + "\t".join(H) + "\n")
    f.write("# modular CBMC proofs of B05 (tools/run-modular.sh). files: extra src/v2 files (or *_stubs.c); patch: a seeded defect\n")
    f.write("# applied to a copy of src/v2 (negative tests); unwind/preunwind: origin specs (tools/resolve-unwind.py); expect: PROVEN or FAILED:<text>\n")
    for r in rows: f.write("\t".join(r) + "\n")
print(len(rows), "rows;", sum(1 for r in rows if r[13] == "yes"), "sanity runs")
