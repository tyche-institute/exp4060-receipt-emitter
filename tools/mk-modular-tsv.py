"""mk-modular-tsv.py -- writes proofs/cbmc/modular.tsv, the rows tools/run-modular.sh runs (bet B05, 06.12.2026;
lab revision 15, 09.12.2026: the rows of S-1 and S-2, unwind specs by function -- H-27).
Usage (from B05/): python3 -I -B tools/mk-modular-tsv.py proofs/cbmc/modular.tsv"""
import sys
out = sys.argv[1]
# Unwind specs name loops by function (H-27): S-1 moves the lines of receipt2.c. Until revision 15: value@97, @125, @137
# (all 17), gram_match@152 (28), receipt_parse@305 (8) and @308 (27), and the 2 loops of b05_actions_wellformed, which
# no row calls since S-1 (its walk left the contract of value(V_ACTIONS)). receipt_parse:27 also bounds the loop over
# the 7 types by 27 instead of 8; t is a constant there, so the unwinding stops at 7 either way.
VUW = "value:17,memcmp:18,strlen:18,b05_enum_is_option:17,b05_value_short_ok:17"
GUW = ("gram_match:28,harness:28,strlen:18,memcmp:18,b05_gram_chain:28,b05_gram_struct:18,b05_value_short_ok:17,"
       "b05_enum_is_option:17")
RUW = ("receipt_parse:27,strcmp:18,strlen:66,memcmp:18,b05_gram_match_stub:27,b05_gram_chain:27,"
       "b05_value_short_ok:17,b05_enum_is_option:17,b05_cstr_in:8,b05_rp_needed:18")
FRUW = "harness:33,b05_gram_chain:27,strlen:81,fval:27,strcmp:66,is_h64:65,f_rules:9,strtoull:25"
LSUW = "strcmp:25,strlen:66,memcmp:33,hexdec:33,b05_cstr_in:8"
LSREP = "open:b05_open,fstat:b05_fstat,read:b05_read,close:b05_close,receipt_parse:b05_receipt_parse_stub"
LSREP_PL = LSREP + ",parse_line:b05_parse_line_stub"
LSREP_S2 = LSREP_PL + ",scan_chunk:b05_scan_chunk_stub"      # S-2: log_scan with scan_chunk replaced by the contract of A
SCREP = "parse_line:b05_parse_line_stub,receipt_parse:b05_receipt_parse_stub"
# S-1: the uses of actions_split, and the stubs of the mandate_parse proof (s1_contracts.h)
ASUW = "actions_split:17,b05_as_arith:17"
MREP = ("gram_match:b05_gram_match_stub,actions_split:b05_actions_split_stub,int_value:b05_int_value_stub_s1,hexdec:b05_hexdec_stub,"
        "memchr:b05_memchr_stub,memcpy:b05_memcpy_s1,bytewise_less:b05_bytewise_less_stub,mandate_lists:b05_mandate_lists_stub")
MUW = ("mandate_parse:20,strlen:34,memcmp:65,b05_mandate_lists_stub:17,b05_gram_match_stub:20,b05_gram_chain:20,"
       "b05_value_short_ok:17,b05_enum_is_option:17,b05_actions_split_stub:17,b05_as_arith:17")
CAD = "--sat-solver cadical"       # S-1 proofs: MiniSat did not answer on the AS formula in 15 min, CaDiCaL did (H-24)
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
# S-1: actions_split is the only walk over the actions array; value(V_ACTIONS) calls it (its contract stub here)
row(id="actions_split", properties="P-R5 (S-1)", harness="s1_split_harness.c", replace="quoted:b05_quoted_stub",
    unwind=ASUW, xflags=CAD, timeout_s="3600")
row(id="value-ACTIONS", properties="P-R5", harness="s1_value_actions_harness.c", json="quoted.json",
    replace="actions_split:b05_actions_split_stub", unwind=VUW + ",b05_actions_split_stub:17,b05_as_arith:17", xflags=CAD,
    timeout_s="3600")
# P-R5: gram_match, one run per table member (value() replaced by its contract stub)
TABLES = [("G_RS", 26), ("G_CK", 15), ("G_IN", 13), ("G_OU", 11), ("G_RF", 13), ("G_RE", 9), ("G_FA", 10), ("G_M", 19), ("G_CFG", 3)]
for t, nf in TABLES:
    for j in range(nf):
        row(id=f"gram_match-{t}-{j:02d}", properties="P-R5", harness="gram_match_harness.c", defines=f"-DTABLE={t} -DFIELD={j}",
            replace="value:b05_value_stub", unwind=GUW,
            # G_M: 1 298 s and 1 585 s alone (members 5, 18), up to 7 194 s under load (H-18), so 10 800 s since revision 15;
            # its member 0 was V_ACTIONS (open until S-1), so the sanity run of G_M goes on member 1
            timeout_s="10800" if t == "G_M" else "3600" if nf > 15 else "2400",
            sanity="yes" if j == (1 if t == "G_M" else 0) else "no")
    if t == "G_M":
        # S-1: P-M1 of mandate_parse at full size, and the 2 helpers its proof replaces by stubs
        row(id="bytewise_less", properties="P-M1 (S-1)", harness="s1_aux_harness.c", defines="-DPART=1",
            unwind="harness:34,strlen:34,memcmp:34", xflags=CAD)
        row(id="mandate_lists", properties="P-M1 (S-1)", harness="s1_aux_harness.c", defines="-DPART=2",
            unwind="harness:34,strlen:34,memcmp:34,mandate_lists:17", xflags=CAD)
        row(id="mandate_parse", properties="P-M1", harness="s1_mandate_harness.c", files="b05_libcrypto_stubs.c",
            json="mandate_parse.json", replace=MREP, unwind=MUW, xflags=CAD + " --object-bits 12", engine="dfcc",
            timeout_s="3600")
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
# S-2: the byte loop of one chunk (scan_chunk, proof A), then log_scan with scan_chunk replaced by that contract (proof
# B). B is solved only with --slice-formula (without it: no answer in 30 min, s2-prototype/README.md). Until revision 15
# 1 row (logscan_harness.c) held both loops and never fitted in memory (H-19).
row(id="scan_chunk", properties="P-S6 (S-2)", harness="s2_chunk_harness.c", json="scan_chunk.json", replace=SCREP,
    unwind=LSUW, engine="dfcc", timeout_s="3600")
row(id="log_scan", properties="P-S6", harness="s2_logscan_harness.c", json="log_scan.json", replace=LSREP_S2,
    unwind=LSUW, xflags="--slice-formula", engine="dfcc", timeout_s="3600")
# negative tests: each must FAIL on the named property (the checks above are not vacuous)
row(id="neg-quoted-inv-too-strong", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-strong.json",
    sanity="no", expect="FAILED:invariant")
row(id="neg-quoted-inv-too-weak", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-weak.json",
    sanity="no", expect="FAILED:P-R5")
row(id="neg-quoted-no-end-check", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", patch="neg/quoted-no-end-check.patch",
    json="quoted.json", sanity="no", expect="FAILED:dereference failure")
# one more unwinding of the digit loop, so the run fails on the contract (17 digits), not on the unwinding bound (by
# function since revision 15: the other loop of value(), over the options of an enum, gets 18 too; it is not reached for V_INT)
row(id="neg-value-INT-17-digits", properties="P-R5 (neg)", harness="gram_value_inv_harness.c", defines="-DKIND=V_INT",
    patch="neg/int-17-digits.patch", json="quoted.json", unwind=VUW.replace("value:17", "value:18"), sanity="no",
    expect="FAILED:P-R5")
# the class in inv/quoted.json is written from SPEC section 1, not from cls_hex: a wider class breaks the invariant
row(id="neg-value-H64-hex-accepts-g", properties="P-R5 (neg)", harness="gram_value_inv_harness.c", defines="-DKIND=V_H64",
    patch="neg/hex-accepts-g.patch", json="quoted.json", unwind=VUW, sanity="no", expect="FAILED:loop invariant is preserved")
# receipt_parse ignores the refusal of int_value: a seq above 2^53-1 would reach fold_line
row(id="neg-receipt_parse-int-refusal-ignored", properties="P-R6 (neg)", harness="receipt_parse_harness.c", defines="-DRPTYPE=5",
    patch="neg/rp-int-refusal-ignored.patch", json="receipt_parse.json", replace=RREP, unwind=RUW, xflags="--object-bits 12",
    timeout_s="3600", sanity="no", expect="FAILED:P-R6")
# S-1 (s1-prototype/README.md: the defects and why each must fail on its property)
def neg(id, properties, harness, exp, **k):
    row(id=id, properties=properties, harness=harness, timeout_s=k.pop("timeout_s", "3600"), sanity="no",
        expect="FAILED:" + exp, **k)
neg("neg-actions_split-17-names", "P-R5 (S-1, neg)", "s1_split_harness.c", "S-1 actions_split returns -1 or a count of at most 16 names",
    patch="neg/s1-AS-17-names.patch", replace="quoted:b05_quoted_stub", unwind=ASUW, xflags=CAD)
neg("neg-actions_split-arg-class", "P-R5 (S-1, neg)", "s1_split_harness.c", "S-1 actions_split: brackets, quotes, commas, and every byte in its class",
    patch="neg/s1-AS2-arg-class.patch", replace="quoted:b05_quoted_stub", unwind=ASUW, xflags=CAD)
neg("neg-value-ACTIONS-len-short", "P-R5 (neg)", "s1_value_actions_harness.c", "P-R5 value: the whole contract that the stub assumes",
    patch="neg/s1-V-len-short.patch", json="quoted.json", replace="actions_split:b05_actions_split_stub",
    unwind=VUW + ",b05_actions_split_stub:17,b05_as_arith:17", xflags=CAD)
neg("neg-gram_match-G_M-00-no-colon", "P-R5 (neg)", "gram_match_harness.c", "P-R5 gram_match: braces, comma, key, colon and quotes around every member",
    defines="-DTABLE=G_M -DFIELD=0", patch="neg/s1-GM0-no-colon.patch", replace="value:b05_value_stub", unwind=GUW,
    timeout_s="10800")
neg("neg-bytewise_less-not-strict", "P-M1 (S-1, neg)", "s1_aux_harness.c", "BL bytewise_less agrees with the definition",
    defines="-DPART=1", patch="neg/s1-BL-not-strict.patch", unwind="harness:34,strlen:34,memcmp:34", xflags=CAD)
neg("neg-mandate_lists-skips-first", "P-M1 (S-1, neg)", "s1_aux_harness.c", "ML mandate_lists finds every listed name",
    defines="-DPART=2", patch="neg/s1-ML-skips-first.patch", unwind="harness:34,strlen:34,memcmp:34,mandate_lists:17", xflags=CAD)
neg("neg-mandate_parse-copies-quotes", "P-M1 (neg)", "s1_mandate_harness.c", "memcpy model of the M proof: a copy into a name row stays inside its 33 bytes",
    files="b05_libcrypto_stubs.c", patch="neg/s1-M-copies-quotes.patch", json="mandate_parse.json", replace=MREP, unwind=MUW,
    xflags=CAD + " --object-bits 12", engine="dfcc")
neg("neg-mandate_parse-no-mseq-check", "P-M1 (neg)", "s1_mandate_harness.c", "P-M1 mseq >= 1 and not_before <= not_after",
    files="b05_libcrypto_stubs.c", patch="neg/s1-M2-no-mseq-check.patch", json="mandate_parse.json", replace=MREP, unwind=MUW,
    xflags=CAD + " --object-bits 12", engine="dfcc")
# S-2 (the defects of s2-prototype/, made again against the source of revision 15; the invariant without the prevseq
# bound is the S-2 form of the former row neg-log_scan-inv-no-prevseq-bound)
neg("neg-scan_chunk-over-ignored", "P-S6 (S-2, neg)", "s2_chunk_harness.c", "stub parse_line: precondition len <= MAX_RLINE - 1",
    patch="neg/s2-over-ignored.patch", json="scan_chunk.json", replace=SCREP, unwind=LSUW, engine="dfcc")
neg("neg-log_scan-no-tail-check", "P-S6 (neg)", "s2_logscan_harness.c", "P-S6 the last line and the torn tail fit MAX_RLINE - 1",
    patch="neg/ls-no-tail-check.patch", json="log_scan.json", replace=LSREP_S2, unwind=LSUW, xflags="--slice-formula", engine="dfcc")
neg("neg-scan_chunk-inv-no-prevseq-bound", "P-S6 (S-2, neg)", "s2_chunk_harness.c", "precondition *prevseq <= 2^53-1",
    json="neg-scan_chunk-noprevseq.json", replace=SCREP, unwind=LSUW, engine="dfcc")
with open(out, "w") as f:
    f.write("# " + "\t".join(H) + "\n")
    f.write("# modular CBMC proofs of B05 (tools/run-modular.sh). files: extra src/v2 files (or *_stubs.c); patch: a seeded defect\n")
    f.write("# applied to a copy of src/v2 (negative tests); unwind/preunwind: origin specs (tools/resolve-unwind.py); expect: PROVEN or FAILED:<text>\n")
    for r in rows: f.write("\t".join(r) + "\n")
print(len(rows), "rows;", sum(1 for r in rows if r[13] == "yes"), "sanity runs")
