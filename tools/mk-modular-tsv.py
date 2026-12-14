"""mk-modular-tsv.py -- writes proofs/cbmc/modular.tsv, the rows tools/run-modular.sh runs (bet B05, 06.12.2026;
lab revision 15, 09.12.2026: the rows of S-1 and S-2, unwind specs by function -- H-27).
Version 1.3.0: the rows of the whole-function table proofs.tsv, the termination rows, the rows of the 32-bit line
counter, the number of reachability points per row and the check of the expect and sanity cells.
Version 1.4.0: the refinement rows (15 rows refine-* and 9 negative rows), which replay the text of a contract stub
against the function it stands for (proofs/cbmc/refine_common.c).
Usage (from the folder above tools/): python3 -I -B tools/mk-modular-tsv.py proofs/cbmc/modular.tsv
The committed modular.tsv must equal a fresh output of this script; tools/run-modular.sh checks that before it runs.

Column sanity: "no", or the number of B05_REACHED points that the reachability run (-DB05_SANITY) must reach, written
at each row below (or one number per machine model, "x86_64=<n>; arm=<n>", if a row differs between the models; none
does today). The runner accepts a reachability run only if every point is reached and their number is this number.
Column expect, one of (tools/run-modular.sh has the full rules):
  PROVEN               the run succeeds;
  FAILED:<text>        the run fails, and a failed property contains <text> in its description;
  FAILED:expr=<text>   the run fails, and the expression of a failed property (cbmc --show-properties) is <text>;
  FAILEDONLY~<regex>   the run fails, and EVERY failed property line, as cbmc prints it without ": FAILURE" (with its
                       id, for example "[scan_chunk.overflow.2] line 201 arithmetic overflow on unsigned + in
                       cs->ll + 1u"), matches the extended regular expression <regex>; only syntax that grep -E and
                       Python re read the same way: no "|", no "(?", a backslash only outside [...] and only before
                       one of . [ ] ( ) * + ? { } ^ $ and the backslash, and no [: [= [. inside [...];
  x86_64=<e>; arm=<e>  one expect per machine model, each one of the forms above.
FAILED:<text> and FAILED:expr=<text> accept further failed properties by design: a seeded defect may break several.
This script stops with exit 1 on a malformed expect or sanity cell."""
import re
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
# timeout_s = max(earlier value, 3 x the longest wall-clock time of the row or its sanity run in the 1.2.0 tables (the 2 whole-function tables included, for rows of the same id) or any run of 1.3.0, a cut run at the time it reached), rounded up to a multiple of 600 s, at least 14400 s for value-ENUM-RFR and value-ENUM-CHR; a reachability run that had not
# run when the timeouts were set (after part 1 of the full run of 1.3.0) counted as 3 x the longest wall-clock time of the proof run of its row (the longest ratio of a reachability run to
# its proof run in part 1 is 1.82, receipt_parse-t2 in x86_64), so 9 x for the 110 member rows of
# gram_match that got a reachability run in 1.3.0
TIMEOUT_S = {"quoted": 3000, "value-INT": 3000, "value-H64": 3000, "value-LIT2": 1800, "value-B01": 1800,
             "value-PQD": 1800, "value-LABEL": 2400, "value-MLV": 1800, "value-NAME": 3000, "value-NAMEDASH": 3000,
             "value-ARG": 3000, "value-ID": 3000, "value-EXPLIT": 1800, "value-ENUM-ALG": 3600, "value-ENUM-RSR": 4800,
             "value-ENUM-DEC": 3600, "value-ENUM-CHR": 15600, "value-ENUM-ROLE": 3600, "value-ENUM-OUT": 3600,
             "value-ENUM-RFR": 14400, "value-ENUM-KIND": 3600, "value-ENUM-T0": 3600, "value-ENUM-T1": 3600,
             "value-ENUM-T2": 3600, "value-ENUM-T3": 3600, "value-ENUM-T4": 3600, "value-ENUM-T5": 3600,
             "value-ENUM-T6": 3600, "value-ENUM-FRSRC": 3600, "value-ENUM-SIGS": 3600, "actions_split": 7200,
             "value-ACTIONS": 7800, "gram_match-G_RS-00": 3600, "gram_match-G_RS-01": 5400, "gram_match-G_RS-02": 4200,
             "gram_match-G_RS-03": 6600, "gram_match-G_RS-04": 4800, "gram_match-G_RS-05": 4800,
             "gram_match-G_RS-06": 5400, "gram_match-G_RS-07": 6600, "gram_match-G_RS-08": 4800,
             "gram_match-G_RS-09": 4800, "gram_match-G_RS-10": 6000, "gram_match-G_RS-11": 5400,
             "gram_match-G_RS-12": 4800, "gram_match-G_RS-13": 5400, "gram_match-G_RS-14": 4800,
             "gram_match-G_RS-15": 6600, "gram_match-G_RS-16": 7800, "gram_match-G_RS-17": 4800,
             "gram_match-G_RS-18": 7800, "gram_match-G_RS-19": 6000, "gram_match-G_RS-20": 7200,
             "gram_match-G_RS-21": 8400, "gram_match-G_RS-22": 5400, "gram_match-G_RS-23": 7200,
             "gram_match-G_RS-24": 7200, "gram_match-G_RS-25": 5400, "gram_match-G_CK-00": 2400,
             "gram_match-G_CK-01": 2400, "gram_match-G_CK-02": 2400, "gram_match-G_CK-03": 2400,
             "gram_match-G_CK-04": 2400, "gram_match-G_CK-05": 2400, "gram_match-G_CK-06": 2400,
             "gram_match-G_CK-07": 2400, "gram_match-G_CK-08": 4800, "gram_match-G_CK-09": 2400,
             "gram_match-G_CK-10": 3000, "gram_match-G_CK-11": 3000, "gram_match-G_CK-12": 2400,
             "gram_match-G_CK-13": 3600, "gram_match-G_CK-14": 2400, "gram_match-G_IN-00": 2400,
             "gram_match-G_IN-01": 2400, "gram_match-G_IN-02": 2400, "gram_match-G_IN-03": 2400,
             "gram_match-G_IN-04": 2400, "gram_match-G_IN-05": 2400, "gram_match-G_IN-06": 2400,
             "gram_match-G_IN-07": 2400, "gram_match-G_IN-08": 2400, "gram_match-G_IN-09": 2400,
             "gram_match-G_IN-10": 2400, "gram_match-G_IN-11": 2400, "gram_match-G_IN-12": 2400,
             "gram_match-G_OU-00": 2400, "gram_match-G_OU-01": 2400, "gram_match-G_OU-02": 2400,
             "gram_match-G_OU-03": 2400, "gram_match-G_OU-04": 2400, "gram_match-G_OU-05": 2400,
             "gram_match-G_OU-06": 2400, "gram_match-G_OU-07": 2400, "gram_match-G_OU-08": 2400,
             "gram_match-G_OU-09": 2400, "gram_match-G_OU-10": 2400, "gram_match-G_RF-00": 2400,
             "gram_match-G_RF-01": 2400, "gram_match-G_RF-02": 2400, "gram_match-G_RF-03": 2400,
             "gram_match-G_RF-04": 2400, "gram_match-G_RF-05": 2400, "gram_match-G_RF-06": 2400,
             "gram_match-G_RF-07": 3000, "gram_match-G_RF-08": 2400, "gram_match-G_RF-09": 2400,
             "gram_match-G_RF-10": 2400, "gram_match-G_RF-11": 2400, "gram_match-G_RF-12": 2400,
             "gram_match-G_RE-00": 2400, "gram_match-G_RE-01": 2400, "gram_match-G_RE-02": 2400,
             "gram_match-G_RE-03": 2400, "gram_match-G_RE-04": 2400, "gram_match-G_RE-05": 2400,
             "gram_match-G_RE-06": 2400, "gram_match-G_RE-07": 2400, "gram_match-G_RE-08": 2400,
             "gram_match-G_FA-00": 2400, "gram_match-G_FA-01": 2400, "gram_match-G_FA-02": 2400,
             "gram_match-G_FA-03": 2400, "gram_match-G_FA-04": 2400, "gram_match-G_FA-05": 2400,
             "gram_match-G_FA-06": 2400, "gram_match-G_FA-07": 2400, "gram_match-G_FA-08": 2400,
             "gram_match-G_FA-09": 2400, "gram_match-G_M-00": 20400, "gram_match-G_M-01": 13800,
             "gram_match-G_M-02": 26400, "gram_match-G_M-03": 36600, "gram_match-G_M-04": 25200,
             "gram_match-G_M-05": 20400, "gram_match-G_M-06": 21000, "gram_match-G_M-07": 37800,
             "gram_match-G_M-08": 34200, "gram_match-G_M-09": 33600, "gram_match-G_M-10": 41400,
             "gram_match-G_M-11": 34800, "gram_match-G_M-12": 33000, "gram_match-G_M-13": 32400,
             "gram_match-G_M-14": 40200, "gram_match-G_M-15": 40800, "gram_match-G_M-16": 28800,
             "gram_match-G_M-17": 31800, "gram_match-G_M-18": 25800, "bytewise_less": 1800, "mandate_lists": 1800,
             "mandate_parse": 3600, "gram_match-G_CFG-00": 2400, "gram_match-G_CFG-01": 2400,
             "gram_match-G_CFG-02": 2400, "int_value-full": 1800, "f_rules-t0": 1800, "f_rules-t1": 1800,
             "f_rules-t2": 1800, "f_rules-t3": 1800, "f_rules-t4": 1800, "f_rules-t5": 1800, "f_rules-t6": 1800,
             "receipt_parse-t0": 5400, "receipt_parse-t1": 3600, "receipt_parse-t2": 5400, "receipt_parse-t3": 3600,
             "receipt_parse-t4": 5400, "receipt_parse-t5": 3600, "receipt_parse-t6": 3600, "receipt_parse-t7": 3600,
             "fold-from-parse": 1800, "parse_line": 7800, "scan_chunk": 3600,
             "log_scan": 3600, "log_scan-term-assume-finite-eintr": 3600, "hex-sym": 600, "hex-32": 600, "hex-64": 900,
             "b64u-sym": 600, "b64u-4412-mem": 7200, "b64u_enc-sym": 600, "b64u_enc-3309": 3600, "cose": 900,
             "jb_put": 600, "jb_put-huge": 600, "jb": 1800, "emitter_statics-1": 3000, "emitter_statics-2": 3000,
             "emitter_statics-3": 3000, "neg-quoted-inv-too-strong": 1800, "neg-quoted-inv-too-weak": 1800,
             "neg-quoted-decreases-wrong": 1800, "neg-quoted-no-end-check": 1800, "neg-value-INT-17-digits": 1800,
             "neg-value-H64-hex-accepts-g": 1800, "neg-receipt_parse-int-refusal-ignored": 3600,
             "neg-actions_split-17-names": 3600, "neg-actions_split-arg-class": 3600,
             "neg-value-ACTIONS-len-short": 3600, "neg-gram_match-G_M-00-no-colon": 10800,
             "neg-bytewise_less-not-strict": 3600, "neg-mandate_lists-skips-first": 3600,
             "neg-mandate_parse-copies-quotes": 3600, "neg-mandate_parse-no-mseq-check": 4200,
             "neg-scan_chunk-over-ignored": 3600, "neg-log_scan-no-tail-check": 3600,
             "neg-scan_chunk-inv-no-prevseq-bound": 3600, "neg-scan_chunk-decreases-wrong": 3600,
             "neg-log_scan-term-no-measure": 3600, "neg-log_scan-no-total-check": 3600,
             "neg-log_scan-no-size-check": 3600, "neg-scan_chunk-old-ll32": 3600,
             "scan_chunk-old-ll32-run-below-2e32": 3600, "neg-scan_chunk-old-ll32-run-bound-2e32": 3600,
             "log_scan-old-ll32": 3600,
             "neg-b64u-sym-accepts-plus": 600, "neg-jb_put-fills-buffer": 600,
             "neg-fold-from-parse-equal-mseq-resets": 600,
             # the refinement rows of version 1.4.0: at least 3 x the longest wall-clock time of the row or its
             # reachability run in the 2 models in any of their runs with the solver of the row, and at least 600 s
             # (the 4 rows of parse_line and scan_chunk, with CaDiCaL: 3 x gives less than 600 s; they keep 1,800 s,
             # because a run that fails can take several times longer than one that passes)
             "refine-hexdec": 600, "refine-int_value": 600, "refine-int_value-s1": 600, "refine-f_rules-t0": 600,
             "refine-f_rules-t1": 600, "refine-f_rules-t2": 600, "refine-f_rules-t3": 600, "refine-f_rules-t4": 600,
             "refine-f_rules-t5": 600, "refine-f_rules-t6": 600, "refine-quoted": 600, "refine-bytewise_less": 600,
             "refine-mandate_lists": 600, "refine-parse_line": 1800, "refine-scan_chunk": 1800,
             "neg-refine-hexdec-returns-minus-2": 600, "neg-refine-int_value-accepts-2e53": 600,
             "neg-refine-int_value-s1-accepts-2e53": 600, "neg-refine-f_rules-t5-returns-1": 600,
             "neg-refine-quoted-moves-p-on-refusal": 600, "neg-refine-bytewise_less-returns-2": 600,
             "neg-refine-mandate_lists-returns-index": 600, "neg-refine-parse_line-sets-linkbad-on-refusal": 1800,
             "neg-refine-scan_chunk-clears-size": 1800}
rows = []
def row(**k):
    # sanity has no default: every row says "no" or its number of reachability points; the timeout comes from
    # TIMEOUT_S only
    assert "timeout_s" not in k, k["id"]
    d = dict(files="-", defines="-", patch="-", json="-", replace="-", preunwind="-", unwind="-", xflags="-",
             engine="classic", expect="PROVEN", timeout_s=str(TIMEOUT_S[k["id"]]))
    d.update(k); rows.append([d[h] for h in H])
# P-R5: quoted (the generic scanner, all 5 classes and bounds)
row(id="quoted", properties="P-R5", harness="gram_quoted_inv_harness.c", json="quoted.json", sanity="2")
# P-R5: value, one run per kind; V_ENUM one run per option list
KINDS = ["INT", "H64", "LIT2", "B01", "PQD", "LABEL", "MLV", "NAME", "NAMEDASH", "ARG", "ID", "EXPLIT"]
# reachability points per row (gram_value_inv_harness.c: "value accepted", "end")
KIND_POINTS = {"INT": "2", "H64": "2", "LIT2": "2", "B01": "2", "PQD": "2", "LABEL": "2", "MLV": "2", "NAME": "2",
               "NAMEDASH": "2", "ARG": "2", "ID": "2", "EXPLIT": "2"}
for k in KINDS:
    row(id=f"value-{k}", properties="P-R5", harness="gram_value_inv_harness.c", defines=f"-DKIND=V_{k}",
        json="quoted.json", unwind=VUW, sanity=KIND_POINTS[k])
OPTS = ["ALG", "RSR", "DEC", "CHR", "ROLE", "OUT", "RFR", "KIND", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "FRSRC", "SIGS"]
OPT_POINTS = {"ALG": "2", "RSR": "2", "DEC": "2", "CHR": "2", "ROLE": "2", "OUT": "2", "RFR": "2", "KIND": "2", "T0": "2",
              "T1": "2", "T2": "2", "T3": "2", "T4": "2", "T5": "2", "T6": "2", "FRSRC": "2", "SIGS": "2"}
# RFR and CHR run with CaDiCaL: each ran in both models with both solvers, 8 runs at the same time on one machine, all
# PROVEN; MiniSat took 1,275 to 2,307 s, CaDiCaL 322 to 623 s
CAD_OPTS = {"RFR", "CHR"}
for o in OPTS:
    row(id=f"value-ENUM-{o}", properties="P-R5", harness="gram_value_inv_harness.c", defines=f"-DKIND=V_ENUM -DOPTS=O_{o}",
        json="quoted.json", unwind=VUW, xflags=CAD if o in CAD_OPTS else "-", sanity=OPT_POINTS[o])
# S-1: actions_split is the only walk over the actions array; value(V_ACTIONS) calls it (its contract stub here)
row(id="actions_split", properties="P-R5 (S-1)", harness="s1_split_harness.c", replace="quoted:b05_quoted_stub",
    unwind=ASUW, xflags=CAD, sanity="5")
row(id="value-ACTIONS", properties="P-R5", harness="s1_value_actions_harness.c", json="quoted.json",
    replace="actions_split:b05_actions_split_stub", unwind=VUW + ",b05_actions_split_stub:17,b05_as_arith:17", xflags=CAD,
    sanity="2")
# P-R5: gram_match, one run per table member (value() replaced by its contract stub)
TABLES = [("G_RS", 26), ("G_CK", 15), ("G_IN", 13), ("G_OU", 11), ("G_RF", 13), ("G_RE", 9), ("G_FA", 10), ("G_M", 19), ("G_CFG", 3)]
# reachability points of every member row (gram_match_harness.c: "gram_match accepted", "end"), one number per member
# in member order: the properties whose description starts with "SANITY " in cbmc --show-properties of the -DB05_SANITY
# goto binary of the row, built as tools/run-modular.sh builds it; the same number in both machine models. Every member
# row has a reachability run (until 1.2.0 only 1 member per table had one).
MEMBER_POINTS = {"G_RS": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_CK": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_IN": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_OU": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_RF": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_RE": [2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_FA": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_M": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                 "G_CFG": [2, 2, 2]}
for t, nf in TABLES:
    assert len(MEMBER_POINTS[t]) == nf, t
    for j in range(nf):
        row(id=f"gram_match-{t}-{j:02d}", properties="P-R5", harness="gram_match_harness.c", defines=f"-DTABLE={t} -DFIELD={j}",
            replace="value:b05_value_stub", unwind=GUW, sanity=str(MEMBER_POINTS[t][j]))
    if t == "G_M":
        # S-1: P-M1 of mandate_parse at full size, and the 2 helpers its proof replaces by stubs
        row(id="bytewise_less", properties="P-M1 (S-1)", harness="s1_aux_harness.c", defines="-DPART=1",
            unwind="harness:34,strlen:34,memcmp:34", xflags=CAD, sanity="3")
        row(id="mandate_lists", properties="P-M1 (S-1)", harness="s1_aux_harness.c", defines="-DPART=2",
            unwind="harness:34,strlen:34,memcmp:34,mandate_lists:17", xflags=CAD, sanity="2")
        row(id="mandate_parse", properties="P-M1", harness="s1_mandate_harness.c", files="b05_libcrypto_stubs.c",
            json="mandate_parse.json", replace=MREP, unwind=MUW, xflags=CAD + " --object-bits 12", engine="dfcc",
            sanity="6")
# P-R4 at full size (backs the int_value stub of receipt_parse)
row(id="int_value-full", properties="P-R4", harness="int_harness_full.c", unwind="harness:17,int_value:17", sanity="3")
# P-R6: f_rules per type (backs the f_rules stub), receipt_parse per case
# f_rules-t6 has no point "rules refused" (no rule for the fault type); receipt_parse-t7 none "receipt accepted"
FR_POINTS = ["3", "3", "3", "3", "3", "3", "2"]
RP_POINTS = ["3", "3", "3", "3", "3", "3", "3", "2"]
for t in range(7):
    row(id=f"f_rules-t{t}", properties="P-R6", harness="f_rules_harness.c", defines=f"-DFRT={t}", unwind=FRUW,
        sanity=FR_POINTS[t])
for t in range(8):
    row(id=f"receipt_parse-t{t}", properties="P-R6", harness="receipt_parse_harness.c", defines=f"-DRPTYPE={t}",
        json="receipt_parse.json", replace=RREP, unwind=RUW, xflags="--object-bits 12",
        sanity=RP_POINTS[t])
# P-S1..P-S5 from exactly what P-R6 proves
row(id="fold-from-parse", properties="P-S1 P-S2 P-S3 P-S4 P-S5", harness="fold_harness.c", files="receipt2.c store2.c",
    defines="-DFROM_PARSE", unwind=FOLDUW, sanity="2")
# P-S6: parse_line on any line (receipt_parse stub), then the start-up scan on any file (file system stubs, parse_line
# and receipt_parse stubs, DFCC loop contracts)
row(id="parse_line", properties="P-S6", harness="parseline_harness.c", replace="receipt_parse:b05_receipt_parse_stub",
    unwind=LSUW, sanity="2")
# S-2: the byte loop of one chunk (scan_chunk, proof A), then log_scan with scan_chunk replaced by that contract (proof
# B). B is solved only with --slice-formula (without it: no answer in 30 min, s2-prototype/README.md). Until revision 15
# 1 row (logscan_harness.c) held both loops and never fitted in memory (H-19).
# Machine models (docs/tool-notes/machine-model.md): up to lab revision 16 (version 1.2.0) cs->ll of store2.c was a
# size_t, and in the arm model (4-byte size_t) the cs->ll++ of an over-long line (store2.c line 201) wrapped at the
# 2^32-th byte after the last line feed (finding F-2). Lab revision 17 makes it a uint64_t, so scan_chunk is PROVEN in
# both models. The rows *-old-ll32 below put the size_t back into a copy of src/v2; where one of them must fail in arm,
# every failed property line must be the unsigned addition of line 201, under any property id scan_chunk.overflow.<n>
# (the loop-contract step makes 2 copies of the loop body).
SC_WRAP = r"^\[scan_chunk\.overflow\.[0-9]+\] line 201 arithmetic overflow on unsigned \+ in cs->ll \+ 1u$"
row(id="scan_chunk", properties="P-S6 (S-2)", harness="s2_chunk_harness.c", json="scan_chunk.json", replace=SCREP,
    unwind=LSUW, engine="dfcc", sanity="3")
# log_scan: besides P-S6, 2 assertions on the size: a scan that does not return 2 has read at most MAX_LOG -
# MAX_RUN_BYTES bytes, and a scan in which more than 2^32 - 1 bytes may follow the last line feed returns 2 (the ghost
# b05_long_run of s2_logscan_harness.c, point "long run possible"); both rest on "keeps sc->size", which rows
# parse_line and scan_chunk assert and the 2 contract stubs assume.
row(id="log_scan", properties="P-S6", harness="s2_logscan_harness.c", json="log_scan.json", replace=LSREP_S2,
    unwind=LSUW, xflags="--slice-formula", engine="dfcc", sanity="4")
# Termination of the read loop of log_scan (version 1.3.0). Row log_scan above checks NO termination of that loop: it
# has no decreases measure (inv/log_scan.json), because read() may fail with EINTR again and again in the model and the
# loop then retries with no state changed (tools/gen-loop-contracts.py). The row below is a SEPARATE claim that holds
# only under 2 assumptions on the environment, not 1: (a) -DB05_EINTR_BUDGET (b05_io_stubs.h): read() fails with EINTR
# only finitely often in one scan (an arbitrary budget); (b) B05_MAX_FILE (b05_io_stubs.h): one scan reads at most 2^40
# bytes in total, so the read stub can only return 0 bytes once 2^40 bytes were read. Without (b) a file that keeps
# growing keeps the loop running with no EINTR at all. It is not unconditional termination.
row(id="log_scan-term-assume-finite-eintr",
    properties=("P-S6 termination ONLY under 2 assumptions on the environment: finitely many EINTR (-DB05_EINTR_BUDGET) "
                "and at most 2^40 bytes read in one scan (B05_MAX_FILE)"),
    harness="s2_logscan_harness.c", defines="-DB05_EINTR_BUDGET", json="log_scan-term-finite-eintr.json", replace=LSREP_S2,
    unwind=LSUW, xflags="--slice-formula", engine="dfcc", sanity="5")
# ---- the whole-function rows (version 1.3.0): hexdec, hexenc, b64u_dec, b64u_enc, the body builder jb_*, cose_prefix,
# signed_bytes and the static helpers of emitter2.c had their proofs only in proofs/cbmc/proofs.tsv (tools/run-proofs.sh,
# recorded on the source of 1.0.0, results/cbmc-6.11.0/). The PROVEN rows of P-R1, P-R2, P-R3, P-J1, P-C1 .. P-C4 and
# P-E1 are here with the same ids, harnesses, defines and reachability choice (their timeouts: TIMEOUT_S); the unwind
# specs are rewritten from loop numbers to functions (harness@line where 2 loops of one function have different bounds;
# a loop not named keeps bound 1 with its unwinding assertion, as before). b64u-4412-mem and b64u_enc-3309 had no reachability run in
# proofs.tsv (each run takes 700 to 1 800 s); their -sym rows run the same harness with one. The last field is the
# number of reachability points ("no": no reachability run).
WF = [("hex-sym", "P-R1 P-R2", "hex_harness.c", "receipt2.c", "-", "hexdec:9,hexenc:9,harness@53:9,harness:17", "2"),
      ("hex-32", "P-R1 P-R2", "hex_harness.c", "receipt2.c", "-DNB_EXACT=32", "hexdec:33,hexenc:33,harness@53:33,harness:65", "2"),
      ("hex-64", "P-R1 P-R2", "hex_harness.c", "receipt2.c", "-DNB_EXACT=64", "hexdec:65,hexenc:65,harness@53:65,harness:129", "2"),
      ("b64u-sym", "P-R3", "b64u_harness.c", "receipt2.c", "-", "b64u_dec:6,b64u_enc:6,harness:19", "2"),
      ("b64u-4412-mem", "P-R3", "b64u_harness.c", "receipt2.c", "-DNC_EXACT=4412 -DMEMONLY", "b64u_dec:1104,harness@29:4413", "no"),
      ("b64u_enc-sym", "P-R3", "b64u_enc_harness.c", "receipt2.c", "-", "b64u_enc:6,harness:17", "1"),
      ("b64u_enc-3309", "P-R3", "b64u_enc_harness.c", "receipt2.c", "-DNB_EXACT=3309", "b64u_enc:1104,harness:4413", "no"),
      ("cose", "P-C1 P-C2 P-C3 P-C4", "cose_harness.c", "receipt2.c", "-", "strlen:20", "3"),
      ("jb_put", "P-J1", "jb_put_harness.c", "-", "-", "-", "2"),
      ("jb_put-huge", "P-J1", "jb_put_harness.c", "-", "-DHUGE", "-", "1"),
      ("jb", "P-J1", "jb_harness.c", "-", "-", "strlen:66,jb_int:21,hexenc:33", "3"),
      ("emitter_statics-1", "P-E1", "emitter_statics_harness.c", "receipt2.c store2.c mandate2.c", "-DPART=1",
       "well_formed:129,harness@32:33,harness@33:65,strlen:66", "2"),
      ("emitter_statics-2", "P-E1", "emitter_statics_harness.c", "receipt2.c store2.c mandate2.c", "-DPART=2",
       "dec10:11,strlen:66,strcmp:14,strchr:66,harness:65", "2"),
      ("emitter_statics-3", "P-E1", "emitter_statics_harness.c", "receipt2.c store2.c mandate2.c", "-DPART=3",
       "dec10:11,harness:11", "2")]
for i, pr, h, fl, df, uw, san in WF:
    row(id=i, properties=pr, harness=h, files=fl, defines=df, unwind=uw, sanity=san)
# negative tests: each must FAIL on the named property (the checks above are not vacuous)
row(id="neg-quoted-inv-too-strong", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-strong.json",
    sanity="no", expect="FAILED:invariant")
row(id="neg-quoted-inv-too-weak", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-weak.json",
    sanity="no", expect="FAILED:P-R5")
# a wrong measure (q grows on every step): the decreases check of the classic engine is not vacuous
row(id="neg-quoted-decreases-wrong", properties="P-R5 (neg)", harness="gram_quoted_inv_harness.c", json="neg-quoted-decreases.json",
    sanity="no", expect="FAILED:decreases")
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
    sanity="no", expect="FAILED:P-R6")
# S-1 (s1-prototype/README.md: the defects and why each must fail on its property)
def neg(id, properties, harness, exp, **k):
    row(id=id, properties=properties, harness=harness, sanity="no", expect="FAILED:" + exp, **k)
neg("neg-actions_split-17-names", "P-R5 (S-1, neg)", "s1_split_harness.c", "S-1 actions_split returns -1 or a count of at most 16 names",
    patch="neg/s1-AS-17-names.patch", replace="quoted:b05_quoted_stub", unwind=ASUW, xflags=CAD)
neg("neg-actions_split-arg-class", "P-R5 (S-1, neg)", "s1_split_harness.c", "S-1 actions_split: brackets, quotes, commas, and every byte in its class",
    patch="neg/s1-AS2-arg-class.patch", replace="quoted:b05_quoted_stub", unwind=ASUW, xflags=CAD)
neg("neg-value-ACTIONS-len-short", "P-R5 (neg)", "s1_value_actions_harness.c", "P-R5 value: the whole contract that the stub assumes",
    patch="neg/s1-V-len-short.patch", json="quoted.json", replace="actions_split:b05_actions_split_stub",
    unwind=VUW + ",b05_actions_split_stub:17,b05_as_arith:17", xflags=CAD)
neg("neg-gram_match-G_M-00-no-colon", "P-R5 (neg)", "gram_match_harness.c", "P-R5 gram_match: braces, comma, key, colon and quotes around every member",
    defines="-DTABLE=G_M -DFIELD=0", patch="neg/s1-GM0-no-colon.patch", replace="value:b05_value_stub", unwind=GUW)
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
# the same for the DFCC engine (i grows on every step of the byte loop of scan_chunk)
neg("neg-scan_chunk-decreases-wrong", "P-S6 (S-2, neg)", "s2_chunk_harness.c", "variant decreases",
    json="neg-scan_chunk-decreases.json", replace=SCREP, unwind=LSUW, engine="dfcc")
# the read loop of log_scan WITHOUT the extra assumption: the best single measure, ~total, fails (an EINTR step keeps
# total). In this DFCC run with --slice-formula every loop-contract property is printed as plain "assertion" (no text,
# no line), so the expect names the EXPRESSION of the measure check instead (FAILED:expr=, read from cbmc
# --show-properties on the final goto binary): "tmp_cc$0 < tmp_cc", the new measure value below the old one.
neg("neg-log_scan-term-no-measure", "P-S6 termination (neg)", "s2_logscan_harness.c", "expr=tmp_cc$0 < tmp_cc",
    json="neg-log_scan-term-no-measure.json", replace=LSREP_S2, unwind=LSUW, xflags="--slice-formula", engine="dfcc")
# the 2 checks of log_scan that make a scan with a long run return 2: without "total != sc->size" (store2.c line 225)
# or without "sc->size > MAX_LOG - MAX_RUN_BYTES" (line 213) the assertion on the long run must fail
LONG_RUN = "P-S6 a scan in which more than 2^32 - 1 bytes may follow the last line feed returns 2"
neg("neg-log_scan-no-total-check", "P-S6 (neg)", "s2_logscan_harness.c", LONG_RUN,
    patch="neg/ls-no-total-check.patch", json="log_scan.json", replace=LSREP_S2, unwind=LSUW, xflags="--slice-formula",
    engine="dfcc")
neg("neg-log_scan-no-size-check", "P-S6 (neg)", "s2_logscan_harness.c", LONG_RUN,
    patch="neg/ls-no-size-check.patch", json="log_scan.json", replace=LSREP_S2, unwind=LSUW, xflags="--slice-formula",
    engine="dfcc")
# ---- F-2 on the source of version 1.2.0 (docs/tool-notes/machine-model.md): old/ll-counter-size_t.patch puts the
# counter ll of struct chunk_st back to the size_t of lab revision 16 in a copy of src/v2 (the patched store2.c is that
# of version 1.2.0, byte for byte). 4 rows on that copy:
# - the counter wraps in the arm model, and only on line 201; the x86_64 model cannot show it and stays PROVEN
OLD = "old/ll-counter-size_t.patch"
row(id="neg-scan_chunk-old-ll32", properties="P-S6 (S-2, neg: the size_t counter of version 1.2.0)",
    harness="s2_chunk_harness.c", patch=OLD, json="scan_chunk.json", replace=SCREP,
    unwind=LSUW, engine="dfcc", sanity="no", expect="x86_64=PROVEN; arm=FAILEDONLY~" + SC_WRAP)
# - the same proof only for states with at most 2^32 - 1 bytes after the last line feed at the end of the chunk
#   (-DB05_RUN_BELOW_2E32: the harness assumes ll0 + n <= 2^32 - 1, only under this define). PROVEN in both models, the
#   addition of line 201 included: the wrap needs a run of at least 2^32 bytes
row(id="scan_chunk-old-ll32-run-below-2e32",
    properties="P-S6 (S-2, the size_t counter of version 1.2.0, at most 2^32 - 1 bytes after the last line feed)",
    harness="s2_chunk_harness.c", defines="-DB05_RUN_BELOW_2E32", patch=OLD, json="scan_chunk.json", replace=SCREP,
    unwind=LSUW, engine="dfcc", sanity="3")
# - that bound is tight: with 2^32 instead of 2^32 - 1 the counter wraps again in the arm model (and only there)
row(id="neg-scan_chunk-old-ll32-run-bound-2e32",
    properties="P-S6 (S-2, neg: the size_t counter of version 1.2.0, the bound 2^32 of a run is one too high)",
    harness="s2_chunk_harness.c", defines="-DB05_RUN_LIMIT=4294967296ull", patch=OLD, json="scan_chunk.json",
    replace=SCREP, unwind=LSUW, engine="dfcc", sanity="no", expect="x86_64=PROVEN; arm=FAILEDONLY~" + SC_WRAP)
# - log_scan with that counter: the 2 assertions on the size hold, so a scan in which the old counter could wrap
#   returned 2
row(id="log_scan-old-ll32", properties="P-S6 (the size_t counter of version 1.2.0)", harness="s2_logscan_harness.c",
    patch=OLD, json="log_scan.json", replace=LSREP_S2, unwind=LSUW, xflags="--slice-formula", engine="dfcc",
    sanity="4")
# 1 seeded defect for each group of the whole-function rows above, run with the harness, files, defines and unwind
# spec of 1 PROVEN row of that group; each must fail on the named assertion of that harness
WFROW = {w[0]: w for w in WF}
# P-R1 to P-R4: b64u_dec reads '+' (the standard base 64 alphabet, RFC 4648 section 4) as '-': 1 more character is
# accepted (row b64u-sym)
neg("neg-b64u-sym-accepts-plus", "P-R3 (neg)", "b64u_harness.c",
    "P-R3 b64u_dec accepts exactly: length multiple of 4, alphabet [A-Za-z0-9_-]", files=WFROW["b64u-sym"][3],
    patch="neg/b64u-accepts-plus.patch", unwind=WFROW["b64u-sym"][5])
# P-J1, P-C1 to P-C4, P-E1: jb_put refuses only n + l > 1400 instead of n + l >= 1400, so the buffer can be filled to
# its last byte and no room is left for the NUL of jb_end (row jb_put)
neg("neg-jb_put-fills-buffer", "P-J1 (neg)", "jb_put_harness.c", "P-J1 jb_put: n stays below 1400",
    patch="neg/jb-put-fills-buffer.patch")
# P-S1 to P-S5: fold_line takes over on an accepted op check with mseq >= H instead of mseq > H, so a check that
# repeats the current mandate resets the action count cnt to 0 (row fold-from-parse)
neg("neg-fold-from-parse-equal-mseq-resets", "P-S4 (neg)", "fold_harness.c",
    "P-S4 any other check changes neither H, Hb nor cnt", files="receipt2.c store2.c", defines="-DFROM_PARSE",
    patch="neg/fold-equal-mseq-resets.patch", unwind=FOLDUW)
# ---- the refinement rows (version 1.4.0). 12 functions of the program are replaced by a contract stub in the proof of
# a caller (column replace). For 4 of them (value, gram_match, receipt_parse, actions_split) the stub assumes the very
# predicate that the row of the function asserts. For the other 8 the text of the stub restates the proven contract by
# hand, in 9 stub texts (int_value has 2): until 1.3.0 a reader had to compare each text with the row of the function.
# A row refine-<function> checks it: it assumes the precondition of the stub by running the text of the stub, runs the
# function, replays the text of the stub on a copy of the first state with every choice taken from what the function
# did and every assumption turned into an assertion, and asserts that the replay returns what the function returned and
# leaves every object as the function left it (proofs/cbmc/refine_common.c: the method and its limits). The text of the
# stub is included from the file that the callers' rows use, not copied. Each row runs the function as the row of the
# function does: the same stubs for its own callees, the same loop invariant (for quoted with 1 more conjunct) and the
# same unwind bounds for the loops of the function (refine-quoted adds quoted:2, below).
#   refine-quoted          the loop of quoted is replaced by its invariant with 2 witnesses
#                          (inv/quoted-2-witnesses.json: the stub assumes the class of 2 bytes). goto-instrument
#                          6.11.0 applies loop contracts function by function, and it first inlines every call into a
#                          function that holds a backward jump. This harness holds some (the macros of refine_common.c
#                          expand to do { } while (0)). Where quoted is handled before it (of the recorded runs: the 3
#                          runs of this harness in the arm model), the copy of quoted inlined into the harness is the
#                          loop ALREADY replaced, whose 2 passes (base case, step case) go through 1 backward jump.
#                          goto-instrument unwinds that jump twice only where it replaced the loop, so in the harness
#                          it stays a loop: the bound quoted:2 gives the 2 passes (the step case ends in
#                          assume(false)); with bound 1 the unwinding assertion fails. Where the harness is handled
#                          first, the bound matches only copies in functions that the harness does not call
#                          (docs/tool-notes/README.md, H-30)
#   refine-f_rules-t<k>    one row per receipt type, as rows f_rules-t<k>; f_rules-t6 has no point "rules refused"
#   refine-scan_chunk      DFCC, as row scan_chunk
#   refine-parse_line, refine-scan_chunk and their 2 negative rows run with CaDiCaL: MiniSat took 369 to 470 s for
#                          refine-parse_line on the machine with other runs beside it, CaDiCaL 48 s alone. The 8 rows
#                          of f_rules stay with MiniSat: on refine-f_rules-t1 CaDiCaL reached the memory cap of 24 GiB
#                          (MiniSat, run beside it: 72 s, 2.7 GiB)
RFUW = FRUW                                       # the unwind bounds of rows f_rules-t<k> (the same strtoull model)
RF_INT = "harness:17,int_value:17"
RF_ML = "strlen:34,memcmp:34,mandate_lists:17,b05_mandate_lists_stub:17"
RF_Q = dict(json="quoted-2-witnesses.json", unwind="quoted:2")
RF_PL = dict(replace="receipt_parse:b05_receipt_parse_stub", unwind=LSUW, xflags=CAD)
RF_SC = dict(json="scan_chunk.json", replace=SCREP, unwind=LSUW, xflags=CAD, engine="dfcc")
row(id="refine-hexdec", properties="P-ST", harness="refine_hexdec_harness.c", unwind="hexdec:65", sanity="2")
row(id="refine-int_value", properties="P-ST", harness="refine_int_value_harness.c", unwind=RF_INT, sanity="2")
row(id="refine-int_value-s1", properties="P-ST", harness="refine_int_value_harness.c", defines="-DB05_RF_S1",
    unwind=RF_INT, sanity="2")
RF_FR_POINTS = ["2", "2", "2", "2", "2", "2", "1"]
for t in range(7):
    row(id=f"refine-f_rules-t{t}", properties="P-ST", harness="refine_f_rules_harness.c", defines=f"-DFRT={t}",
        unwind=RFUW, xflags="--object-bits 12", sanity=RF_FR_POINTS[t])
row(id="refine-quoted", properties="P-ST", harness="refine_quoted_harness.c", sanity="2", **RF_Q)
row(id="refine-bytewise_less", properties="P-ST", harness="refine_mandate_helpers_harness.c", defines="-DPART=1",
    unwind="strlen:34,memcmp:34", sanity="2")
row(id="refine-mandate_lists", properties="P-ST", harness="refine_mandate_helpers_harness.c", defines="-DPART=2",
    unwind=RF_ML, sanity="2")
row(id="refine-parse_line", properties="P-ST", harness="refine_parse_line_harness.c", sanity="2", **RF_PL)
row(id="refine-scan_chunk", properties="P-ST", harness="refine_scan_chunk_harness.c", sanity="2", **RF_SC)
# 9 negative rows, 1 for each stub text: a seeded defect in the FUNCTION (a return value outside the stub's, a write
# that the stub does not make, a changed output) that no other check of the run sees. Each must fail on its refinement
# assertion AND ON NOTHING ELSE (FAILEDONLY), in both models: the mismatch between the function and its stub is caught
# by the replay alone.
def rf_only(where, text):
    esc = re.sub(r"([.\[\]()*+?{}^$\\])", r"\\\1", text)
    return "FAILEDONLY~^\\[" + where + "\\.assertion\\.[0-9]+\\] line [0-9]+ " + esc + "$"
def rf_neg(id, harness, patch, where, text, **k):
    row(id=id, properties="P-ST (neg)", harness=harness, patch="neg/" + patch, sanity="no", expect=rf_only(where, text), **k)
RETURNS = "REFINE {0}: the replayed stub returns what {0} returned"
rf_neg("neg-refine-hexdec-returns-minus-2", "refine_hexdec_harness.c", "refine-hexdec-returns-minus-2.patch", "harness",
       RETURNS.format("hexdec"), unwind="hexdec:65")
rf_neg("neg-refine-int_value-accepts-2e53", "refine_int_value_harness.c", "refine-int_value-accepts-2e53.patch", "harness",
       RETURNS.format("int_value"), unwind=RF_INT)
rf_neg("neg-refine-int_value-s1-accepts-2e53", "refine_int_value_harness.c", "refine-int_value-accepts-2e53.patch", "harness",
       RETURNS.format("int_value"), defines="-DB05_RF_S1", unwind=RF_INT)
rf_neg("neg-refine-f_rules-t5-returns-1", "refine_f_rules_harness.c", "refine-f_rules-run_end-returns-1.patch", "harness",
       RETURNS.format("f_rules"), defines="-DFRT=5", unwind=RFUW, xflags="--object-bits 12")
rf_neg("neg-refine-quoted-moves-p-on-refusal", "refine_quoted_harness.c", "refine-quoted-moves-p-on-refusal.patch", "harness",
       "REFINE quoted: the replayed stub leaves *p and the span as quoted left them", **RF_Q)
rf_neg("neg-refine-bytewise_less-returns-2", "refine_mandate_helpers_harness.c", "refine-bytewise_less-returns-2.patch",
       "harness", RETURNS.format("bytewise_less"), defines="-DPART=1", unwind="strlen:34,memcmp:34")
rf_neg("neg-refine-mandate_lists-returns-index", "refine_mandate_helpers_harness.c",
       "refine-mandate_lists-returns-index.patch", "harness", RETURNS.format("mandate_lists"), defines="-DPART=2", unwind=RF_ML)
rf_neg("neg-refine-parse_line-sets-linkbad-on-refusal", "refine_parse_line_harness.c",
       "refine-parse_line-sets-linkbad-on-refusal.patch", "harness",
       "REFINE parse_line: the replayed stub leaves *prevseq and *linkbad as parse_line left them", **RF_PL)
# the function clears sc->size, which the stub assumes unchanged: the failed property is that assumption of the stub,
# replayed as an assertion (so it lies in the stub, not in the harness)
rf_neg("neg-refine-scan_chunk-clears-size", "refine_scan_chunk_harness.c", "refine-scan_chunk-clears-size.patch",
       "b05_scan_chunk_stub",
       "REFINE replay: this assumption of the stub holds for what the real function did: sc->size == sz0", **RF_SC)
# ---- checks of the expect and sanity cells (exit 1 on a malformed cell)
MODELS = ("x86_64", "arm")
def bad(rid, msg):
    sys.exit(f"mk-modular-tsv.py: row {rid}: {msg}")
def portable_regex(rx):
    """False if rx holds a backslash inside [...] (grep -E: a plain backslash; Python re: an escape), a backslash before
    anything but an ERE special character (grep -E reads \\< \\> \\b \\w ... as GNU operators), a trailing backslash,
    a POSIX class [: [= [. inside [...] (Python re: plain characters), or a quantifier right after a quantifier (Python:
    lazy or possessive, as in +? or *+; grep -E: 2 quantifiers)"""
    i, n = 0, len(rx)
    while i < n:
        c = rx[i]
        if c == "\\":
            if i + 1 >= n or rx[i + 1] not in ".[]()*+?{}^$\\":
                return False
            i += 2
        elif c == "[":
            j = i + 1
            if j < n and rx[j] == "^":
                j += 1
            if j < n and rx[j] == "]":
                j += 1
            while j < n and rx[j] != "]":
                if rx[j] == "\\" or (rx[j] == "[" and j + 1 < n and rx[j + 1] in ":=."):
                    return False
                j += 1
            if j >= n:
                return False
            i = j + 1
        else:
            if c in "*+?}" and i + 1 < n and rx[i + 1] in "*+?{":
                return False
            i += 1
    return True
def check_single(rid, e):
    if e == "PROVEN":
        return
    if e.startswith("FAILEDONLY~"):
        rx = e[len("FAILEDONLY~"):]
        if not rx:
            bad(rid, "empty regular expression")
        if not (rx.startswith("^") and rx.endswith("$") and not rx.endswith("\\$")):
            bad(rid, f"regular expression {rx!r} must start with ^ and end with $: every failed line must match whole")
        if "(?" in rx or not portable_regex(rx):
            bad(rid, f"regular expression {rx!r} uses syntax that grep -E and Python re read differently")
        try:
            re.compile(rx)
        except re.error as x:
            bad(rid, f"regular expression {rx!r}: {x}")
        return
    if e.startswith("FAILED:expr="):
        if not e[len("FAILED:expr="):].strip():
            bad(rid, "empty expression")
        return
    if e.startswith("FAILED:") and e[len("FAILED:"):]:
        return
    bad(rid, f"unknown expect form {e!r}")
def per_model(rid, cell, what):
    """the parts of a per-model cell "x86_64=<a>; arm=<b>": exactly the 2 models, each once"""
    parts = re.split(r"; (?=(?:x86_64|arm)=)", cell)
    got = {}
    for p in parts:
        m, eq, x = p.partition("=")
        if not eq or m not in MODELS or m in got:
            bad(rid, f"malformed per-model {what} {cell!r}")
        got[m] = x
    if set(got) != set(MODELS):
        bad(rid, f"per-model {what} {cell!r} must name exactly the models {MODELS}")
    return got
for r in rows:
    rid, san, exp = r[0], r[13], r[14]
    if "|" in exp or "\t" in exp:
        bad(rid, f"expect {exp!r} holds a | or a tab")
    if re.match(r"^(x86_64|arm)=", exp):
        for x in per_model(rid, exp, "expect").values():
            check_single(rid, x)
    elif re.search(r"(^|; )(x86_64|arm)=", exp) or "; arm=" in exp or "; x86_64=" in exp:
        bad(rid, f"malformed per-model expect {exp!r}")
    else:
        check_single(rid, exp)
    if san != "no":
        vals = per_model(rid, san, "sanity").values() if re.match(r"^(x86_64|arm)=", san) else [san]
        if not all(re.fullmatch(r"[1-9][0-9]*", v) for v in vals):
            bad(rid, f"sanity must be no or a number of points, not {san!r}")
if len(set(r[0] for r in rows)) != len(rows):
    bad("-", "duplicate row id")
if set(TIMEOUT_S) != set(r[0] for r in rows):
    bad("-", "TIMEOUT_S must name every row once: " + " ".join(sorted(set(TIMEOUT_S) ^ set(r[0] for r in rows))))

with open(out, "w") as f:
    f.write("# " + "\t".join(H) + "\n")
    f.write("# modular CBMC proofs of B05 (tools/run-modular.sh). files: extra src/v2 files (or *_stubs.c); patch: a seeded defect\n")
    f.write("# applied to a copy of src/v2 (negative tests, or the line counter of version 1.2.0); unwind/preunwind: origin specs (tools/resolve-unwind.py);\n")
    f.write("# expect: PROVEN, FAILED:<text>, FAILED:expr=<text>, FAILEDONLY~<regex>, or x86_64=<e>; arm=<e> (tools/run-modular.sh);\n")
    f.write("# sanity: no, or the number of reachability points the -DB05_SANITY run must reach\n")
    for r in rows: f.write("\t".join(r) + "\n")
print(len(rows), "rows;", sum(1 for r in rows if r[13] != "no"), "sanity runs;",
      sum(1 for r in rows if r[0].startswith("neg-")), "negative rows;", sum(1 for r in rows if r[5] != "-"), "rows with a patch")
