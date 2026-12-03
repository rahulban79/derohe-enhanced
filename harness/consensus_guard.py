#!/usr/bin/env python3
"""consensus_guard.py — prove a source change cannot alter what this node accepts or computes.

A DERO node that computes a different fee, balance, tree root or validity verdict than the rest of
the network forks itself off it. So every change to a consensus-visible package must be shown to be
logging-only before a binary is built from it.

Method: for each changed .go file under a consensus-visible package, normalise the base and the new
version — drop comments, drop every statement that is a logger call, collapse whitespace — and diff
what is left. The residue must be empty, or consist only of entries in ALLOWED, each of which is a
reviewed, named construct with the reason it cannot change state. New non-test files in those
packages may only define identifiers that are used inside an ALLOWED construct.

  python3 harness/consensus_guard.py [--base bf274e5] [--json out.json] [--prove]
  exit 0 = logging-only (or allowed), 5 = a consensus-visible change was found

Proof hooks an ALLOWED entry may carry (each is checked whenever the entry is used):
  reach                 no consensus code outside the chain can call the named function
  assigned              every non-test assignment of a name is under a path prefix
  no_consensus_callers  no non-test call of these functions sits in a consensus package (r34)
  writers               every non-test write matching a regex is inside the listed file:function (r34)
  grep_absent           a regex matches no non-test line under the listed prefixes (r34)
  pinned                a file's normalised text has the reviewed sha256 (r34)
  identity              differential/KAT tests that prove the construct identical (pkg:TestName); the guard checks
                        they exist, and --prove runs them (nice -n 15 go test) (r34)
"""
import argparse, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEP_FILES = ('go.mod', 'go.sum', 'go.work', 'go.work.sum')
BUILD_INPUTS = ('*.go', '*.s', '*.S', '*.h', '*.c', '*.cc', '*.cpp', '*.m', '*.syso', 'vendor', *DEP_FILES)
CONSENSUS = ('blockchain/', 'dvm/', 'transaction/', 'cryptography/', 'block/', 'astrobwt/', 'pow/', 'premine/',
             'config/', 'proof/', 'rpc/', 'globals/')  # globals/: INF-H11 (r34), blockchain reads globals.Time()
# r36 B420 (code review OC-3): code outside the CONSENSUS prefixes that writes a value consensus reads. S1 used to
# skip these files; now each is in scope: a change (vs the base) must match its reviewed normalised text (sha256
# prefix of norm_sha, 32 hex), and the write itself may sit only in that file (FEEDER_WRITES, grepped over the tree
# outside the CONSENSUS prefixes). The review that pinned each text is named.
VALUE_FEEDERS = {
    'p2p/hf3_parity.go': {'sha': '7935300e3453a1f341eaeba5590bd4ae',
                          'feeds': 'blockchain.HF3_Affected_Txs[..].Parity (hf3_parity.go:77), read by transaction_execute',
                          'review': 'R36 inflation review OC-2/OC-3 (REFUTED value effect)'},
    'p2p/compact_block.go': {'sha': 'e3fa4f59a0d2101461ad8df0c805d6a5',
                             'feeds': 'the tx bytes stored for a txid (compact_block.go:56-69), read by the HF3 byte rule',
                             'review': 'R36 inflation review OC-3/OC-4 (PLAUSIBLE, node-local)'},
    'cmd/derod/readmit_r36.go': {'sha': '51d675d12e8ecf983ac44667a377ce02',
                                 'feeds': 'chain.Mempool.Mempool_Add_TX(tx, 0) (readmit_r36.go:162), past Add_TX_To_Pool',
                                 'review': 'R36 inflation review OC-3/OC-5 (REFUTED value effect)'},
}
FEEDER_WRITES = {r'\.Parity\s*=[^=]': ['p2p/hf3_parity.go'],
                 r'\.Mempool_Add_TX\(': ['cmd/derod/readmit_r36.go']}
# config/version.go's build metadata (after '+') identifies a binary; semver ignores it and the
# handshake compares only Major/Minor/Patch/Pre (p2p/rpc_handshake.go Verify_Handshake)
# r34: every non-test write into a parsed SmartContract / Function / side table (the values the dvm-r34 caches share)
R34_WRITERS = {r'\.(Functions|Lines|LinesNumberIndex)\[[^]]*\]\s*=[^=]|\.(LineNumbers|Params)\s*=[^=]|\b(f|r34)\.(lines|slots)\s*=[^=]':
               ['dvm/dvm.go:parse_function_line',   # the parser: the only writer of a contract it is building
                'dvm/r34_perf.go:seal',              # the side table, at End Function, inside the parser
                'dvm/r34_perf.go:r34StripSC']}       # a test hook: writes a fresh copy, never the parsed value
ALLOWED = {
    'find-blocks-empty-guard': {
        'lines': ['if len(topos_start) == 0 || len(topos_end) == 0 {', 'return nil', '}'],
        'why': 'Find_Blocks_Height_Range returns nil instead of indexing an empty slice; REACH proves that no '
               'consensus code calls it (only RPC GetTransaction, the console and the simulator, via IS_TX_Valid)',
        'reach': 'Find_Blocks_Height_Range',
    },
    'miner-suffix-sort-hook': {
        'lines': ['if SuffixSort == nil || !SuffixSort(scratch.data[:data_len], scratch.sa[:data_len]) {', '}',
                  'atomic.AddUint64(&RecoveredPanics, 1)', 'import "sync/atomic"'],
        'why': 'a nil hook around the built-in sort plus a counter in the existing recover; ASSIGNED proves only the '
               'miner ever sets SuffixSort, so derod verifies every PoW with the built-in SA-IS exactly as before',
        'assigned': {'SuffixSort': 'cmd/dero-miner/'},
    },
    'miner-hook-declarations': {
        'lines': ['var SuffixSort func(text []byte, sa []int32) bool', 'var RecoveredPanics uint64'],
        'why': 'declarations of the hook and the counter (zero values: nil, 0)',
        'assigned': {'SuffixSort': 'cmd/dero-miner/'},
    },
    'zero-signer-recover-return': {
        'lines': ['if is_zero_signer_revert(r) {', 'return', '}'],
        'why': 'an early return inside the deferred recover of process_transaction_sc; it assigns nothing, '
               'so the named results (gas, err) keep the values they had at the panic — exactly as before',
    },
    # r29: constructs a USER DECISION allowed (dero-rft §7 B19, B144; 2026-11-08). Each is scoped to its file(s);
    # 'minus' lists the base lines it replaces; 'moved' lists the only lines that may cancel as +/- pairs (difflib
    # re-emits them inside the construct's hunk; any other moved line stays a violation).
    'mempool-milli-fee-rank': {
        'files': ['blockchain/mempool/mempool.go'],
        'lines': ['import "math/bits"', 'MilliFeesPerByte uint64', 'MilliFEEperBYTE uint64',
                  'if hi, lo := bits.Mul64(tx.Fees(), 1000); hi == 0 {', 'object.MilliFEEperBYTE = lo / object.Size',
                  '} else {', 'object.MilliFEEperBYTE = ^uint64(0)', '}',
                  'data = append(data, TX_Sorting_struct{Hash: txhash, FeesPerByte: v.FEEperBYTE, MilliFeesPerByte: v.MilliFEEperBYTE, Size: v.Size})',
                  'sort.SliceStable(data, func(i, j int) bool { return data[i].MilliFeesPerByte > data[j].MilliFeesPerByte })'],
        'minus': ['data = append(data, TX_Sorting_struct{Hash: txhash, FeesPerByte: v.FEEperBYTE, Size: v.Size})',
                  'sort.SliceStable(data, func(i, j int) bool { return data[i].FeesPerByte > data[j].FeesPerByte })'],
        'moved': ['}', 'return true', '})'],
        'why': 'user decision 2026-11-08 B19 (a): the pool sorts by fee per byte in 1/1000 units instead of the '
               'integer fee/size; the integer FeesPerByte (read by RPC) is unchanged. The sorted list feeds only '
               'Mempool_List_TX_SortedInfo, whose callers build a block TEMPLATE (miner_block.go) or answer RPC/'
               'policy (cmd/, glue/); no block or tx validity check reads the pool, so what this node accepts '
               'is unchanged (ASSIGNED: the new fields are set only in blockchain/mempool/)',
        'assigned': {'MilliFEEperBYTE': 'blockchain/mempool/', 'MilliFeesPerByte': 'blockchain/mempool/'},
    },
    # r32a (the user 2026-11-16: "lot of smart contract execution errors" on the derod console; decision D-41): the DVM
    # gas-estimate simulator printed every interpreted line and a nil "sc execution error" for every estimate. Printing
    # only: `State.Trace` is written only in dvm/sc.go and read only by the fmt.Printf in dvm/dvm.go (grep, r32a
    # rec/r32a_dvm_trace_reach.txt), and dvm/simulator.go's only non-test user is the DERO.GetGasEstimate handler
    # (cmd/derod/rpc/rpc_dero_estimategas.go); no block or tx validity check reaches either. Exact lines, one file each.
    'dvm-sim-trace-needs-debug': {
        'files': ['dvm/sc.go'],
        'lines': ['if dbg, isBool := globals.Arguments["--debug"].(bool); isBool && dbg && simulator {'],
        'minus': ['if _, ok = globals.Arguments["--debug"]; ok && globals.Arguments["--debug"] != nil && simulator {'],
        'why': 'docopt stores an absent --debug as false and `!= nil` was always true; the condition only sets State.Trace, '
               'which only a fmt.Printf in dvm.go reads',
    },
    'dvm-sim-nil-error-print-removed': {
        'files': ['dvm/simulator.go'],
        'lines': [],
        'minus': ['fmt.Printf("sc execution error %s\\n", err)'],
        'why': 'a console print removed from the simulator (its only non-test user is the gas-estimate RPC, which returns '
               'the same error to its client); nothing else in the function changes',
    },
    'rpc-money-copy-128bit': {
        'files': ['rpc/wallet_rpc.go'],
        'lines': ['hard_coded_decimals := new(big.Float).SetPrec(128).SetInt64(100000)',
                  'float_amount := new(big.Float).SetPrec(128).SetUint64(amount)',
                  'result := new(big.Float).SetPrec(128)'],
        'minus': ['hard_coded_decimals := new(big.Float).SetInt64(100000)',
                  'float_amount, _, _ := big.ParseFloat(fmt.Sprintf("%d", amount), 10, 0, big.ToZero)',
                  'result := new(big.Float)'],
        'why': 'user decision 2026-11-08 B144 (a): rpc FormatMoneyPrecision computes amount/1e5 at 128 bits (the '
               'globals copy, GG27-2) and returns a display string. Its only non-test callers are rpc FormatMoney '
               '(and the 0/5/8/12 wrappers) and Entry.String (wallet history text); no consensus package references '
               'rpc.FormatMoney* or rpc.Entry (grep, r29 decisions rec/b144_callers.txt), and a string result '
               'feeds no hash, serialisation or validity check',
    },
    # ---- r34 dvm-perf (D-GT-36; D-21 NON-CONSENSUS). Each construct makes the DVM do the same work faster: same lines in
    # the same order, same ConsumeGas calls, same panics and error texts, same data-tree writes and transfers. Proof hooks:
    #   identity  the differential tests: TestR34DiffCorpus runs every .bas in the tree (current + r33/), the R31 fuzz
    #             seeds and Go fuzz-cache corpora, and the mainnet contracts read with DERO.GetSC on the legacy paths and
    #             on the R34 paths (cold and warm caches) and compares gas, storage gas, success, error text, every
    #             data-tree write and every transfer; the same test built from the pre-R34 tree gives a byte-identical
    #             outcome file (run recipe in dvm/r34_diff_test.go). `--prove` runs them.
    #   assigned  r34Legacy (the test-only switch to the old code) is never assigned outside tests: production always
    #             takes the R34 path, and the legacy branch is the old code kept verbatim for the differential.
    #   writers   the cached values are never written after parsing: SmartContract/Function maps and slices are written
    #             only by the parser, and no dvm code assigns to a go/ast node.
    #   pinned    the new helper file is the reviewed text (sha256 of its normalised lines).
    'dvm-r34-p1-lazy-parse-pos': {
        'files': ['dvm/dvm.go'],
        'lines': ['var pos string', 'if r34Legacy {', 'pos = s.Position.String()', '}',
                  'if !r34Legacy {', 'pos = s.Position.String()', '}'],
        'minus': ['pos := s.Position.String()'],
        'why': 'ParseSmartContract built the position text for every token but returns it only on the in-loop error '
               'return; it is now built at that return from the same s.Position (no Scan in between). The other '
               'returns returned the zero named result before (the loop variable shadowed it) and still do',
        'assigned': {'r34Legacy': 'dvm/r34_perf.go'},
        'identity': ['dvm:TestR34DiffParse', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p2-readsc-cache': {
        'files': ['dvm/sc.go'],
        'lines': ['sc, pos, err := parseSCCached(v.ValueString)'],
        'minus': ['sc, pos, err := ParseSmartContract(v.ValueString)'],
        'why': 'ReadSC re-parsed the stored source on every SC_CALL; ParseSmartContract is a pure function of the '
               'source, a successful parse is cached by the exact source (errors are not cached; bounded, mutex-guarded, '
               'dropped wholesale when full). UPDATE_SC_CODE changes the source, so the key',
        'writers': R34_WRITERS,
        'identity': ['dvm:TestR34DiffParse', 'dvm:TestR34CacheConcurrent', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p3-expr-cache': {
        'files': ['dvm/dvm.go'],
        'lines': ['expr, err1 := parseExprCached(replacer.Replace(strings.Join(line, " ")))'],
        'minus': ['expr, err1 := parser.ParseExpr(replacer.Replace(strings.Join(line, " ")))', 'import "go/parser"'],
        'why': 'go/parser.ParseExpr is a pure function of its input (a fresh FileSet per call); a successful parse is '
               'cached by the exact string (bounded, mutex-guarded). Gas and the line/eval counters are charged by the '
               'interpreter, not the parser, so the same ConsumeGas calls happen in the same order',
        'grep_absent': {r'\b(exp|expr)\.(Args|X|Y|Fun|Op|Value|Kind|Name|Lparen|Rparen|Ellipsis)\s*(\[[^]]*\])?\s*=[^=]': ['dvm/']},
        'identity': ['dvm:TestR34DiffRandomExpressions', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p4-type-switch': {
        'files': ['dvm/dvm.go'],
        'lines': ['const (', 'r34TNil = iota', 'r34TUint64', 'r34TString', 'r34TOther', ')',
                  'func r34TypeClass(x interface{}) int {', 'switch x.(type) {', 'case nil:', 'return r34TNil',
                  'case uint64:', 'return r34TUint64', 'case string:', 'return r34TString', '}', 'return r34TOther', '}',
                  'leftString := false', 'if r34Legacy {', '}', 'leftString = fmt.Sprintf("%T", left) == "string"',
                  '} else {', 'lc, rc := r34TypeClass(left), r34TypeClass(right)',
                  'if lc == r34TString && rc == r34TUint64 {', 'return left.(string) + strconv.FormatUint(right.(uint64), 10)',
                  '}', 'same := lc == rc', 'if lc == r34TOther || rc == r34TOther {',
                  'same = fmt.Sprintf("%T", left) == fmt.Sprintf("%T", right)', '}', 'if !same {',
                  'panic(fmt.Sprintf("Expressions cannot be different type(String/Uint64) left (val %+v %+v) right (%+v %+v)", left, exp.X, right, exp.Y))',
                  '}', 'leftString = lc == r34TString', 'if leftString {'],
        'minus': ['if fmt.Sprintf("%T", left) == "string" {'],
        'why': 'eval returns only uint64, string or nil; for those a type switch gives the same equalities as the %T '
               'strings "uint64"/"string"/"<nil>", any other type falls back to the %T comparison, and '
               'strconv.FormatUint(x, 10) is the text of fmt.Sprintf("%d", x); the panic text is unchanged',
        'assigned': {'r34Legacy': 'dvm/r34_perf.go'},
        'identity': ['dvm:TestR34DiffRandomExpressions', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p5-one-locals-lookup': {
        'files': ['dvm/dvm.go'],
        'lines': ['if !r34Legacy {', 'v, ok := dvm.Locals[exp.Name]', 'if !ok {',
                  'panic(fmt.Sprintf("function name \\"%s\\", variable name \\"%s\\" is used without definition", dvm.f.Name, exp.Name))',
                  '}', 'switch v.Type {', 'case Uint64:', 'return v.ValueUint64', 'case String:', 'return v.ValueString',
                  'default:', 'panic("unexpected data type")', '}', '}'],
        'minus': [],
        'why': 'one Locals map read instead of three for an identifier: the same value, the same two panics',
        'assigned': {'r34Legacy': 'dvm/r34_perf.go'},
        'identity': ['dvm:TestR34DiffRandomExpressions', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p6-line-expr-memo': {
        'files': ['dvm/dvm.go'],
        'lines': ['expr := dvm.r34Expr()', 'if expr == nil {', 'if expr, err = parseExprCached(strings.Join(line[2:], " ")); err != nil {',
                  'return', '}', 'dvm.r34Remember(expr)'] +
                 ['expr := dvm.r34Expr()', 'if expr == nil {',
                  'if expr, err = parseExprCached(replacer.Replace(strings.Join(line, " "))); err != nil {', 'return', '}',
                  'dvm.r34Remember(expr)'] * 2,
        'minus': ['expr, err := parser.ParseExpr(strings.Join(line[2:], " "))',
                  'expr, err := parser.ParseExpr(replacer.Replace(strings.Join(line, " ")))',
                  'expr, err := parser.ParseExpr(replacer.Replace(strings.Join(line, " ")))'] + ['if err != nil {', 'return'] * 3,
        'why': 'LET/IF/RETURN: the string each line hands to the parser is a pure function of that line (a fixed '
               'sub-slice, with or without `replacer` exactly as before), each line has one class and so one parse '
               'site; the parsed tree is kept in the line slot of its Function (r34_perf.go), so a warm line skips '
               'Join + Replace + the cache lookup. The checks before the parse run in the same order; the LET site '
               'still does not apply `replacer` (DVM-C2 is preserved, not fixed)',
        'writers': R34_WRITERS,
        'identity': ['dvm:TestR34DiffEdges', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p8-line-index-dispatch': {
        'files': ['dvm/dvm.go'],
        'lines': ['r34 *r34Func', 'r34f *r34Func', 'r34idx uint64',
                  'if !r34Legacy {', 'f.r34 = &r34Func{}', '}',
                  'if (*function).r34 != nil {', '(*function).r34.seal()', '}',
                  'if (*function).r34 != nil {', '(*function).r34.lines = append((*function).r34.lines, line_copy)', '}',
                  'if !r34Legacy {', 'dvm.r34f = function_call.r34', '}',
                  'if i.r34f != nil {', 'return i.r34IncrementIP(newip)', '}', '}',
                  'if i.r34f != nil {', 'switch i.r34Kind(line) {',
                  'case r34KDim:', 'newIP, err = i.interpret_DIM(line[1:])', 'case r34KLet:', 'newIP, err = i.interpret_LET(line[1:])',
                  'case r34KGoto:', 'newIP, err = i.interpret_GOTO(line[1:])', 'case r34KIf:', 'newIP, err = i.interpret_IF(line[1:])',
                  'case r34KReturn:', 'newIP, err = i.interpret_RETURN(line[1:])', 'case r34KPrint:',
                  'newIP, err = i.interpret_PRINT(line[1:])', 'default:', 'expr := i.r34Expr()', 'if expr == nil {',
                  'var err1 error', 'if expr, err1 = parseExprCached(replacer.Replace(strings.Join(line, " "))); err1 != nil {',
                  'err = err1', 'return', '}', 'i.r34Remember(expr)', '}', 'if _, ok := expr.(*ast.CallExpr); !ok {',
                  'return fmt.Errorf("not a function call line %+v\\n", line)', '}', 'i.eval(expr)', '}',
                  'goto r34_dispatched', 'r34_dispatched:'],
        'minus': [],
        'why': 'the interpreter keeps the index of the current line: a fall-through reads lines[index+1] (== '
               'Lines[LineNumbers[index+1]], appended side by side by parse_function_line) instead of two map lookups, a '
               'GOTO does one LinesNumberIndex lookup (the same key set as Lines); the line class is the EqualFold chain '
               'in its order, computed once per line, and dispatches to the same handlers with the same arguments; the '
               'call-line default is the old code plus the P6 memo. Same lines in the same order, same error texts, same '
               'Monitor_lines_interpreted increments, the same `goto try_again` on an empty line (DVM-S1 preserved). A '
               'Function not built by ParseSmartContract (r34 == nil) runs the old stepping',
        'assigned': {'r34Legacy': 'dvm/r34_perf.go'},
        'writers': R34_WRITERS,
        'identity': ['dvm:TestR34DiffEdges', 'dvm:TestR34DiffParse', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p9-uint-args': {
        'files': ['dvm/dvm.go'],
        'lines': ['if u, isU := value.(uint64); isU && !r34Legacy {', 'variable.ValueUint64 = u',
                  '} else if variable.ValueUint64, err = strconv.ParseUint(value.(string), 0, 64); err != nil {',
                  'if u, isU := value.(uint64); isU && !r34Legacy {', 'variable.ValueString = strconv.FormatUint(u, 10)',
                  '} else {', '}', 'if r34Legacy {', '} else {', 'arguments[p.Name] = dvm.eval(exp.Args[i]).(uint64)', '}'],
        'minus': ['if variable.ValueUint64, err = strconv.ParseUint(value.(string), 0, 64); err != nil {'],
        'why': 'a uint64 argument of an internal call is passed as the value, not as fmt.Sprintf("%d") text re-read with '
               'ParseUint(s, 0, 64) (identity for every uint64); a duplicate parameter name can hand that value to a '
               'String parameter, which gets FormatUint(u, 10), the old text',
        'assigned': {'r34Legacy': 'dvm/r34_perf.go'},
        'identity': ['dvm:TestR34DiffEdges', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p9-uint-args-sc': {
        'files': ['dvm/sc.go'],
        'lines': ['params[p.Name] = r34UintArg(state.Assets[zerohash])',
                  'params[p.Name] = r34UintArg(SCDATA.Value(p.Name, rpc.DataUint64).(uint64))'],
        'minus': ['params[p.Name] = fmt.Sprintf("%d", state.Assets[zerohash])',
                  'params[p.Name] = fmt.Sprintf("%d", SCDATA.Value(p.Name, rpc.DataUint64).(uint64))'],
        'why': 'Execute_sc_function hands uint64 entrypoint arguments (SCDATA uint64 and "value") to the interpreter as '
               'values; runSmartContract_internal turns them into the same Variable (dvm-r34-p9-uint-args)',
        'identity': ['dvm:TestR34DiffEdges', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-p7-lower-memo': {
        'files': ['dvm/dvm_functions.go'],
        'lines': ['if func_data_array, ok := func_table[r34ToLower(func_name)]; ok {'],
        'minus': ['if func_data_array, ok := func_table[strings.ToLower(func_name)]; ok {', 'import "strings"'],
        'why': 'strings.ToLower of a builtin name is memoised by name (sync.Map, bounded): the same key, so the same '
               'func_table entry, Range check and ComputeCost charge',
        'identity': ['dvm:TestR34DiffEdges', 'dvm:TestR34DiffCorpus'],
    },
    'dvm-r34-perf-helpers': {
        'files': ['dvm/r34_perf.go'],
        'lines': [],
        'why': 'the helper file of the dvm-r34-* constructs (caches, side table, line stepping, test hooks); its '
               'identifiers are used only inside those constructs, and its text is pinned',
        'pinned': {'dvm/r34_perf.go': 'dd6bc663a3038fd478a12f6637487be43068774bca56f300bd6bfe2a6a028e0a'},
        'assigned': {'r34Legacy': 'dvm/r34_perf.go'},
    },
    # ---- INF-H11 (r34): globals/ joins the guarded scope (blockchain reads globals.Time() in the future-block check and
    # in miner_block.go). Its changes since bf274e5 (r20, r27, r28) are each a reviewed construct.
    'globals-r20-ntp-offset-atomic': {
        'files': ['globals/globals.go'],
        'lines': ['import "sync/atomic"', 'var ntp_in_sync uint32',
                  'func SetClockOffsetNTP(d time.Duration) {', 'atomic.StoreInt64((*int64)(&ClockOffsetNTP), int64(d))',
                  'atomic.StoreUint32(&ntp_in_sync, 1)', '}', 'func SetClockOffsetP2P(d time.Duration) {',
                  'atomic.StoreInt64((*int64)(&ClockOffsetP2P), int64(d))', '}', 'func ntp_offset() (time.Duration, bool) {',
                  'if TimeIsInSyncNTP || atomic.LoadUint32(&ntp_in_sync) == 1 {',
                  'return time.Duration(atomic.LoadInt64((*int64)(&ClockOffsetNTP))), true', '}', 'return 0, false', '}',
                  'if off, ok := ntp_offset(); ok {', 'return time.Now().Add(off)',
                  'if off, ok := ntp_offset(); ok {', 'return time.Now().Add(off)',
                  'return time.Duration(atomic.LoadInt64((*int64)(&ClockOffsetNTP)))',
                  'return time.Duration(atomic.LoadInt64((*int64)(&ClockOffsetP2P)))'],
        'minus': ['if TimeIsInSyncNTP {', 'return time.Now().Add(ClockOffsetNTP)'] * 2 + ['return ClockOffsetNTP', 'return ClockOffsetP2P'],
        'why': 'r20: the NTP goroutine stored ClockOffsetNTP and then TimeIsInSyncNTP = true (bf274e5 p2p/timecheck.go:80-84) '
               'while Time() read both unsynchronised; SetClockOffsetNTP now stores the offset and then ntp_in_sync = 1 '
               'atomically at that same point (p2p/timecheck.go), and nothing else assigns TimeIsInSyncNTP or the offsets '
               '(ASSIGNED), so `TimeIsInSyncNTP || ntp_in_sync == 1` is the old flag and Time()/TimeSkipP2P() return the '
               'same time. (The VALUE of the NTP offset, the r19 median in p2p/timecheck.go, is outside this scope.)',
        'assigned': {'TimeIsInSyncNTP': 'globals/', 'ClockOffsetNTP': 'globals/', 'ClockOffsetP2P': 'globals/', 'ntp_in_sync': 'globals/'},
        'identity': ['globals:TestR27TimeOffsetRules', 'globals:TestR27ClockOffsetRace'],
    },
    'globals-r27-getoffset-display': {
        'files': ['globals/globals.go'],
        'lines': ['if TimeIsInSync {', 'return 0', '}', 'off, _ := ntp_offset()', 'return off'],
        'minus': ['return time.Now().Sub(Time())'],
        'why': 'r27: GetOffset printed the negated correction plus clock jitter; it now returns the correction Time() '
               'applies. Its only callers are the derod status line (no consensus caller: NO_CONSENSUS_CALLERS)',
        'no_consensus_callers': ['GetOffset'],
        'identity': ['globals:TestR27GetOffsetIsTheAppliedCorrection', 'globals:TestR28GetOffsetSignPinned'],
    },
    'globals-recover-panic-counter': {
        'files': ['globals/globals.go'],
        'lines': ['import "github.com/deroproject/derohe/metrics"',
                  'metrics.Set.GetOrCreateCounter(fmt.Sprintf(`recovered_panics_total{level="%d"}`, level)).Inc()'],
        'minus': [],
        'why': 'Recover increments a Prometheus counter; its err and return are unchanged, and no consensus package reads '
               'the counter (GREP_ABSENT)',
        'grep_absent': {r'recovered_panics_total': ['blockchain/', 'dvm/', 'transaction/', 'cryptography/', 'block/',
                                                    'astrobwt/', 'pow/', 'premine/', 'config/', 'proof/', 'rpc/']},
        'identity': ['globals:TestR27RecoverCounts'],
    },
    'globals-r35-cron-recover': {
        'files': ['globals/globals.go'],
        'lines': ['CronRecover,', 'const CRON_PANIC_SERIES = `recovered_panics_total{level="cron"}`',
                  'func init() { metrics.Set.GetOrCreateCounter(CRON_PANIC_SERIES) }',
                  'func CronRecover(j cron.Job) cron.Job {', 'return cron.FuncJob(func() {', 'defer func() {',
                  'if r := recover(); r != nil {', 'metrics.Set.GetOrCreateCounter(CRON_PANIC_SERIES).Inc()',
                  'Logger.Error(fmt.Errorf("%v", r), "cron job panicked (recovered)", "stack", string(debug.Stack()))',
                  '}', '}()', 'j.Run()', '})', '}'],
        'minus': ['cron.Recover(Logger),'],
        'why': 'r35 (B364, GL35-02): globals.Cron\'s job wrapper. The vendored cron.Recover(Logger) (robfig/cron chain.go) '
               'recovers a job panic and logs it through a Logger captured at package init (logr.Discard); CronRecover '
               'recovers it the same way (no re-panic, the job is not re-run, the schedule is unchanged), counts it and '
               'logs through the Logger of the moment. Every job runs j.Run() exactly as before; no consensus package '
               'reads the counter or calls CronRecover (GREP_ABSENT)',
        'grep_absent': {r'CRON_PANIC_SERIES|CronRecover|recovered_panics_total': ['blockchain/', 'dvm/', 'transaction/',
                        'cryptography/', 'block/', 'astrobwt/', 'pow/', 'premine/', 'config/', 'proof/', 'rpc/']},
        'identity': ['globals:TestR35CronRecoverCountsAndLogs'],
    },
    'globals-r27-r28-money-text': {
        'files': ['globals/globals.go'],
        'lines': ['const money_prec = 128', 'hard_coded_decimals := new(big.Float).SetPrec(money_prec).SetInt64(100000)',
                  'float_amount := new(big.Float).SetPrec(money_prec).SetUint64(amount)',
                  'result := new(big.Float).SetPrec(money_prec)',
                  'var max_amount_dero, _, _ = big.ParseFloat("184467440737095.51615", 10, money_prec, big.ToZero)',
                  'const max_amount_text = 128',
                  'if t := strings.TrimSpace(str); len(t) > max_amount_text {',
                  'err = fmt.Errorf("Amount is too long (%d characters, at most %d)", len(t), max_amount_text)', 'return',
                  '} else if strings.ContainsAny(t, "pP") {', 'err = fmt.Errorf("Amount should be in base 10 (0123456789)")',
                  'return', '} else if e := strings.IndexAny(t, "eE"); e >= 0 {',
                  'if x, xerr := strconv.Atoi(t[e+1:]); xerr != nil || x > 64 || x < -64 {',
                  'err = fmt.Errorf("Amount exponent is out of range")', 'return', '}', '}',
                  'if float_amount.Cmp(max_amount_dero) > 0 {',
                  'err = fmt.Errorf("Amount is invalid (above %s)", max_amount_dero.Text(\'f\', 5))', 'return', '}',
                  'text := strings.TrimSpace(str)', 'if strings.HasPrefix(text, "-") {',
                  'err = fmt.Errorf("Amount cannot be negative")', 'return', '}',
                  'exact, ok := new(big.Rat).SetString(text)', 'if !ok {', 'err = fmt.Errorf("Amount could not be parsed")',
                  'return', '}', 'exact.Mul(exact, new(big.Rat).SetInt64(100000))', 'if !exact.IsInt() {',
                  'err = fmt.Errorf("Amount has more than 5 decimal places (the smallest unit is 0.00001)")', 'return', '}',
                  'if !exact.Num().IsUint64() {',
                  'err = fmt.Errorf("Amount is invalid (above %s)", max_amount_dero.Text(\'f\', 5))', 'return', '}',
                  'amount = exact.Num().Uint64()'],
        'minus': ['hard_coded_decimals := new(big.Float).SetInt64(100000)',
                  'float_amount, _, _ := big.ParseFloat(fmt.Sprintf("%d", amount), 10, 0, big.ToZero)', 'result := new(big.Float)',
                  'hard_coded_decimals := new(big.Float).SetInt64(100000)', 'float_amount.Mul(float_amount, hard_coded_decimals)',
                  'amount, err = strconv.ParseUint(float_amount.Text(\'f\', 0), 10, 64)', 'if err != nil {',
                  'err = fmt.Errorf("Amount is invalid %s ", float_amount.Text(\'f\', 0))', 'return', '}'],
        'why': 'r27/r28: FormatMoneyPrecision divides at 128 bits (display text) and ParseAmount converts user amount text '
               'exactly and refuses over-long / binary-exponent / sub-atomic input. Both are wallet/CLI/RPC-display '
               'helpers: no consensus package calls them (NO_CONSENSUS_CALLERS); the wallet-side behaviour change is '
               'the r27/r28 user-visible fix, not a chain rule',
        'no_consensus_callers': ['ParseAmount', 'FormatMoney', 'FormatMoney0', 'FormatMoney5', 'FormatMoney8',
                                 'FormatMoney12', 'FormatMoneyPrecision'],
        'identity': ['globals:TestR27ParseAmountExact', 'globals:TestR27FormatMoneyExact',
                     'globals:TestR28ParseAmountAgreementAndRoundTrip', 'globals:TestR28FormatMoneyDefectRegion'],
    },
    # ---- r36 (B345, user decision D-58 2026-11-28: guarded NON-CONSENSUS storage changes). Each is scoped to its file.
    # Proof: TestR36StorageDifferentialSameBlocks replays one block sequence (main chain, same-height siblings,
    # duplicates, an unknown tip) on fresh simulator chains with the pre-r36 order (the test-only switch
    # r36_legacy_storage) and the r36 order; every verdict, the top, topo height, state merkle root, topo.map and every
    # bltx_store file (name + bytes) are identical after every step. `--prove` runs it.
    'storage-write-first-block': {
        'files': ['blockchain/store.go'],
        'lines': ['if r36_legacy_storage {', '}', 'if !r36_legacy_storage {',
                  'chain.Store.Block_tx_store.delete_block_except(hash, block_filename(hash, difficulty_of_current_block, snapshot_version, bl.Height))',
                  '}', 'var r36_legacy_storage bool'],
        'minus': [],
        'moved': ['}'],
        'why': 'StoreBlock writes the block file first and then deletes the block\'s other copies (was: delete, then write). '
               'Same bytes, same file name; once the delete has run the directory is what delete-then-write left, so '
               'every reader (ReadBlock, ReadBlockSnapshotVersion = highest version, difficulty, height) returns the same '
               'values. Only a failed write or a crash between the two differs: the old copy survives instead of none. '
               'Validation never reads a file this changes before the write completes (StoreBlock runs after the checks). '
               'r36_legacy_storage is the test-only switch to the old order (ASSIGNED: never written outside tests)',
        'assigned': {'r36_legacy_storage': 'blockchain/store.go'},
        'identity': ['blockchain:TestR36StorageDifferentialSameBlocks', 'blockchain:TestR36StoreBlockFailedWriteKeepsCopy'],
    },
    'storage-write-first-block-helpers': {
        'files': ['blockchain/storefs.go'],
        'lines': ['func block_filename(h [32]byte, difficulty *big.Int, ss_version uint64, height uint64) string {',
                  'return fmt.Sprintf("%x.block_%s_%d_%d", h[:], difficulty.String(), ss_version, height)', '}',
                  'func (s *storefs) delete_block_except(h [32]byte, keep string) {', 'dir := s.getpath(h)',
                  'fd, err := os.Open(dir)', 'if err != nil {', 'return', '}', 'defer fd.Close()',
                  'filename_start := fmt.Sprintf("%x.block", h[:])', 'files, _ := fd.Readdirnames(0)',
                  'for _, file := range files {', 'if strings.HasPrefix(file, filename_start) && file != keep {',
                  'os.Remove(filepath.Join(dir, file))', '}', '}', '}'],
        'minus': [],
        'why': 'the two helpers of storage-write-first-block: WriteBlock\'s file-name format (the same format string) and '
               'the delete of every copy of a block except the one just written (DeleteBlock\'s prefix match)',
        'identity': ['blockchain:TestR36StorageDifferentialSameBlocks', 'blockchain:TestR36StoreBlockFailedWriteKeepsCopy'],
    },
    'storage-write-first-tx-migrate': {
        'files': ['blockchain/storefs.go'],
        'lines': ['s.migrate_one_tx(h, data)', 'func (s *storefs) migrate_one_tx(h [32]byte, data []byte) {',
                  'if r36_legacy_storage {', 'return', '}',
                  'if err := s.WriteTX(h, data); err == nil && s.getpath(h) != s.getpathtx(h) {',
                  'os.Remove(filepath.Join(s.getpath(h), fmt.Sprintf("%x.tx", h[:])))', '}', '}'],
        'minus': [],
        'moved': ['migrated++', '}'],
        'why': 'migrate_old_tx (one-time layout move at start, only with > 99*1024 legacy files) writes the new-layout copy '
               'first and then removes the legacy copy (was: DeleteTX, then WriteTX). In every layout case (legacy only, '
               'both, new only, legacy dir == new dir, neither) the final files are those of the old order '
               '(TestR36MigrateOneTxWriteFirst); a failed write keeps the legacy copy. The old order stays reachable only '
               'through the test-only r36_legacy_storage switch',
        'assigned': {'r36_legacy_storage': 'blockchain/store.go'},
        'identity': ['blockchain:TestR36MigrateOneTxWriteFirst'],
    },
    # ---- r36 (B344, user decision D-58 "Approve, guarded" storage write-safety, coordinator D-60 2026-11-28)
    'storage-write-tx-atomic': {
        'files': ['blockchain/storefs.go'],
        'lines': ['"bytes"', 'return write_tx_atomic(file, data)', 'var r36_tx_rename = os.Rename',
                  'func write_tx_atomic(file string, data []byte) (err error) {',
                  'if old, rerr := ioutil.ReadFile(file); rerr == nil && bytes.Equal(old, data) {', 'return nil',
                  'tmp, err := ioutil.TempFile(filepath.Dir(file), filepath.Base(file)+".tmp*")', 'return err',
                  'defer func() {', 'if err != nil {', 'os.Remove(tmp.Name())', '}()',
                  'if _, err = tmp.Write(data); err != nil {', 'tmp.Close()', 'return err',
                  'if err = tmp.Sync(); err != nil {', 'tmp.Close()', 'return err',
                  'if err = tmp.Close(); err != nil {', 'return err', 'return r36_tx_rename(tmp.Name(), file)',
                  'if r36_legacy_storage {', '}', '}', '}', '}', 'if err != nil {', '}', '}', '}', '}'],
        'minus': [],
        'why': 'WriteTX (storage only, after validation: Add_Complete_Block compares a block\'s tx with the stored bytes '
               'before it, and writes the tx only for an accepted block) truncated and rewrote an existing tx file in '
               'place, so a crash mid-write left a torn body that rejects every later block re-including the txid '
               '(TestR35TornTxReincludeRejected). Now a file that already holds the same bytes is left untouched, and '
               'other bytes go to a temp file in the same directory (name <txid>.tx.tmp<n>: never ends in ".tx", so '
               'ReadTX, migrate_old_tx and the storecheck census ignore it), fsync, rename over the target; a failure '
               'removes the temp and keeps the old file. On a working disk the final file name and bytes are exactly '
               'what ioutil.WriteFile left (TestR36WriteTXDifferentialSameFiles, and the block-level '
               'TestR36StorageDifferentialSameBlocks with r36_legacy_storage = the old in-place write), so no block '
               'or tx changes verdict. r36_tx_rename is a test-only hook (ASSIGNED: never written outside tests)',
        'assigned': {'r36_legacy_storage': 'blockchain/store.go', 'r36_tx_rename': 'blockchain/storefs.go'},
        'identity': ['blockchain:TestR36WriteTXIdenticalUntouched', 'blockchain:TestR36WriteTXReplacesAtomically',
                     'blockchain:TestR36WriteTXFailedRenameKeepsOld', 'blockchain:TestR36WriteTXDifferentialSameFiles',
                     'blockchain:TestR36StorageDifferentialSameBlocks', 'blockchain:TestR35TornTxReincludeRejected'],
    },
    'topo-write-error-panics': {
        'files': ['blockchain/blockchain.go'],
        'lines': ['const TOPO_WRITE_ERRORS_SERIES = "topo_write_errors_total"',
                  'if err := chain.Store.Topo_store.Write(int64(fix_bl.Height), fix_bl.GetHash(), fix_commit_version, int64(fix_bl.Height)); err != nil {',
                  'metrics.Set.GetOrCreateCounter(TOPO_WRITE_ERRORS_SERIES).Inc()',
                  'panic(fmt.Sprintf("topo write failed at topo %d: %s", fix_bl.Height, err))', '}'],
        'minus': ['chain.Store.Topo_store.Write(int64(fix_bl.Height), fix_bl.GetHash(), fix_commit_version, int64(fix_bl.Height))'],
        'why': 'Add_Complete_Block dropped the error of the topo.map write and reported the block accepted with no topo '
               'record naming it (BC-04). The error now panics, like the Topo_store.Read beside it, and the deferred '
               'recover reports (ErrPanic, false); the same write happens. Topo_store.Write returns an error only when the '
               'topo.map WriteAt fails (a local disk fault), never for a block property, so no block changes verdict on a '
               'working disk (the differential); ErrPanic is not a ban reason in p2p (only ErrInvalidPoW is). The counter '
               'is observe-only (GREP_ABSENT: no non-test code reads it)',
        'grep_absent': {r'(TOPO_WRITE_ERRORS_SERIES|topo_write_errors_total"?)\)\.Get\(': ['blockchain/', 'dvm/', 'transaction/', 'cryptography/', 'block/', 'astrobwt/', 'pow/', 'premine/', 'config/', 'proof/', 'rpc/']},
        'identity': ['blockchain:TestR35TopoWriteFailureRefused', 'blockchain:TestR36StorageDifferentialSameBlocks'],
    },
    # ---- r36 (B345 open part, user decision D-60 2026-11-28: "can these all be done locally -> if so do it")
    'startup-rewind-bound': {
        'files': ['blockchain/blockchain.go'],
        'lines': ['if err = chain.startup_settle_top(); err != nil {', 'return nil, err', '}',
                  'const STARTUP_REWIND_NOPROGRESS_MAX = 3', 'func (chain *Blockchain) startup_settle_top() error {',
                  'stuck := 0', 'for {', 'version, err := chain.ReadBlockSnapshotVersion(chain.Get_Top_ID())',
                  'if err == nil {', 'if _, err = chain.Load_Merkle_Hash(version); err == nil {', 'return nil', '}', '}',
                  'before := chain.Load_TOPO_HEIGHT()', 'chain.Rewind_Chain(1)', 'if chain.Load_TOPO_HEIGHT() != before {',
                  'stuck = 0', 'continue', '}', 'stuck++', 'if stuck >= STARTUP_REWIND_NOPROGRESS_MAX {',
                  'return fmt.Errorf("startup: the top block at topo %d has no readable snapshot (%s) and %d rewinds made no progress (prune floor or height 1); the store needs a repair or a resync", before, err, stuck)',
                  '}', '}'],
        'minus': ['try_again:', 'version, err := chain.ReadBlockSnapshotVersion(chain.Get_Top_ID())', 'if err != nil {',
                  'chain.Rewind_Chain(1)', 'goto try_again', '}', 'if _, err = chain.Load_Merkle_Hash(version); err != nil {',
                  'chain.Rewind_Chain(1)', 'goto try_again'],
        'why': 'Blockchain_Start\'s try_again loop (rewind 1 while the top block\'s snapshot version or merkle hash cannot '
               'be read) moves into startup_settle_top with the same reads and the same Rewind_Chain(1) per failure. The '
               'only difference: when STARTUP_REWIND_NOPROGRESS_MAX (3) rewinds in a row leave the topo height unchanged '
               '(Rewind_Chain is a no-op at the prune floor and at a height-1 top) it returns an error and the start fails '
               'instead of spinning forever. It runs once at start, before any block or tx is accepted; it reads no block '
               'or tx property and decides no validity (TestR36StartupRewindProgresses: 4 progressing rewinds end on the '
               'same top as before; TestR36StartupCleanStoreNoRewind: a clean store starts unchanged)',
        'identity': ['blockchain:TestR36StartupRewindNoProgressAtHeightOne', 'blockchain:TestR36StartupRewindNoProgressAtPruneFloor',
                     'blockchain:TestR36StartupRewindProgresses', 'blockchain:TestR36StartupCleanStoreNoRewind'],
    },
    # ---- r36 (B382, user decision D-58 2026-11-28): guarded NON-CONSENSUS pool/template changes
    'mempool-atomic-height': {
        'files': ['blockchain/mempool/mempool.go'],
        'lines': ['atomic.StoreUint64(&pool.height, height)', 'if v.Height <= atomic.LoadUint64(&pool.height) {'],
        'minus': ['pool.height = height', 'if v.Height <= pool.height {'],
        'why': 'HouseKeeping (chain cron goroutine) wrote pool.height while sort_list read it unlocked (BC-10, a -race data '
               'race); the same value is now stored and loaded atomically, the comparison is unchanged. pool.height is read '
               'only by sort_list, which feeds the block TEMPLATE and RPC listings, never a validity check (GREP_ABSENT: no '
               'plain read or write of pool.height is left in the package)',
        'grep_absent': {r'[^&]pool\.height\b': ['blockchain/mempool/']},
        'identity': ['blockchain/mempool:TestR35HouseKeepingHeightRace'],
    },
    # r36 (B382 open part a, user decision D-60 2026-11-28)
    'mempool-delete-locked': {
        'files': ['blockchain/mempool/mempool.go'],
        'lines': ['pool.Lock()', 'defer pool.Unlock()'],
        'minus': [],
        'why': 'Mempool_Delete_TX takes the pool mutex (its lock was commented out): the same tx and nonce removal and the '
               'same pool.modified write, now ordered with Mempool_Add_TX / Monitor / HasChanged, which already lock. It '
               'removes a -race data race on pool.modified and the add/delete interleaving that could leave a pooled tx '
               'without its nonces. No caller holds the pool lock (HouseKeeping, Mempool_flush, cmd/derod, glue/txpolicy; '
               'TestR36DeleteTXNoSelfDeadlock), so it cannot deadlock. The pool feeds the block TEMPLATE and RPC only; no '
               'block or tx validity check reads it',
        'identity': ['blockchain/mempool:TestR36DeleteTXSemantics', 'blockchain/mempool:TestR36DeleteTXLockedUnderRace',
                     'blockchain/mempool:TestR36DeleteTXNoSelfDeadlock'],
    },
    'template-registration-cap': {
        'files': ['blockchain/miner_block.go'],
        'lines': ['if len(tx_hash_list_included) >= TEMPLATE_MAX_REGISTRATIONS {', 'break', '}',
                  'sizeoftxs += uint64(len(tx.Serialize()))', 'const TEMPLATE_MAX_REGISTRATIONS = 100'],
        'minus': [],
        'why': 'Create_new_miner_block (the block TEMPLATE this node offers its miners) takes at most 100 pending '
               'registrations, as its comment always said, and counts their bytes toward the template size limit. It '
               'builds a candidate block only: block and miniblock acceptance (Add_Complete_Block, Accept_new_block) never '
               'call it, and a block carrying more than 100 registrations is still accepted '
               '(TestR35TemplateRegistrationsCapped adds 150 and checks every key is registered). REACH: only the template '
               'path and cmd/ reach it',
        'reach': 'Create_new_miner_block',
        'identity': ['blockchain:TestR35TemplateRegistrationsCapped', 'blockchain:TestR36TemplateRegistrationSizeCounted'],
    },
}


def READ(f):
    """The new version of a file. A KAT replaces this to feed the guard a mutated tree."""
    return (ROOT / f).read_text() if (ROOT / f).exists() else ''


def git(*a):
    return subprocess.run(['git', *a], cwd=ROOT, capture_output=True, text=True, timeout=300).stdout


def strip(src):
    src = re.sub(r'/\*.*?\*/', ' ', src, flags=re.S)
    out = []
    for l in src.splitlines():
        l = re.sub(r'(^|[^:"])//.*$', r'\1', l)          # line comments (not inside "http://")
        s = l.strip()
        if not s:
            continue
        if re.match(r'^(c\.|connection\.)?\w*logger(\.V\(\d+\))?\.(Info|Error)\(.*\)$', s) and \
                not re.search(r'(?<![=!<>:])=(?!=)|\+\+|--', re.sub(r'"(?:[^"\\]|\\.)*"', '""', s)):
            continue                                     # a logging statement that assigns nothing: no state
        out.append(re.sub(r'\s+', ' ', s))
    return out


def callers(name):
    """(file, line, enclosing function) of every non-comment call of .name( outside vendor/ and the harness."""
    out = []
    r = subprocess.run(['grep', '-rn', '--include=*.go', rf'\.{name}(', '.'], cwd=ROOT, capture_output=True, text=True, timeout=300)
    for hit in r.stdout.splitlines():
        f, ln, text = hit.split(':', 2)
        f = f.lstrip('./')
        if f.startswith(('vendor/', 'harness/')) or f.endswith('_test.go') or text.strip().startswith('//') \
                or re.search(rf'func \([^)]*\) {name}\(', text):
            continue
        src = READ(f).splitlines()
        enc = next((m.group(1) for l in reversed(src[:int(ln)]) for m in [re.match(r'^func (?:\([^)]*\) )?(\w+)\(', l)] if m), '?')
        out.append((f, int(ln), enc))
    return out


def enclosing(f, ln):
    # the hooks grep the real tree, so the enclosing function is read from the same real file (not READ, which a KAT
    # may stub with only the files it changes)
    src = (ROOT / f).read_text().splitlines() if (ROOT / f).exists() else []
    return next((m.group(1) for l in reversed(src[:int(ln)]) for m in [re.match(r'^func (?:\([^)]*\) )?(\w+)\(', l)] if m), '?')


def _grep_src(rx):
    """non-test, non-vendor, non-harness, non-comment .go lines matching the extended regex rx: (file, line, text)"""
    r = subprocess.run(['grep', '-rnE', '--include=*.go', rx, '.'], cwd=ROOT, capture_output=True, text=True, timeout=300)
    out = []
    for hit in r.stdout.splitlines():
        f, ln, txt = hit.split(':', 2)
        f = f[2:] if f.startswith('./') else f
        if f.startswith(('vendor/', 'harness/')) or f.endswith('_test.go') or txt.strip().startswith('//'):
            continue
        out.append((f, int(ln), txt))
    return out


def no_consensus_callers_ok(names):
    seen, bad = [], []
    for n in names:
        for f, ln, enc in callers(n):
            seen.append(f'{f}:{ln} in {enc}')
            if f.startswith(CONSENSUS):
                bad.append(f'{f}:{ln} in {enc}')
    return not bad, seen, bad


def writers_ok(spec):
    seen, bad = [], []
    for rx, allowed in spec.items():
        for f, ln, _ in _grep_src(rx):
            enc = enclosing(f, ln)
            seen.append(f'{f}:{ln} in {enc}')
            if f'{f}:{enc}' not in allowed and f not in allowed:
                bad.append(f'{f}:{ln} in {enc}')
    return not bad, seen, bad


def grep_absent_ok(spec):
    bad = []
    for rx, prefixes in spec.items():
        bad += [f'{f}:{ln}' for f, ln, _ in _grep_src(rx) if f.startswith(tuple(prefixes))]
    return not bad, bad


def norm_sha(text):
    import hashlib
    return hashlib.sha256('\n'.join(strip(text)).encode()).hexdigest()


def identity_missing(tests):
    """the pkg:TestName proofs that no _test.go file of pkg defines"""
    miss = []
    for t in tests:
        pkg, name = t.split(':', 1)
        found = any(re.search(rf'^func {re.escape(name)}\(', p.read_text(), flags=re.M)
                    for p in (ROOT / pkg).glob('*_test.go')) if (ROOT / pkg).is_dir() else False
        if not found:
            miss.append(t)
    return miss


def prove(tests):
    """run the identity tests (nice -n 15, one go test per package); returns {pkg: (ok, tail)}"""
    by = {}
    for t in tests:
        pkg, name = t.split(':', 1)
        by.setdefault(pkg, set()).add(name)
    out = {}
    for pkg, names in sorted(by.items()):
        r = subprocess.run(['nice', '-n', '15', 'go', 'test', f'./{pkg}', '-run', '^(' + '|'.join(sorted(names)) + ')$',
                            '-count=1', '-timeout', '900s'], cwd=ROOT, capture_output=True, text=True, timeout=1800)
        out[pkg] = (r.returncode == 0, (r.stdout + r.stderr).strip().splitlines()[-1:] or [''])
    return out


def check_hooks(name, spec, f, entry, report):
    """the r34 proof hooks of one used ALLOWED entry; violations go to report"""
    if spec.get('no_consensus_callers'):
        ok, seen, bad = no_consensus_callers_ok(spec['no_consensus_callers'])
        entry.setdefault('no_consensus_callers', {})[name] = seen
        if not ok:
            report['violations'].append({'file': f, 'what': f'{name}: called from a consensus package', 'where': bad})
    if spec.get('writers'):
        ok, seen, bad = writers_ok(spec['writers'])
        entry.setdefault('writers', {})[name] = seen
        if not ok:
            report['violations'].append({'file': f, 'what': f'{name}: written outside the allowed functions', 'where': bad})
    if spec.get('grep_absent'):
        ok, bad = grep_absent_ok(spec['grep_absent'])
        if not ok:
            report['violations'].append({'file': f, 'what': f'{name}: a forbidden pattern is present', 'where': bad})
    if spec.get('identity'):
        miss = identity_missing(spec['identity'])
        entry.setdefault('identity', {})[name] = spec['identity']
        report.setdefault('identity_tests', set()).update(spec['identity'])
        if miss:
            report['violations'].append({'file': f, 'what': f'{name}: identity proof test missing', 'where': miss})


def allowed_use(path, text):
    """a helper identifier used on this line: is the line part of an ALLOWED construct scoped to path?"""
    t = strip(text)
    if not t:
        return True
    for name, spec in ALLOWED.items():
        if spec.get('files') and path not in spec['files']:
            continue
        if t[0] in [re.sub(r'\s+', ' ', x) for x in spec['lines']]:
            return True
    return False


def reach_ok(name, seen=None):
    """True when no consensus-package function outside this call chain can reach `name`. A caller in cmd/ is an
    application entry point; a caller inside a consensus package must itself pass the same test."""
    seen = seen or set()
    if name in seen:
        return True, []
    seen.add(name)
    bad, chain = [], []
    for f, ln, enc in callers(name):
        chain.append(f'{f}:{ln} in {enc}')
        if f.startswith('cmd/'):
            continue
        if f.startswith(CONSENSUS):
            ok, sub_chain = reach_ok(enc, seen)
            chain += sub_chain
            if not ok:
                bad.append(f'{f}:{ln} in {enc}')
        else:
            bad.append(f'{f}:{ln} in {enc} (outside cmd/ and not checked)')
    return not bad, chain + [f'UNSAFE {b}' for b in bad]


def assigned_ok(name, prefix):
    """Every non-test assignment `X.name =` / `name =` (outside its declaration) is under prefix."""
    r = subprocess.run(['grep', '-rnE', '--include=*.go', rf'(\.|\b){name}\s*=[^=]', '.'], cwd=ROOT, capture_output=True, text=True, timeout=300)
    bad, seen = [], []
    for hit in r.stdout.splitlines():
        f, ln, txt = hit.split(':', 2)
        f = f.lstrip('./')
        if f.startswith(('vendor/', 'harness/')) or f.endswith('_test.go') or txt.strip().startswith(('//', 'var ')):
            continue
        seen.append(f'{f}:{ln}')
        if not f.startswith(prefix):
            bad.append(f'{f}:{ln}')
    return not bad, seen, bad


def feeder_check(f, st, report):
    """r36 B420: a changed VALUE_FEEDERS file must be its reviewed text (deleted or edited: a violation)."""
    spec = VALUE_FEEDERS[f]
    got = norm_sha(READ(f))[:32] if st != 'D' else ''
    ok = got == spec['sha']
    if not ok:
        report['violations'].append({'file': f, 'what': f"value feeder changed since review ({spec['review']}; feeds "
                                     f"{spec['feeds']}): review it, then pin {got or 'deleted'}"})
    return {'file': f, 'status': st, 'sha': got, 'verdict': 'reviewed value feeder' if ok else 'VALUE FEEDER CHANGED'}


def feeder_writes_check(report):
    """r36 B420: every non-test write of a FEEDER_WRITES pattern outside the CONSENSUS prefixes is in its listed file."""
    for rx, allowed in FEEDER_WRITES.items():
        bad = [f'{f}:{ln}' for f, ln, _ in _grep_src(rx) if not f.startswith(CONSENSUS) and f not in allowed]
        if bad:
            report['violations'].append({'file': ','.join(allowed), 'what': f'value write {rx} outside the reviewed feeder file(s)', 'where': bad})


def residue(old, new):
    import difflib
    d = [l for l in difflib.unified_diff(strip(old), strip(new), lineterm='', n=0)
         if l[:1] in '+-' and not l.startswith(('+++', '---'))]
    return d


def evaluate(base='bf274e5'):
    a = argparse.Namespace(base=base)
    # every build input, not only *.go: assembly/C/syso in a consensus package and ANY vendor/ file (including
    # vendor/modules.txt) or go.work can change what the compiler links into the consensus code
    changed = [l.split('\t') for l in git('diff', '--no-renames', '--name-status', a.base, '--', *BUILD_INPUTS).splitlines()]
    changed += [['A', f] for f in git('ls-files', '--others', '--exclude-standard', '--', *BUILD_INPUTS).splitlines()]
    # --no-renames: a rename/delete must surface as D old + A new, else a deleted consensus file pairs with an
    # unrelated added file (R059 blockchain/tx_fees.go -> cmd/...) and only the non-consensus path is judged
    changed = [[c[0], c[-1]] for c in changed if len(c) >= 2]
    report = {'base': a.base, 'files': [], 'violations': [], 'allowed_used': [], 'value_feeders': []}
    feeder_writes_check(report)                         # r36 B420: the value writes stay in the reviewed files
    allowed_lines = {name: [re.sub(r'\s+', ' ', x) for x in spec['lines']] for name, spec in ALLOWED.items()}
    allowed_minus = {name: [re.sub(r'\s+', ' ', x) for x in spec.get('minus', [])] for name, spec in ALLOWED.items()}
    for st, f in changed:
        if f in DEP_FILES or (f.startswith('vendor/') and not f.endswith('_test.go')):
            # a dependency change can alter anything, including graviton's tree hashing; never allowed silently
            report['violations'].append({'file': f, 'what': 'dependency changed (vendor/ or go.mod/go.sum)'})
            report['files'].append({'file': f, 'status': st, 'verdict': 'DEPENDENCY CHANGED'})
            continue
        if f in VALUE_FEEDERS:                          # r36 B420: in scope by file, judged by its reviewed pin
            report['value_feeders'].append(feeder_check(f, st, report))
            continue
        if not f.startswith(CONSENSUS) or f.endswith('_test.go'):
            continue
        if not f.endswith('.go'):
            # the normaliser understands Go only; an assembly/C change is state-affecting until reviewed by hand
            report['violations'].append({'file': f, 'what': 'non-Go build input changed in a consensus package'})
            report['files'].append({'file': f, 'status': st, 'verdict': 'NON-GO BUILD INPUT CHANGED'})
            continue
        new = READ(f)
        old = git('show', f'{a.base}:{f}') if st != 'A' else ''
        entry = {'file': f, 'status': st}
        if f == 'config/version.go':
            ov = re.search(r'MustParse\("([^"+]+)', old)
            nv = re.search(r'MustParse\("([^"+]+)', new)
            ok = bool(ov and nv and ov.group(1) == nv.group(1))
            entry['verdict'] = 'build-metadata only' if ok else 'VERSION CORE CHANGED'
            if not ok:
                report['violations'].append({'file': f, 'what': 'version core changed'})
            report['files'].append(entry)
            continue
        if st == 'A':
            # a new helper file: every identifier it declares must be used only inside an ALLOWED construct
            decls = re.findall(r'^(?:func|var|const)\s+([A-Za-z_]\w*)', new, flags=re.M)
            uses = []
            for d in decls:
                for g in git('grep', '-n', rf'\b{d}\b', '--', '*.go').splitlines() + \
                         subprocess.run(['grep', '-rn', rf'\b{d}\b', '--include=*.go', '.'], cwd=ROOT,
                                        capture_output=True, text=True, timeout=300).stdout.splitlines():
                    p = g.split(':', 1)[0].lstrip('./')
                    if p in (f,) or p.endswith('_test.go') or p.startswith('vendor/'):
                        continue
                    uses.append(g)
            bad = []
            for u in dict.fromkeys(uses):
                p, _, rest = u.split(':', 2) if u.count(':') >= 2 else (u, '', '')
                p = p[2:] if p.startswith('./') else p
                if not allowed_use(p, rest):
                    bad.append(u)
            for name, spec in ALLOWED.items():          # a pinned helper file must be the reviewed text
                if f in (spec.get('pinned') or {}):
                    want, got = spec['pinned'][f], norm_sha(new)
                    entry['pinned'] = {'entry': name, 'sha256': got}
                    if want != got:
                        report['violations'].append({'file': f, 'what': f'{name}: pinned text changed (review, then pin {got})'})
                    for nm, prefix in (spec.get('assigned') or {}).items():
                        ok, seen, badw = assigned_ok(nm, prefix)
                        entry.setdefault('assigned', {})[nm] = seen
                        if not ok:
                            report['violations'].append({'file': f, 'what': f"{name}: {nm} assigned outside {prefix}", 'where': badw})
                    report['allowed_used'].append(name)
            entry['verdict'] = 'helper used only inside an allowed construct' if not bad else 'HELPER USED ELSEWHERE'
            entry['uses'] = sorted(set(uses))
            if bad:
                report['violations'].append({'file': f, 'what': 'helper referenced outside an allowed construct', 'where': bad})
            report['files'].append(entry)
            continue
        r = residue(old, new)
        plus = [l[1:] for l in r if l.startswith('+')]
        minus = [l[1:] for l in r if l.startswith('-')]
        used = []
        for name, lines in allowed_lines.items():
            spec = ALLOWED[name]
            if spec.get('files') and f not in spec['files']:
                continue                                 # a scoped construct applies only to its own file(s)
            need_minus = allowed_minus[name]
            if (plus[:len(lines)] == lines or all(x in plus for x in lines)) and all(x in minus for x in need_minus):
                for nm, prefix in (spec.get('assigned') or {}).items():
                    ok, seen, bad = assigned_ok(nm, prefix)
                    entry.setdefault('assigned', {})[nm] = seen
                    if not ok:
                        report['violations'].append({'file': f, 'what': f"{name}: {nm} assigned outside {prefix}", 'where': bad})
                if spec.get('reach'):
                    ok, chain = reach_ok(spec['reach'])
                    entry.setdefault('reach', {})[spec['reach']] = chain
                    if not ok:
                        report['violations'].append({'file': f, 'what': f"{name}: {spec['reach']} is reachable from consensus code", 'chain': chain})
                        continue
                check_hooks(name, spec, f, entry, report)
                for x in lines:
                    if x in plus:
                        plus.remove(x)
                for x in need_minus:
                    minus.remove(x)
                for x in spec.get('moved') or []:    # unchanged lines difflib re-emitted inside the hunk
                    while x in plus and x in minus:
                        plus.remove(x)
                        minus.remove(x)
                used.append(name)
        entry['residue_plus'], entry['residue_minus'], entry['allowed'] = plus, minus, used
        entry['verdict'] = 'logging-only' + (f' + {", ".join(used)}' if used else '') if not plus and not minus else 'STATE-AFFECTING DIFF'
        if plus or minus:
            report['violations'].append({'file': f, 'what': 'non-logging change', 'plus': plus, 'minus': minus})
        report['allowed_used'] += used
        report['files'].append(entry)
    report['identity_tests'] = sorted(report.get('identity_tests', set()))
    report['ok'] = not report['violations']
    report['allowed'] = {k: v['why'] for k, v in ALLOWED.items() if k in report['allowed_used']}
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='bf274e5')
    ap.add_argument('--json')
    ap.add_argument('--prove', action='store_true', help='also run the identity tests of the constructs used')
    a = ap.parse_args()
    report = evaluate(a.base)
    if a.prove and report['identity_tests']:
        report['proved'] = {k: list(v) for k, v in prove(report['identity_tests']).items()}
        for pkg, (ok, tail) in report['proved'].items():
            print(f"  identity {'ok  ' if ok else 'FAIL'} {pkg}: {tail[0] if tail else ''}")
            if not ok:
                report['violations'].append({'file': pkg, 'what': 'identity proof failed'})
        report['ok'] = not report['violations']
    out = json.dumps(report, indent=1)
    if a.json:
        Path(a.json).write_text(out)
    for e in report['files'] + report['value_feeders']:
        print(f"  {e['verdict']:52s} {e['file']}")
    print('consensus guard:', 'PASS' if report['ok'] else 'FAIL', f"({len(report['files'])} consensus-package file(s) changed vs {a.base})")
    for v in report['violations']:
        print('  VIOLATION', v)
    return 0 if report['ok'] else 5


if __name__ == '__main__':
    sys.exit(main())
