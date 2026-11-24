<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 dvm-perf: a deep performance analysis of the DVM, with prototypes

Branch `r34-dvm-perf` in the clone `scratchpad/r34/clones/dvm-perf`. Commit **3ea553a3** (author the project author). The repository `~/derohe-Release151` was not modified.
Machine: Apple M1 Ultra, go1.26.6 darwin/arm64 (`go version`). Every heavy command ran under `nice -n 15`. No derod, RPC, P2P or wallet access was used. This work is offline unit benchmarks only.

## 1. How the chain reaches the DVM (call graph, evidence)

- An install calls `blockchain/transaction_execute.go:336` `dvm.ParseSmartContract(sc_code)`, then `:357` `dvm.ReadSC` (which parses **again**), then `:359` `dvm.Execute_sc_function`.
- A call (`SC_CALL`) goes `:393` `dvm.ReadSC`, then `:395` `Execute_sc_function`. `ReadSC` (`dvm/sc.go:299-322`) loads the code variable and calls `ParseSmartContract` **on every call**.
- Gas is not consensus state. `gascompute`/`gasstorage` are only logged (`transaction_execute.go:273-276, 288, 297`). Consensus depends on `err == nil`, the data-tree writes (`Tree_Wrapper.Entries`) and `Transfere` (`sc.go:281-291`, `transaction_execute.go:404-425`). Gas still has to stay identical: a gas-limit panic decides `err`, and `DERO.GetGasEstimate` returns gas to clients.
- Error text is not consensus either. It goes to logs only, and it can never be exactly reproduced: panic messages print `%+v` of `ast` nodes, which contain pointers (`dvm.go` evalBinaryExpr type-mismatch panic), and `RunSmartContract` appends `debug.Stack()` (`dvm.go:349`).
- Per executed line, `interpret_SmartContract` (`dvm.go:512-590`) runs the `strings.EqualFold` dispatch. Then every LET/IF/RETURN/call line does `strings.Join` + `replacer.Replace` + **`go/parser.ParseExpr`** (`dvm.go:565, 684, 774, 816`) followed by a tree-walking `eval`. Each binary op did four `fmt.Sprintf("%T")` calls (`dvm.go:1002-1028`).

## 2. Benchmarks (dvm/r34_bench_test.go)

| Benchmark | What it measures |
|---|---|
| `R34Parse/<contract>` | `ParseSmartContract` of each of the 6 `gametheory/contracts/*.bas` |
| `R34ReadSC` | load + parse (gt_pool) |
| `R34PoolProveBlock/{exec,full,full_cold}` | gt_pool `ProveBlock` of a real mainnet block (`testdata/r33_mainnet_blocks.json` block 0, tagged 6 alice / 3 bob, anchored). `exec` = pre-parsed contract; `full` = `ReadSC` + exec (the node path); `full_cold` = R34 caches emptied before every call |
| `R34AuditSettle32/agree={false,true}/{exec,full,full_cold}` | gt_audit `Settle`, n = 32 entrants, all revealed |
| `R34Micro/{arith100,strhex40,store40}` | synthetic loops: arithmetic, HEX/SUBSTR/HEXDECODE/ITOA, STORE/LOAD |
| `R34Storage/*`, `R34Gas`, `R34ParseExpr/*` | `TX_Storage.Store/Load`, `DataKey` marshal, `ConsumeGas`, the bare parser |

Each execution iteration runs on a fresh `Tree_Wrapper` over the same committed snapshot, so nothing is ever committed. `r34Check` asserts that the measured call succeeds and reports its gas (ProveBlock 6,312,400 compute / 1,645 storage; Settle n = 32: 2,210,200 / 208 when the entrants disagree, 3,111,800 / 243 when they agree; from `TestR34DiffPoolProveBlock` and `TestR34DiffAuditSettle -v`).

### 2.1 Baseline CPU profile (pre-R34 code)

Command: `go test ./dvm -run '^$' -bench 'R34(PoolProveBlock|AuditSettle32)' -benchtime=3s -cpuprofile prof/base_cpu.out`, then `go tool pprof -top -cum -focus=dvm.r34Exec`. Total time under `r34Exec` = **10.94 s**:

| Hot spot | cum | share of r34Exec |
|---|---|---|
| `go/parser.ParseExpr` (LET 1.47 s, IF 1.39 s, call lines 0.71 s, RETURN 0.08 s) | 3.65 s | **33 %** |
| `ParseSmartContract` via `ReadSC` (`full` variants only) | 2.59 s | 24 % |
|   of which `text/scanner.Position.String` (built per token, `dvm.go:103`) | 1.53 s | 59 % of parse |
| `fmt.Sprintf` called from `evalBinaryExpr` (`%T` tests) | 1.35 s | 12 % |
| `runtime.mallocgc` (allocation, mostly from the three items above) | 3.30 s | 30 % |
| `Handle_Internal_Function` (all builtins incl. STORE/LOAD/hash) | 1.95 s | 18 % |

The whole process also spent 30 % in `runtime.kevent` + 10 % in `madvise`, which is GC start/stop driven by the allocation rate. Storage (`Store` 123 ns, `Load` hit 75 ns, disk 35 ns), `DataKey` marshal (36 ns) and `ConsumeGas` (2.2 ns) are negligible next to a ~1-2 µs ParseExpr per line.

## 3. Optimisations, their consensus classification, and the measured effect

All five are implemented in the clone behind `r34Legacy` (a test-only switch; `DVM_R34_LEGACY=1` selects the pre-R34 code everywhere).

### DVM-P1: build the parse position lazily (NON-CONSENSUS, implemented)
`ParseSmartContract` built `s.Position.String()` (a `fmt.Sprintf`) for every token but read it only on an error return. It is now built only on that return, from the same `s.Position`. No `Scan` happens between the old build site and the return; the `goto process_token` re-entry does not rescan. So `pos` is byte-identical. The returned `SmartContract` does not depend on `pos` at all. Evidence: `TestR34DiffParse` compares `(SC, pos, err)` on both paths over 337 sources, 215 of them rejected at varied positions (truncations and line drops of every contract and fuzz seed). Mutating the new code to `pos = ""` makes it FAIL.
**Measured: Parse ×2.52-2.73** (gt_pool 466,142 → 175,426 ns/op; allocs 7,701 → 1,828).

### DVM-P2: cache parsed contracts by source in ReadSC (NON-CONSENSUS, implemented)
`ParseSmartContract` is a pure function of the source string. A successful parse is cached under the exact source. Nothing writes to a parsed `SmartContract` after parsing: the only writers are `dvm.go:249` and `:262-273` inside `parse_function_line` (`grep -rn '\.Functions\['` shows read-only use at `sc.go:172`, `dvm.go:288/912`, `simulator.go:109`, `transaction_execute.go:342`). `UPDATE_SC_CODE` changes the stored source, so the key changes too. Failed parses are not cached. The cache is bounded (128 entries, 4 MiB of source; a tx is at most 300 KiB, `config/config.go:56`), dropped wholesale when full, and mutex-guarded. `TestR34CacheConcurrent` passes under `-race`.
**Measured: ReadSC 465,412 → 2,522 ns/op (×184)**; this is the dominant part of the `full` speed-ups below.

### DVM-P3: cache go/parser.ParseExpr by its input string (NON-CONSENSUS, implemented)
The key is the exact string passed to the parser at each of the four sites. ParseExpr uses a fresh `token.FileSet` per call, so the same string yields the same tree. `eval` and every builtin only read `ast` nodes (`dvm.go:851-1108`; every `dvm_*` in `dvm_functions.go` reads `expr.Args[i]`). Gas, `Monitor_lines_interpreted` and `Monitor_ops` are charged by the interpreter, not the parser, so the same `ConsumeGas` calls happen in the same order. Errors are not cached. The cache is bounded (8,192 entries, 8 MiB of keys, at most 4 KiB per key) and mutex-guarded.

### DVM-P4: type tests by type switch instead of `fmt.Sprintf("%T")` (NON-CONSENSUS, implemented)
`eval` returns only `uint64`, `string` or `nil` (`nil` comes from a call to a function with no return type). For these three, `r34TypeClass` gives exactly the same equalities as the `%T` strings `"uint64"`, `"string"`, `"<nil>"`. Any other dynamic type falls back to the `%T` comparison. `strconv.FormatUint(x,10)` produces the same text as `Sprintf("%d", x)`. The panic text is unchanged. The random-program differential includes the nil leaf `h()`. Mutating nil to the uint64 class FAILS; mutating the formatter to base 16 FAILS.

### DVM-P5: one Locals lookup per identifier (NON-CONSENSUS, implemented)
This replaces three map lookups and has the same panics. Mutating the returned value (`^1`) FAILS.

### Measured A/B (count = 5, medians; `prof/summary_table.md`, raw `prof/{base,legacy,r34}_bench.txt`)

| Benchmark | base (pre-R34 code) ns/op | R34 ns/op | speed-up | allocs base → R34 |
|---|---|---|---|---|
| PoolProveBlock/full (node path, warm) | 1,408,028 | 335,320 | **×4.20** | 22,271 → 4,411 |
| PoolProveBlock/full_cold (caches empty every call) | 1,408,028 | 646,039 | **×2.18** | 22,271 → 7,701 |
| PoolProveBlock/exec | 908,380 | 327,715 | ×2.77 | 14,567 → 4,408 |
| AuditSettle32 disagree/full | 767,782 | 104,659 | **×7.34** | 12,554 → 1,533 |
| AuditSettle32 disagree/full_cold | 767,782 | 311,653 | ×2.46 | → 3,806 |
| AuditSettle32 agree/full | 907,576 | 144,091 | **×6.30** | 14,866 → 2,059 |
| AuditSettle32 agree/full_cold | 907,576 | 357,607 | ×2.54 | → 4,427 |
| Micro/arith100 | 541,581 | 80,599 | ×6.72 | |
| Micro/strhex40 | 207,903 | 56,770 | ×3.66 | |
| Micro/store40 | 219,584 | 77,913 | ×2.82 | |
| Parse/gt_pool.bas | 466,142 | 175,426 | ×2.66 | 7,701 → 1,828 |

- "base" is the pre-R34 binary. "legacy" (the R34 binary with `DVM_R34_LEGACY=1`) is within ±3 % of base on every row, so the switch costs nothing.
- The "full_cold" baseline is the same pre-R34 "full" number, because the pre-R34 code had no caches.
- Package test time: `go test ./dvm` takes **13.35 s on the legacy paths and 4.49 s on the R34 paths** (`prof/suite_*.txt`).

### Remaining hot spots after R34 (`prof/r34_cpu.out`; r34Exec = 5.93 s)
- `Handle_Internal_Function`: 1.93 s, of which STORE 0.50, LOAD 0.38, EXISTS 0.28, SEND 0.21, `strings.ToLower` 0.20.
- `strings.Join` + `replacer.Replace` (building the cache key): 1.19 s, about 20 %.
- `ParseSmartContract`: 0.83 s, cold variants only.
- `mallocgc`: 1.47 s.

## 4. Differential proof (dvm/r34_diff_test.go)

`r34Both` runs each case on the legacy paths with the caches emptied, then on the R34 paths cold, then warm. It compares compute gas, storage gas, success, the error text (cut before the stack trace; it is skipped only when the text holds a pointer), every data-tree write (key and value bytes, sorted) and every external transfer.

| Test | Result |
|---|---|
| `TestR34DiffParse` | 337 sources, 215 rejected: identical `(SC, pos, err)`; the cached parse equals a fresh one, cold and warm |
| `TestR34DiffPoolProveBlock` | real-block ProveBlock plus 4 refused variants (flipped byte, wrong ntx, future height, truncated hex): identical |
| `TestR34DiffAuditSettle` | n = 1/5/32 × agree/disagree: identical |
| `TestR34DiffMicro` | 6 cases, including the 2000-line-limit panic and a HEXDECODE of non-hex: identical |
| `TestR34DiffRandomExpressions` | 1,500 seeded random programs (typed and untyped; nil, string, uint64 mixes; every operator): 1,004 succeed, 496 revert, 1,493 with comparable error text; all identical |
| `TestR34CacheConcurrent` | 16 goroutines with resets; passes `-race` (`go test ./dvm -run R34 -race`: ok) |

- **Whole package on both paths:** 130/130 PASS each way. All R23-R33 test logs (812 lines, 309 with gas figures) are **byte-identical** after normalising timings and `0x` pointers (`cmp` exit 0).
- **Mutation check of the harness:** 4 of 4 non-equivalent mutants were caught (formatter base, nil class, `pos`, identifier value). Two equivalent mutants survived, as expected: the unreachable `r34TOther` fallback, and `+0`.
- **Dependents:** `go build ./blockchain/ ./cmd/derod/ ./walletapi/` ok; `go test ./blockchain -run 'R28|R29|R31'` ok (19.0 s).

## 5. Findings made during the analysis

- **DVM-T1 (test bug, fixed in the clone):** `TestR33VerifyPoolRandom` was not reproducible. It picked from `range r.anch` / `range r.pr` (map order; `r33_verify_pool_test.go:525, 541`), so seed 33 gave 60, 44, 52 and 48 "blocks proven" on four runs, two per path. The candidate lists are now sorted, and 4 runs give 62 each.
- **DVM-C2 (CONSENSUS; disclosure only):** `interpret_LET` passes `strings.Join(line[2:]," ")` to the parser **without `replacer`** (`dvm.go:684`), while IF, RETURN and call lines apply it. The scanner splits `==` into `= =`, so any LET with a two-character operator (`== != <= >= && || << >>`) fails to parse. Observed: `LET r = ( "" = = "a" )` gives `expected '==', found '='`. Making it parse would change results, so it was not implemented. Contract authors should put comparisons in IF lines.
- **DVM-C3 (CONSENSUS; info):** the string + uint64 append (`dvm.go:1002-1003`) returns before the 1 MiB check on string `+` (`:1034`). Growth through it is bounded by `LIMIT_evals` = 11,000 (≤ 20 digits each), so this is informational.

## 6. Proposed next optimisations (not implemented)

| id | Change | Class | Expected (from the R34 profile) |
|---|---|---|---|
| DVM-P6 | Memoise the cache key per line: keep the joined+replaced string on the parsed `Function` (an unexported field, so it is not serialised), or key the ast cache on (source, function, line no.) | NON-CONSENSUS: same strings, same trees | Join + Replace = 1.19 s / 5.93 s, about 20 % of warm exec |
| DVM-P7 | Pre-lower builtin names once per call site, and resolve the `func_table` entry plus the semver range check once per Version | NON-CONSENSUS: same function chosen, same `ComputeCost` charged first | `ToLower` 0.20 s + semver 0.09 s, about 5 % |
| DVM-P8 | Store the line index with each line, so a fall-through does one slice index instead of the `LinesNumberIndex` + `Lines` map lookups (`dvm.go:478-509`); dispatch on a pre-classified first token instead of the `EqualFold` chain | NON-CONSENSUS: same line sequence, same `Monitor_lines_interpreted` increments | a few % |
| DVM-P9 | Avoid the `Sprintf("%d")` → `ParseUint` round trip for uint64 params (`sc.go:225-227`, `dvm.go:924`) | NON-CONSENSUS: decimal round trip is the identity | small |
| DVM-C1 | Re-price gas: a line is a flat 5000 and a binary op 800, regardless of the now very different CPU cost | **CONSENSUS**: proposal only (D-21) | n/a |

## 7. Files

- Clone commit `3ea553a3`: `dvm/r34_perf.go`, `dvm/dvm.go`, `dvm/sc.go`, `dvm/r34_bench_test.go`, `dvm/r34_diff_test.go`, `dvm/r33_verify_pool_test.go`.
- Profiles and raw output in `scratchpad/r34/prof/`: `base_cpu.out`, `r34_cpu.out`, `base_bench.txt`, `legacy_bench.txt`, `r34_bench.txt`, `r34_cold.txt`, `summary_table.md`, `suite_r34.txt`, `suite_legacy.txt`.

Reproduce: `cd clone && nice -n 15 go test ./dvm -run '^$' -bench R34 -benchmem -count=5`, then repeat with `DVM_R34_LEGACY=1`; `nice -n 15 go test ./dvm -run R34Diff -count=1 -v`.
