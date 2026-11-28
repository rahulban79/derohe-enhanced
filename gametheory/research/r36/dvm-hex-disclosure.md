# DVM-HEX: output-amplifying builtins sit outside the string-size bound (defensive disclosure note, R36, CL-DVM-HEX)

Status: node-local mitigation implemented (non-consensus: mempool, relay, block templates and GetGasEstimate). The
DVM is unchanged (dvm/ is consensus, rule D-21), so the consensus fix needs a coordinated fork. Found by code trace
(rft B346, finding DVM35-01). This note gives the class, the impact, the mitigation and the fix. It carries no
proof-of-concept contract and no block-level trigger.

## Class

Uncontrolled resource consumption in the interpreter (CWE-400).

- The only bound on string size in the interpreter is the 1 MiB check of string concatenation:
  `dvm/dvm.go:1167` `if len(left_string)+len(right_string) >= 1024*1024 {` (the `token.ADD` case).
- `HEX` returns `hex.EncodeToString` of its argument with no length check (`dvm/dvm_functions.go:571`). Its output is
  twice the size of its input, and it is charged a flat 10,000 compute gas whatever the input size
  (`dvm/dvm_functions.go:87`).
- So a value produced by builtins is not bound by the rule that ADD enforces. Memory and time during one execution
  are not bounded by the string rule. The compute-gas limit counts builtin calls, not bytes.

## Impact

1. **Every validating node (consensus), NOT mitigated: needs a fork.** A transaction that reaches such growth inside
   block execution makes every node that executes the block allocate the grown value. This note gives no further
   detail; the class is enough for a reviewer to place the fix.
2. **This node's RPC (GetGasEstimate) and pool, mitigated** (below).

Measured state: the R35 `dvmcensus` clone census (tools/forensics/dvmcensus) reports hazards over the installed
contracts of a datadir clone; the repository contracts are clean (`TestR35DvmscreenClasses`). The growth itself was
measured only test-side, in a bounded child process under a heap watchdog (rft B346); nothing was executed against
any node.

## Mitigation in this tree (non-consensus, R35)

`glue/dvmscreen` (`HexChains`, `glue/dvmscreen/dvmscreen.go:593`) reads a contract the way the DVM parses it and flags
every `HEX()` whose argument derives from a `HEX()` result: directly, through a variable, a function's argument or
return value, or the in-memory map. A chain through STORE/LOAD is not flagged, because storage gas charges per byte.

- **Mempool, relay, templates:** `dvmscreen.Screen` (`glue/dvmscreen/dvmscreen.go:801`) runs in `glue/txcanon.Admit`,
  the one wrapper of every `Add_TX_To_Pool` call (RPC SendRawTransaction and p2p relay; `TestR23EveryMempoolEntryRunsTxcanon`).
  An SC install with a HEX chain, or a call to an installed contract whose entrypoint reaches one, is refused:
  `mempool_sc_hazard_refused_total{class="hexchain"}`. A refused tx is not pooled, not relayed by this node and not
  put in this node's block templates. Blocks never pass here: this node accepts exactly the blocks it accepted before.
- **GetGasEstimate:** `cmd/derod/rpc/r34_estimate_guard.go:157` (install) and `:171` (call) refuse a HEX chain with
  -32602 (`rpc_estimate_hexchain_refused_total`), before any simulation. The wall-clock deadline
  (`DERO_ESTIMATE_DEADLINE_MS`) and the runaway cap of the DVM-S1 guard stay behind it.

Tests: `TestR35DvmscreenClasses`, `TestR35DvmscreenMempoolPolicy`, `TestR35DvmscreenCostBound`,
`TestR35DvmscreenCallEntrypoint` (`./glue/dvmscreen`), `TestR35AdmitRunsDvmscreen` (`./glue/txcanon`),
`TestR35EstimateHexChainRefused` (`./cmd/derod/rpc`). All pass at this commit.

Residuals: a block mined elsewhere that carries such a tx still executes it; a call to a contract installed in the
same, not yet mined block, and a contract that rewrites itself at run time (`UPDATE_SC_CODE`), are not seen.

## Consensus fix needed (fork rule, not done here)

- Apply a size bound to the RESULT of every builtin whose output can grow with its input (HEX today; check every
  string builtin), not only to string ADD, and fail the call with an ordinary revert above it.
- Charge compute gas in proportion to the output size of such builtins (see the DVM builtin-gas note,
  `gametheory/research/r36/dvm-builtin-gas-disclosure.md`).
- A differential (legacy vs fixed) over the mainnet contract history must show identical results for every call below
  the bound.

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the
anchors, the mitigation and the fix only, the same rule as the DVM-S1 note (`gametheory/research/r34/dvm-s1-disclosure.md`).
