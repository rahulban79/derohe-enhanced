# DVM builtins charge flat gas for input-sized work; MIN / MAX type-check one argument (defensive disclosure note, R36, CL-DVM-GAS)

Status: documented and pinned; the DVM is unchanged (dvm/ is consensus, rule D-21). Node-local: the GetGasEstimate
bounds below. Source: rft B10, B287, B292, B306 (R27 census, R31 dimension 5). Class-only.

## Class

1. **Flat gas for work that grows with the input (CWE-400).** The function table (`dvm/dvm_functions.go:78-93`)
   charges a fixed compute cost per call, whatever the string length: `sha256`, `sha3256`, `keccak256` 25,000;
   `hex`, `hexdecode` 10,000; `substr` 20,000; `send_dero_to_address` 70,000. Their work is linear in the input.
   Measured offline (R27, gas accounting only): under the 10,000,000 compute limit one SC invocation can hash 203
   times a 1,048,575-byte string built inside the contract (212,860,725 bytes); HEX can make an in-contract string
   larger than that, so this is not an upper bound (see `gametheory/research/r36/dvm-hex-disclosure.md`).
   Pinned: `TestR27BuiltinGasTablePinned` (`./dvm`).
2. **MIN / MAX check the first argument's type twice and never the second's** (`dvm/dvm_functions.go:595-597`,
   `:613-615`). A non-uint64 second argument panics at the comparison. `RunSmartContract` recovers it
   (`dvm/dvm.go:372`), so the result is an SC error either way, with no node crash and nothing stored.
   Pinned: `TestR31MinMaxSecondArgPinned` (`./dvm`).

## Impact

Item 1 makes block execution time grow with work the fee does not price: a validating node spends seconds of CPU on
one call within the limits (about 1.4 s per invocation at 220 MB/s, R23 estimate). It is a pricing class, not a
correctness one. Item 2 is a correctness defect with a safe outcome (recovered error).

## Mitigation in this tree (non-consensus)

- GetGasEstimate runs the simulation under a wall-clock deadline (`DERO_ESTIMATE_DEADLINE_MS`, default 5 s, clamped
  100 ms .. 60 s), a runaway cap (4 abandoned simulations, then refusal) and a replay budget
  (`cmd/derod/rpc/r34_estimate_guard.go`; `TestR34EstimateReplayBudget`, `TestR34GasEstimateDVMS1Refused`).
- No mempool screen prices hashing work: a static screen cannot know a run-time string length. Stated residual.
- Item 2 needs no node-local measure (recovered).

## Consensus fix needed (fork rule, not done here)

- Charge compute gas per input byte (or per output byte for HEX) for every builtin whose work is linear in its input;
  keep the per-call base cost.
- In `dvm_min` / `dvm_max`, check the second argument's type (the evident intent of the duplicated check).

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
