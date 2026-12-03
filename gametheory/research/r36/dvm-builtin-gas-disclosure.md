# DVM builtins charge flat gas for input-sized work; MIN / MAX type-check one argument (defensive disclosure note, R36, CL-DVM-GAS)

Status: documented and pinned; the DVM is unchanged (dvm/ is consensus, rule D-21). Node-local (R36): a mempool,
relay, template and GetGasEstimate screen for both items, plus the estimate bounds below. Source: rft B10, B287,
B292, B306 (R27 census, R31 dimension 5, R36 re-derivation). Class-only.

## Class

1. **Flat gas for work that grows with the input (CWE-400).** The function table (`dvm/dvm_functions.go:78-93`)
   charges a fixed compute cost per call, whatever the string length: `sha256`, `sha3256`, `keccak256` 25,000;
   `hex`, `hexdecode` 10,000; `substr` 20,000; `send_dero_to_address` 70,000. Their work is linear in the input.
   Measured offline (R27, gas accounting only): under the 10,000,000 compute limit one SC invocation can hash 203
   times a 1,048,575-byte string built inside the contract (212,860,725 bytes); HEX can make an in-contract string
   larger than that, so this is not an upper bound (see `gametheory/research/r36/dvm-hex-disclosure.md`).
   Re-derived in R36 (gas accounting only, small sizes executed): a HEX application costs the same gas on 16 bytes
   and on 16 KiB, so a string of 2^k bytes costs k loop steps; with the string built that way, 193 hash calls of a
   1 GiB string still fit in one invocation (about 207 GB hashed, about 970 times the R27 figure). Gas does not bound
   the class; node memory does. Pinned: `TestR27BuiltinGasTablePinned`, `TestR36HexDoublingHashBound` (`./dvm`).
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
- R36, item 1 (`glue/dvmscreen/r36_gas_screen.go`, class `hashwork`): an install or call is refused before it is
  pooled, relayed or put in a template, and GetGasEstimate refuses it, when a flat-gas linear builtin (SHA256,
  SHA3256, KECCAK256, HEX, HEXDECODE) runs on a line that can repeat with an argument derived from a String the
  contract grows itself (`LET s = s + ...`), or derived from an entrypoint String argument longer than 4,096 bytes (the
  size is read from the transaction). A SUBSTR with a literal length up to the bound limits the argument and is not
  flagged. Tests: `TestR36DvmscreenGasClasses`, `TestR36DvmscreenGasMempool`, `TestR36EstimateRefusesGasClasses`;
  no contract of this repository is flagged (`TestR36DvmscreenGasRepoCensus`). Metric
  `mempool_sc_hazard_refused_total{class="hashwork"}`.
- R36, item 2 (class `minmaxarg`): MIN / MAX whose second argument is statically a String (a literal, a String
  variable or parameter, or a String builtin) is refused the same way, which saves the fee of a call that can only
  fail. Metric `mempool_sc_hazard_refused_total{class="minmaxarg"}`.
- Not possible node-locally: a size reached only at run time (through the in-memory map, a non-entrypoint parameter,
  or a short argument grown later), and a second MIN / MAX argument whose type is known only at run time (LOAD,
  MAPGET). The mempool cannot simulate each call at entry (the work is the class itself, and the state differs at
  inclusion). Blocks mined elsewhere are executed as consensus requires.

## Consensus fix needed (fork rule, not done here)

- Charge compute gas per input byte (or per output byte for HEX) for every builtin whose work is linear in its input;
  keep the per-call base cost.
- In `dvm_min` / `dvm_max`, check the second argument's type (the evident intent of the duplicated check).

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
