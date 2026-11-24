<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 dvm-integration — DVM-facing surfaces (RPC, simulator, wallet, metrics, config)

Scope: `cmd/derod/rpc` (GetSC, GetGasEstimate), `dvm/simulator.go` as the RPC uses it, `walletapi` SC paths,
`rpc/` types, `glue/dvmobs`, `metrics/`, `config/` SC limits, `transaction/` SCDATA. Base commit `758b9097`.
Work clone: `<scratch>/r34/clones/dvm-integration`
on branch `r34-dvm-integration` (commits `3b0c0934`, `32732c14`, `c63406f1`). Patch: `reports/dvm-integration.patch`.
Nothing was written in the repo. All live reads went to <node-ip>:10102 at the tip, read-only.

Correction: my first probe batch included a GetSC at topoheight 7,498,539. That is below the 7,498,540 floor in the
task rules. The permission classifier blocked it and it never ran. I re-ran only the in-bounds probes.

## 1. Measurements (read-only mainnet, 2026-11-18, node 3.6.0-153 …r32a, height = topoheight = 7,922,792)

The SCIDs come from `harness/runtime/gt_pool_mainnet_20261118T115043.json` (`scids.pool`, `scids.beacon`).
Script: `dvmint/time_getsc.py`, 20 calls per shape. Raw results: `dvmint/getsc_timing.json`.

| SC | shape | client ms med (min/p95/max) | bytes | keys |
|---|---|---|---|---|
| gt_pool | variables+code | 4.05 (3.67/4.94/18.08) | 63,768 | 478 string keys, code 13,744 chars |
| gt_pool | code only | 1.45 (1.06/1.65/1.67) | 14,538 | – |
| gt_pool | bare | 0.88 (0.73/0.98/1.02) | 76 | – |
| gt_pool | 1 string key | 0.82 (0.74/0.96/0.97) | 162 | – |
| gt_beacon | variables+code | 1.33 (1.10/1.58/15.47) | 9,884 | 25 |

- The ~0.8 ms floor is HTTP/JSON transport. In the server histogram (`dvmint/metrics_snapshot.txt`), GetSC handlers
  run 46 µs to about 2 ms; sum 0.288 s over 415 calls is about 0.69 ms mean. A GetSC response cache would therefore
  save little. **No cache is proposed for GetSC.**
- gt_pool key profile (key names only): pr 102, t 102, tip 102, k 83, b 17, … 478 in total. Most keys are added per
  proven height, so a full `variables:true` dump grows linearly with use. `pool_audit.py:33`, `pool_census.py:45`
  and `cycle_audit.py:152` all dump every variable on each run.
- GetGasEstimate on gt_pool (`dvmint/time_gas.py`, 20 calls each; raw in `dvmint/gas_timing.json`):
  - Anchor: 2.05 ms median, gascompute 45,600, gasstorage 106.
  - A reverting Claim answers only `"Discarded knowingly"`, with no gas and no line.
  - An unknown entrypoint and a missing parameter both give clear messages.
  - Server histogram: 92 of 136 calls fall between 1.29 and 1.67 ms.
- Unknown or malformed SCID (`dvmint/unknown_scid.txt`): both `00…ab` and `"zz"` answer
  `{"balance":0,"code":"","status":"OK"}`. `crypto.HashHexToHash` returns the zero hash on any decode error
  (`cryptography/crypto/hash.go:53-63`).
- Parse cost (clone, `BenchmarkR34ParseGtPool`, M1 Ultra, 3 runs): `ParseSmartContract(gt_pool.bas)` takes
  464–470 µs and 7,702 allocs. A full simulated gt_pool Anchor call (`BenchmarkR34SimulatorCallGtPool`) takes
  483–487 µs, so **parsing is about 96% of a simulated call**. That is roughly 30% of the server-side
  GetGasEstimate time.
- Headroom of the heaviest call (clone, measurement-only hook, commit `3b0c0934`). ProveBlock on a real mainnet block
  with 9 credited miniblocks used **498 of 2,000 lines (24.9%), 2,190 of 11,000 evals (19.9%) and 6,312,400 of
  10,000,000 compute gas (63.1%)**.
  - Compute gas is the binding limit (`dvm/sc.go:241`, `dvm/dvm.go:71-72`).
  - On mainnet, the playbooks' estimates give ProveParent at most 5,112,600 and ProveBlock at most 5,014,800
    (`harness/runtime/gt_gas_census_mainnet.json`).
  - The live `sc_gas_compute_used` histogram has 110 of 182 executions in the 4.64M–5.28M bucket.
  - The cost is not driven by ntx (ntx 0 gives 4.65–5.15M; ntx 1 gives 4.70–5.02M). It is a fixed per-proof cost:
    5,000 gas per line, 800 per eval (`dvm/dvm.go:522,994`).

## 2. Findings and items (DVM-I*)

All the code changes below are in `cmd/derod/rpc` only, which is non-consensus. `consensus_guard.py --base 758b9097`
gives **PASS (0 consensus-package files changed)** at HEAD `c63406f1`.

| id | finding (evidence) | class | status |
|---|---|---|---|
| DVM-I1 | If the topo or snapshot read fails, GetGasEstimate answers `status OK` with 0/0 gas: the error is overwritten by `err = nil` (`rpc_dero_estimategas.go:65-88` base). | NON-CONSENSUS (RPC answer only) | IMPLEMENTED: returns the error |
| DVM-I2 | A malformed SCID (`"zz"`, `""`, 63 chars, non-hex) answers OK with an empty contract. Measured live. | NON-CONSENSUS | IMPLEMENTED: `check_scid_hex` → -32602 `InputRefusedError{Kind:"scid"}` plus `rpc_input_refused_total`. An unknown 64-hex SCID still answers OK, so no client sees a change. |
| DVM-I3 | The estimate ran at `BLOCK_HEIGHT()` = tip topoheight (`dvm/simulator.go:67,161`; RPC passed `Load_TOPO_HEIGHT`). The chain runs the call at the including block's height, at the earliest tip+1 (`blockchain/transaction_execute.go:395`). All 6 gt contracts gate on `BLOCK_HEIGHT()`, e.g. `gt_audit.bas:149`, `gt_attest.bas:195`. `BLOCK_TOPOHEIGHT` is not a builtin (`dvm_functions.go:294-300`). | NON-CONSENSUS | IMPLEMENTED: `SimulatorInitialize(ss, Get_Height()+1)`. Pinned by `TestR34GasEstimateNextBlockHeight`. |
| DVM-I4 | Compute-gas headroom of ProveBlock/ProveParent is 63.1% in the sim worst case and about 51% on mainnet. This is the only one of the 3 hard limits near 50%. | proposal (harness + metrics) | Detector over `sc_gas_compute_used` and the census: alarm when any entrypoint's max is above 8,000,000 (80%). A later RPC field exposing lines and evals needs a simulator-only hook in `dvm/sc.go`. The guard flags that hook (VIOLATION reproduced), so it needs an ALLOWED entry with an ASSIGNED proof (tests only). The hook was measured, then reverted (`32732c14`). |
| DVM-I5 | GetGasEstimate ignored `fees`, so the storage-gas limit was off (`sc.go:247-253`). It could never predict the "Insufficient Storage Gas" revert that `playbooks/gt_cycle.py:84-86` records for gt_audit Settle. | NON-CONSENSUS | IMPLEMENTED: `fees > 0` becomes the limit, as on chain (`tx.Fees()`). `fees` 0 behaves as before. |
| DVM-I6 | GetGasEstimate kept the signer for any ringsize. On chain the signer exists only for a DERO payload with ring 2 (`transaction_execute.go:441-460` Extract_signer). | NON-CONSENSUS | IMPLEMENTED: `ringsize > 2` → signer nil. Ringsize 0 (wallet default, unknown to the node) keeps the old behaviour. |
| DVM-I7 | `scid` without SC_ACTION in `sc_rpc`: the estimate ran `sc_rpc` as given (RPC_METHODS.md:183), while the wallet adds SC_ACTION and SC_ID (`walletapi/rpcserver/rpc_transfer.go:72-77`). The SCDATA bytes are charged as storage gas (`sc.go:257-262`). | NON-CONSENSUS | IMPLEMENTED: the same arguments are appended only when SC_ACTION is absent. The playbooks already send them (`gt_cycle.py:267`), so they are unchanged. |
| DVM-I8 | An install estimate charged only `sc_rpc`, not the SC_ACTION and SC_CODE that the install tx carries (`rpc_transfer.go:67-70`). Measured 42 storage gas for a 175-byte contract; 240 after the fix. | NON-CONSENSUS | IMPLEMENTED |
| DVM-I9 | Remote `GetSC variables:true` costs a flat 2 tokens (`ws_foreign_rate.go:68`) whatever the dump size (63.7 KB for gt_pool today, growing). The audits dump everything on every run. | proposal | Add a daemon-local params type, like `SC_Invoke_Fees_Params`, so the guarded `rpc/` package stays unchanged. It would carry `keysprefix` and `limit` with cursor paging. Remote callers would be charged one item per 64 entries returned, through `admit_call_items`. Audits would switch to `keysprefix:"pr"`. Tests: prefix equals a filter of the full dump; the remote bound refuses. |
| DVM-I10 | Each simulated call re-parses the source (`ReadSC`, `dvm/sc.go:300-316`), which is about 96% of the call cost. Parsing is pure. After parsing, the parsed maps are only read (writes exist only in `dvm.go:249-272`, inside the parse). | NON-CONSENSUS only if confined to `simulator.go` | Proposal: an LRU keyed by sha3(code) inside `Simulator.RunSC`. It needs a guard ALLOWED entry with a REACH proof (simulator.go's only non-test user is GetGasEstimate, `consensus_guard.py:74`). KAT: cached vs uncached give identical (gas, err, written keys) over the 6 contracts and every recorded call. **Do not touch the chain path** (`blockchain/transaction_execute.go:388`): that would be a consensus-path change and needs a differential replay first. |
| DVM-I11 | Wallet SC calls with `fees` 0 get a size-based fee: (transfers+2)×FEE_PER_KB×(ring/16+mult) + 1.5×len(SCDATA) (`walletapi/transaction_build.go:139-146`). That ignores storage gas from STOREs, hence the Settle revert. | NON-CONSENSUS (wallet) | Proposal: preflight in `rpcserver.Transfer`/`ScInvoke` when SCDATA is non-empty. Call `DERO.GetGasEstimate` with the identical SCDATA, ringsize and transfers. Send the signer only when ringsize is 2, because a larger ring keeps the sender private and sending the address to a remote daemon would leak it. Set fee = min(20000, max(auto, gasstorage×13/10+100)), matching the playbook formula. Refuse on an estimate error, which saves the fee that a revert keeps. Opt-out with `"preflight":false`. Tests: a fake daemon returns fixed gas and the fee is checked. |
| DVM-I12 | Two payloads with the same SCID: the chain credits only the LAST burn (`transaction_execute.go:307` `=`), while the estimate sums them (`rpc_dero_estimategas.go:88` `+=`). | CONSENSUS (chain rule: disclosure only, D-21). Wallet/RPC guard is NON-CONSENSUS | Proposal: the wallet refuses a transfer list with more than one burn on the same SCID, and the estimate answers -32602 for it. Whether the earlier burn's value is destroyed on chain end to end is **UNVERIFIED** (code reading only, no tx built). |
| DVM-I13 | A reverting estimate answers only `Discarded knowingly` (measured), with no gas and no failing line. | proposal | Return the IP of the RETURN and the gas used so far. This needs a simulator-only read of `DVM_Interpreter.IP` in `dvm/`, so it falls under the same ALLOWED and REACH requirement as DVM-I4. |
| DVM-I14 | The simulator passes the SCID as TXID for calls (`simulator.go:177`), and BLID is random on each call. | NON-CONSENSUS (estimate only) | Pinned (`TestR34SimulatorFidelityPins`). None of the 6 gt contracts uses TXID() or RANDOM() (grep), so there is no impact today. Docs only. |

## 3. Tests and gates (clone)

- New tests:
  - `cmd/derod/rpc/r34_dvm_integration_test.go`: MalformedScidRefused, GasEstimateFidelity (ringsize 16/2, fee
    below/at gasstorage, install charges the code), GasEstimateScidArgs, GasEstimateNextBlockHeight.
  - `dvm/r34_integration_test.go`: SimulatorFidelityPins, EstimateIgnoresStorageLimit, and the two benchmarks.
- `go test ./cmd/derod/rpc -count=1`: ok in 30.7 s. `go test ./dvm -count=1`: ok in 13.2 s.
  `-race` on the R34 rpc tests: ok.
- Mutations (`dvmint/mutate.py`, each fix undone in turn): ringsize, fees, install_args, scid_args, getsc_scid and
  hex_check were all **CAUGHT**. All six still compiled.
- `consensus_guard.py`: PASS at HEAD. A VIOLATION was shown for the measurement hook and then reverted.
- `go vet` warnings in `dvm/simulator_test.go:157` were already there and are not from R34.

## 4. Docs to update (when merged)

Add an R34 paragraph to `cmd/derod/rpc/RPC_METHODS.md` covering:
- GetGasEstimate now honours `fees`, `ringsize` and `scid`.
- Install estimates charge the code.
- Estimates run at height tip+1.
- State errors are now errors.
- GetSC refuses a malformed SCID.

Also note in the child rft §10 that line 183 of RPC_METHODS.md ("runs sc_rpc as given") is superseded.
