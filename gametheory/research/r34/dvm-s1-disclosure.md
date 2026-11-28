# DVM-S1 — a jump to an empty line never returns (defensive disclosure note, R34, GT-B46)

Status: RPC-side mitigation implemented (non-consensus, `cmd/derod/rpc/r34_estimate_guard.go`); the DVM itself is
unchanged (dvm/ is consensus, rule D-21), so the consensus fix needs a hard fork. This note gives the class, the
impact, the mitigation and the fix. It adds no payload beyond the 3-line reproducer already in the repository
(`dvm/r34_diff_test.go:380` comment, `cmd/derod/rpc/r34_estimate_guard_test.go` r34S1Hang).

## Class

Unbounded loop in the interpreter (CWE-835), outside every gas and line limit.

- `dvm/dvm.go` `incrementIP` (legacy stepping) and `dvm/r34_perf.go` `r34IncrementIP` (R34 stepping, the same
  behaviour by design, `harness/consensus_guard.py` entry `dvm-r34-p8-*`: "DVM-S1 preserved"): when a jump target
  (`GOTO n`, `IF .. THEN GOTO n`, `.. ELSE GOTO n`) is a line that exists but holds only its number (or only a
  comment, which the parser drops), the function goes back to `try_again` with the SAME target, finds the same empty
  line, and repeats.
- Inside that loop only `Monitor_lines_interpreted` is incremented. The checks that end a run,
  `LIMIT_interpreted_lines` and the compute-gas check `ConsumeGas`, sit in `interpret_SmartContract` AFTER
  `incrementIP` returns, so they are never reached.
- Falling through an empty line is fine: with no target the loop advances the index. A jump to a missing line is fine
  too, because the interpreter answers "No such line number".

Reproducer (the 3 lines named in the R34 report, rft GT-B46):

```
Function Initialize() Uint64
10 GOTO 20
20
30 RETURN 0
End Function
```

## Impact

1. **RPC (this node), mitigated now.** `DERO.GetGasEstimate` simulates the install (SC_Code) or the call (SC_ID) of
   a contract. Before r34c, one request with the reproducer pinned one core for ever, and every repeat pinned another.
   The wallet's transfer path and any explorer or tool that estimates a call to an installed contract with such a jump
   reached the same loop.
2. **Consensus (every validating node), NOT mitigated: needs a hard fork.** A block whose transactions install a
   contract that reaches such a jump in `Initialize`, or call an installed contract's entrypoint that reaches one,
   makes every node that executes the block loop inside block execution. This document gives no further detail; the
   class is enough for a reviewer to place the fix.
   - Evidence that the deployed state is clean so far: the screen (below) passes every repository contract (14 parsed
     sources) and the 3 mainnet contract sources read with DERO.GetSC for the dvm differential
     (`DVM_R34_MAINNET_DIR`, not committed): 0 hazards (`TestR34DVMS1HazardScreen`).
   - This sample is NOT a census of every mainnet contract.

## Mitigation in this tree (non-consensus, r34c)

`cmd/derod/rpc/r34_estimate_guard.go`, wired into `cmd/derod/rpc/rpc_dero_estimategas.go`:

- **Static screen before simulating.** `dvms1_jump_hazards` walks the parsed contract and reads every jump target with
  the interpreter's own rules: the same token positions, the case-insensitive `GOTO`/`IF`/`THEN`/`ELSE`, and
  `strconv.ParseUint(.., 0, 64)` (so `0x14` is line 20). A target that exists and is empty is a hazard.
  - An install estimate with a hazard is refused with -32602 `invalid sc_code` (kind `sc_code`).
  - A call estimate of an installed contract with a hazard is refused with -32602 `invalid scid`.
  - Both are counted in `rpc_estimate_dvms1_refused_total` and in `rpc_input_refused_total{method="GetGasEstimate"}`.
  - The screen is conservative: it refuses a hazard in ANY function, reachable or not. An honest contract never
    holds one, because reaching it would stop every node.
- **Wall-clock deadline backstop.** The simulation runs on its own goroutine. After `DERO_ESTIMATE_DEADLINE_MS`
  (default 5 s, clamped to 100 ms .. 60 s) the caller gets an error (`rpc_estimate_deadline_total`). A goroutine
  cannot be killed in Go, so an abandoned simulation keeps its core until it returns.
  - The abandoned simulations are counted in the gauge `rpc_estimate_runaway`.
  - Once 4 are abandoned (`ESTIMATE_RUNAWAY_MAX`), GetGasEstimate refuses at once (`rpc_estimate_capacity_refused_total`).
    The node, its chain and its other methods keep running.
- **Replay budget (GT-B55).** A refused estimate used to re-run the call to find the refusing RETURN line. That replay
  now draws on a node-wide budget: 4/s, burst 8, one at a time. When the budget is spent, the answer says "line not
  located" and the gas figures stay the same (`rpc_estimate_replay_skipped_total`).

Tests (`go test -count=1 -timeout 300s -run 'TestR34DVMS1|TestR34GasEstimateDVMS1|TestR34GasEstimateDeadline|TestR34EstimateBounded|TestR34EstimateReplay' ./cmd/derod/rpc`):

| test | what it proves |
|---|---|
| `TestR34DVMS1HazardScreen` | 8 hazard forms are found, 6 clean forms are not flagged; repository contracts are clean (plus the mainnet sources when `DVM_R34_MAINNET_DIR` is set) |
| `TestR34GasEstimateDVMS1Refused` | the reproducer is refused in < 1 s on a simulator chain, with kind `sc_code`; a clean contract still estimates |
| `TestR34GasEstimateDeadlineRealHang` | with the screen off, the REAL hang answers a deadline error after about 300 ms; the next estimate is refused by the runaway cap |
| `TestR34EstimateBoundedRunner` | a late simulation is uncounted once it returns; a panic becomes an internal error; a cancelled ctx ends the wait; the env clamp works |
| `TestR34DVMS1InstalledScreen` | the call path screens the installed code read from the estimate's snapshot |
| `TestR34EstimateReplayBudget` | the replay budget is enforced |

## Consensus fix needed (hard fork, not done here)

Any one of these, activated at a fork height, ends the loop. Every option changes what a block computes, so every
node must switch at the same height.

- (a) In `incrementIP` / `r34IncrementIP`: on a jump (newip != 0) whose target line is empty, continue from the target's
  INDEX (fall through to the next non-empty line). This is the evident intent of the existing "increment to next
  line" comment. The same rule would apply to both steppers.
- (b) Or check `LIMIT_interpreted_lines` (and charge the per-line gas) inside the `try_again` loop, so the run ends
  with the ordinary "lines interpreted, reached limit" error. The tx then reverts and keeps its fee.
- (c) Or refuse at parse time (`ParseSmartContract`) any jump to an empty line. This blocks new installs only; an
  already-installed contract would need (a) or (b) as well.

Recommended: (b), because it is the smallest change and turns the hang into an ordinary revert. Add (c) for new
installs. A differential (legacy vs fixed) over the mainnet contract history must show identical results for every
call that does not hit the hazard (the R34 `dvm/r34_diff_test.go` corpus runner is the harness for it).

## Disclosure handling

- Report through the DERO maintainers' private channel, with this note and the 3-line reproducer only.
- Do not publish a block-level trigger.
- The public copy of this tree carries this note (class, impact, mitigation, fix) and no further detail. This is the
  same rule as the range-proof disclosure (defensive detection only).

## Update (R36): the mempool, relay and template screen

Since R35 (rft B346-B349, child GT-B149) the same static screen also runs as mempool policy: `glue/dvmscreen.Screen`
(`JumpHazards`) in `glue/txcanon.Admit`, the wrapper of every `Add_TX_To_Pool` call (RPC SendRawTransaction and p2p
relay). An SC install with a DVM-S1 jump, or a call whose entrypoint (or a function it calls) reaches one in the
installed code, is refused before it is pooled, relayed or put in this node's block templates
(`mempool_sc_hazard_refused_total{class="dvms1"}`; tests `TestR35DvmscreenClasses`, `TestR35DvmscreenMempoolPolicy`,
`TestR35DvmscreenCallEntrypoint` in `./glue/dvmscreen`, `TestR35AdmitRunsDvmscreen` in `./glue/txcanon`). Blocks
never pass there, so the node accepts exactly the blocks it accepted before; a block mined elsewhere that carries
such a transaction still executes it, which is why the consensus fix above is still needed. All disclosures of this
tree are listed in `gametheory/research/r36/foundation-disclosures.md`.
