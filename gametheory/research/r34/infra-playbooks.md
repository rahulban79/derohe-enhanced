<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 infra-playbooks review (INF-P*)

Scope: playbooks/*.py, harness/gametheory/{cycle_audit,pool_audit,pool_census,audit_tasks,banguard,time_to_coins}.py,
testnet/, glue (partial: httpguard plus the wallet RPC origin guard that the playbooks depend on). Repo HEAD 758b9097.
Clone: scratchpad/r34/clones/infra-playbooks, branch r34-infra-playbooks, commit 7048dd9c (6 files, +274/-23).
None of these changes touch consensus code. They are all Python playbooks/KATs, so the D-21 classification does not apply.

## Evidence runs
- Existing KATs at HEAD (clone, temp GT_HOME): test_gt_r33 9/9, test_gt_harness_r33 5/5 (mut 18/18),
  test_gt_mechanisms_r32 28/28 (mut 62/62), test_gt_reward_r32 7/7 (mut 17/17), **test_gt_page_r33 9/10: GP0 FAIL
  "gen_gametheory: STALE"**. Regenerating the page changes only `rft:NNN` anchors by +1: commit 968972ef added a row to the
  decision log without re-rendering the page (the lesson 40 class).
- After the patches, the same three suites still pass (9/9, 5/5 18/18, 28/28 62/62).
- New KAT harness/kat/test_infra_playbooks_r34.py: **8/8 on the patched tree and 0/8 on a HEAD copy** (git archive), so every
  test detects the defect it targets. On HEAD, IP6 reproduces the ladder skip (cycles m1,m2,m3 then m1..m4 after a failed
  step 3) and IP8 reproduces the simulator starting under `--network testnet` (1 process started).
- Live read-only RPC 10102 probe (heights 7,922,804–833): 30 x DERO.GetBlock = 0.058 s / 172 kB; one
  DERO.GetBlockHeadersRange = 0.033 s; 30 x GetBlockHeaderByTopoHeight = 0.051 s / 34.6 kB. `miners` were identical in all three.
  Result: loopback RPC cost is NOT a bottleneck.
- Mainnet records: the same wallet's serial SC calls are at least 6 blocks apart, with a median of 13–14 blocks
  (gt_cycle_mainnet_20261116T050315/T090416). Storage gas per entrypoint over every gt_cycle_*.json: audit Settle 198–287,
  audit Reveal 277–351, prize Draw 98–119, attest Claim 154–168. Every other entrypoint has one value (±2).
- Disclosure: one run of the KAT against the live repo path (stopped) wrote bytecode
  playbooks/__pycache__/gt_playbook.cpython-314.pyc. The file is git-ignored and nothing tracked changed (git status clean),
  but it is still a write I did not intend. Later runs used a git-archive copy and `python3 -I -B`.

## Findings and fixes
| id | finding | evidence | status |
|---|---|---|---|
| INF-P1 | test_gt_page_r33 GP0 fails at HEAD: the rft row inserted by 968972ef shifted the page's rft anchors by +1 | regen diff `rft:417`→`rft:418` ... | OPEN: re-render the page; add a pre-commit or KAT step so an rft-only commit re-renders it |
| INF-P2 | `Cycle.send` stores the inclusion height in shared `self.last_bh`, but `par()` runs `call()` in threads, so a parallel call can record another tx's `bh` | gt_cycle.py:226,252,502-508 (HEAD) | FIXED: `bh_of[txid]`; gt_pool_cycle reads the Anchor's own height; KAT IP1 |
| INF-P3 | the gas-estimate cache is keyed by (contract, entrypoint), but storage gas depends on state (Settle 198–287). A larger later round can therefore reuse a smaller estimate and revert with Insufficient Storage Gas (lesson 24). Today the 600 floor covers up to 384 gas; it fails once there are more auditors/maxn (R34 open entry) | records above; gt_cycle.py:70-79,244 | FIXED: STATEFUL_ENTRIES (Settle, audit Reveal, Draw, Claim) are estimated per call; KAT IP2 |
| INF-P4 | GT-B37: the task-3 turnstile sums only the run's own SCIDs | gt_cycle.py:433-435 | FIXED: `--audit-scids S1,S2|@FILE` with `turnstile_scids()` (canonical, malformed refused); KAT IP3 |
| INF-P5 | `contract_deployed` tests `len(scids) == 3`, which is false since gt_audit joined (4) and for audit-only runs. gt_mainnet_cycle.json still points at the 2026-11-15 record, and its `blocker` text is stale ("mining m1/m2 toward 4.00000") | gt_cycle.py:616; harness/runtime/gt_mainnet_cycle.json | FIXED (code, `deployed_all`, KAT IP4); record refresh OPEN |
| INF-P6 | gt_earn rotation error path calls `stop_proc(mainnet-miner-{a.wallet})` with a.wallet = "m1,m2,...", so the slice miner keeps mining after the job dies | gt_earn.py:279,309 | FIXED: `stop_miners(run)`; KAT IP7 |
| INF-P7 | gt_ladder: `continue` after rc 7 or a failed cycle leaves the `while` and continues the `for n` loop, so step n is skipped and step n+1 starts with more wallets. The fail cap never reaches 3 within one process | gt_ladder.py:146-185 | FIXED: `while n <= hi` retries; KAT IP6 (HEAD reproduces the skip) |
| INF-P8 | GT-B12: earn lifetime hard-coded (`--max-hours 48` in earn_cmd); earn_targets.json is never removed | gt_ladder.py:54,202 | FIXED: `--max-hours 0` = no lifetime (target no longer stops a continuous job); `earn_cmd(max_hours)`; `clear_targets()` at ladder_done; `gt_pool_cycle --epochs 0` = until stopped; KAT IP5 |
| INF-P9 | gt_pool_cycle sums `fee or 0` and never calls resolve_fees, and ProveBlock/ProveParent fees are never re-resolved (the lesson 39 class; latent: 0 None fees in the 5 mainnet pool records) | gt_pool_cycle.py:157,390 | FIXED: unresolved list, `resolve_fees()`, `fees_unresolved` in the record; KAT IP7 |
| INF-P10 | `--network testnet` prints the gt-derod plan, then starts gt-simulator under the testnet label with `--http-address=None`. testnet/ is empty and gt-derod is not in BIN_SOURCES; GT-B2 is CLOSED (D-GT-26) | gt_playbook.py:133-145; gtlib.py:26,298 | FIXED: refuses unless --dry-run; KAT IP8 |
| INF-P11 | resumability: gt_cycle keeps prize withdrawals (`pending_w`) in memory only. A crash between Draw and flush leaves principal+bond in gt_prize. They can be recovered (Withdraw has no deadline, gt_prize.bas:225-240), but no tool sweeps them | gt_cycle.py:148,510-516 | OPEN: persist pending_w in state.json, plus a sweep that scans `p<r>_<j>` == own key with `x<r>_<j>` == 0 |
| INF-P12 | resumability: if gt_pool_cycle is relaunched while waiting for epoch e's claims, it recomputes e = height // epochlen = e+1, so e is never claimed or recorded by this run (its leftover only rolls over after e+5) | gt_pool_cycle.py:340-349 | OPEN: at start, finish every funded-not-recorded epoch still inside its claim window |
| INF-P13 | banguard matches the exact string (case-sensitive sha256). The same key in DERO1…/deto1…/integrated form is not caught | banguard.py:17,34-39 | OPEN: also hash `gtlib.address_key()` (key-level ban) and match case-insensitively |
| INF-P14 | gt-wallet serve runs without --rpc-login. The browser path is guarded (origin_guard.go), but any local process can call `transfer` on <node-ip>:478xx while a cycle runs | cmd/gt-wallet/main.go:131; walletapi/rpcserver/rpc_websocket_server.go:103-111 | OPEN: a random per-serve rpc-login passed via env; rpc_call already accepts `login` |
| INF-P15 | performance: each serial call waits for depth 3 plus a fixed +2 blocks (wait_height after send) plus up to 40 s of fee_of. With fees taken from wallet entries, the +2 can become "the wallet has indexed the tx". Estimated saving about 2 blocks per serial call | gt_cycle.py:249; records (min gap 6 blocks) | OPEN (gain UNVERIFIED until a sim A/B) |
| INF-P16 | gt_earn restarts the miner every slice even when the same wallet is picked again | gt_earn.py:156-175 | OPEN: pick first; stop only on a change (loss per restart UNVERIFIED) |
| INF-P17 | §7 backlog table contradicts the §8.2 tracker: GT-B2/B11/B17/B18 are listed OPEN in §7 but CLOSED/DONE in §8.2 (time_to_coins --hs, chain_credits, srchash all exist in code) | rft §7 vs §8.2 rows 26,34,39,40 | OPEN (rft coherence) |
| INF-P18 | GT-B34 proof economics: follow mode exists (0.20 credits/proof). Add a budget rule so a proof is made only while fees per credit stay ≤ a cap derived from the measured ~1,700/proof, and a minimum of member miniblocks per anchor window | gt_pool_cycle.py:206-235 | OPEN (design) |
| INF-P19 | duplication: gt_pool_cycle.audit and harness/gametheory/pool_audit.audit contain the same logic, and cycle_audit.chain_mined treats `fees: null` as 0 | gt_pool_cycle.py:247-281; cycle_audit.py:79 | OPEN: one audit function; null fees counted as unknown |

Not covered: glue/ Go packages beyond httpguard (Go tests not run); harness/gametheory econsim/gas_census/gt_pipeline not read in depth.
