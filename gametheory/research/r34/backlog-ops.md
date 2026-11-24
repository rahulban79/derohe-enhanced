<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 backlog-ops: reconciling GT-B2, B3, B11, B12, B16, B17, B18, B20, B37

Date 2026-11-18 (19:38 PST). Repo HEAD 758b9097. Clone: scratchpad/r34/clones/backlog-ops (branch r34-backlog-ops, no commits made).
Nothing was written in the repo, and nothing was sent to mainnet. The one attempt at a read-only RPC call (GetInfo/GetSC) returned no `result` field, so no live state was read.

## Cross-cutting finding: the §7 status column is stale, and the page shows those stale values
- The §7 rows (artifacts/dero-game-theory-rft.md:281-316) still say OPEN for B2, B11, B16, B17, B18 and B20. They say PARTLY for B3 and "OPEN (R33 first) ... R33 IN PROGRESS" for B12.
- The §8.2 tracker (lines 433-448) already records DONE or CLOSED for B2, B3, B11, B16, B17, B18 and B20.
- The page generator copies the §7 status as it was first written (artifacts/src/gen_gametheory.py:1192 backlog_status; the note at :1226 says "§7 keeps the status as first recorded"). So the #decisions backlog that the user reads shows these items as OPEN.
- Fix (NON-CONSENSUS; docs and generator only):
  - Rewrite the §7 status cells to match §8.2.
  - Add a generator KAT (test_gt_page_r34): a §7 row whose §8.2 row says DONE or CLOSED may not show OPEN.
  - Effort 1.5 h, P1.

## Commands run (evidence)
- `python3 -B -I harness/kat/test_gt_harness_r33.py` (clone): H3/H11/H15/H17/H18 5/5 ok, mutations proved 18/18, coupled 0.
- `python3 -B -I harness/kat/test_version_bump_r33.py` (clone): VB1 "14 rounds ok, 1 skipped", VB2 11/11, mutations 8/8.
- `python3 -B -I harness/gametheory/gas_census.py --no-write` (clone, using copies of the current records): mainnet 623 calls over 10 records. The committed census (harness/runtime/gt_gas_census_mainnet.json, 2026-11-17 11:33) has 453 calls over 5 records.
- `ps`: the earn job (pid 65068) started 2026-11-17 08:44:53 with `--max-hours 48 --rebuild`. stallwatch is pid 55937.
- `gtlib.stale_bins(root=repo)` → `[('gt-dero-miner','cmd/dero-miner/gametag.go')]`. Only gt-wallet has a `.srchash` file (written 11-18 04:39).

## Per item

### GT-B2: STALE-ROW (closed by D-GT-26)
- Evidence: D-GT-26 at rft:115 and the tracker at rft:434 say CLOSED. The §7 row at :281 still says OPEN. The playbook still only prints a `testnet_plan` and never runs it (playbooks/gt_playbook.py:133-136; requires a gt-derod binary, which is not in GT_HOME/bin).
- Remaining work: update the row only. Reopen only if an R34 path needs the real derod P2P/getwork stack before mainnet. No such path is known (UNVERIFIED for any R34 "testnet" work).
- Class: NON-CONSENSUS. Effort 0.25 h. P3.

### GT-B3: PARTLY (done in R33, now stale and incomplete)
- Evidence:
  - gas_census.py exists and KAT H3 passes.
  - The committed census misses 5 newer records: 4 pool epochs and the gt_audit v2 cycle of 11-18. A dry run over the current records gives 623 vs 453 calls and adds the audit:* and pool:Claim/Rollover rows.
  - Never called on mainnet: pool Lock, Unlock and SetMcount; audit Reclaim. The stake epoch record gt_pool_mainnet_20261118T074545.json lists only Publish/Anchor/Claim/Fund/ProveBlock/ProveParent/Rollover.
  - The DVM gas census (harness/runtime/gt_gas_census.json) covers only gt_attest, gt_beacon, gt_prize and gt_service. dumpGas() is called only in dvm/r32_gametheory_test.go and dvm/r33_beacon_test.go, never in the pool or audit tests, yet sizing.py:112 reads this file.
- Plan:
  1. Add `defer w.dumpGas()` (or an equivalent gas recorder) to the gt_pool and gt_audit DVM tests (dvm/r33_pool_test.go, r32a_audit_test.go, r33_audit_test.go). These are test-only changes.
  2. gt_pipeline st_debug already gathers R33 tests with GT_GAS_OUT, so the census then gains the pool and audit entries.
  3. Run gas_census.py with --write from gt_pipeline after every mainnet record.
  4. New KAT H3b: every `Function` in gametheory/contracts/*.bas has a DVM gas entry, and every mainnet-called entrypoint has margin ≥ 0. Add mutations.
  5. Mainnet: Lock and Unlock get measured by the next stake epoch, and Reclaim by the GT-B16 drill.
- Class: NON-CONSENSUS (tests and harness only). Effort 3 h. P2. Mainnet only through the B16/B12 runs.

### GT-B11: DONE (one stale record left)
- Evidence: time_to_coins.py:98-99 has `--hs` and `--from-earn-log`; KAT H11 passes; tracker rft:441.
- Residual: harness/runtime/gt_time_to_coins.json (2026-11-15 02:06) still holds the R30 quiet-box rate: our_hs 34,202, 21.941 DERO/day. sizing.py:118 shows it as `estimated_dero_per_day`; gt_pipeline.py:239 runs time_to_coins without --from-earn-log or --write.
- Plan:
  - In gt_pipeline, call `time_to_coins.py --from-earn-log <earn events> --write`.
  - Add KAT H11b: the record's `h_per_cpu_s_source` is not the R30 baseline once an earn log exists.
- Class: NON-CONSENSUS. Effort 1 h. P3.

### GT-B12: PARTLY
- Done:
  - `gt_pool_cycle.py --epochs N` repeats the cycle, skips funded or recorded epochs, and stops after 3 failed epochs or 3 failed audits (playbooks/gt_pool_cycle.py:311, 340-404).
  - Mainnet ran 5 epochs: 19790, 19791, 19793, 19796, 19798. All 5 independent re-audits are ok with no problems (gt_pool_reaudit_mainnet_e*.json).
  - The driver audit of 19793 records ok=false ("contract w 4 W 400 vs chain 2 200"). Lesson 38 and the R33 record row (rft:691-696) explain this as the relaunch defect, which is now fixed.
- Not done (from the original row):
  - (a) The earn job still has a lifetime. The live job runs `--max-hours 48`, the default is 6.0 (gt_earn.py:199), and `--max-hours 0` would stop at once (:290).
  - (b) earn_targets.json is written by gt_ladder.py:166 and never removed. GT_HOME/mainnet/earn_targets.json still holds ladder step 5's targets (m1 198,520 ...), and gt_earn.py:126 still reads it.
  - (c) No single unattended long run. The largest loop_index in any record is 1, so each launch measured at most 2 epochs.
- Plan:
  1. gt_earn `--max-hours 0` means no lifetime (bounded by stallwatch).
  2. gt_ladder removes or archives earn_targets.json when the ladder finishes, and gt_earn ignores a targets file whose step is in the ladder's `done` list.
  3. Add KATs for both, with mutations.
  4. Sim pre-flight: `--epochs 4 --follow`.
  5. Mainnet: one `gt_pool_cycle --network mainnet --follow --epochs 6` run with the watchdog on events.jsonl. Gate: every epoch is re-audited by pool_audit.py and passes, and there are 0 relaunch replays.
- Mainnet with gt wallets m1-m5; no user decision needed (D-GT-5; R33 ran these). Class: NON-CONSENSUS. Effort 4 h of code plus about 18 h of mainnet wall time in the background. P1.

### GT-B16: PARTLY (the mainnet drill has not run)
- Evidence:
  - The DVM test TestR32aAuditMajorityDispute is at dvm/r32a_audit_test.go:195.
  - The sim drill record gt_cycle_sim_w16_20261117.json has round 1 planted_wrong=true with verdict disp 1, refund 1, nw 0, reclaimed 1. It ran at 11:16, after the last gt_audit.bas edit (2d433432 at 08:37), so it exercised the current contract.
  - The tracker's M column is "—" (rft:446). The row asked for "one mainnet drill".
- Plan: run one mainnet audit-only run with gt_audit v2, which is already installed, over 2 rounds: round 0 is task 3 honest (shared with GT-B37), round 1 uses `--wrong-audit 1`. Pre-flight the same argv on sim.
- Gates:
  - The chain audit sum equals −fees.
  - Round 1 has disp=1 and refund=1, every bond is withdrawn, and Reclaim returns the bounty (this also measures audit:Reclaim gas for GT-B3).
  - Cost estimate: the step-3c round paid 25,883 atomic in fees, so about 12-13k per extra round. This is an estimate, not a measurement.
- Optional fix: the --wrong-audit help text says "sim drill", so update it.
- Class: NON-CONSENSUS (playbook argv only). Effort 1.5 h. P2. Mainnet m1-m5.

### GT-B17: DONE in code, not yet live
- Evidence:
  - gt_earn chain_credits was changed in 827c800f (2026-11-17 11:24). KAT H17 passes, including the mutation "the credit counter goes back to reward // 10".
  - The running earn job started 2026-11-17 08:44:53, before that commit, so it still runs the old counter, which is display only.
  - With `--max-hours 48` it should end around 2026-11-19 08:45 PST. That time is an inference from the process start time.
- Plan: after the job's natural relaunch (do not kill it), check that earn_tick credits equal cycle_audit.chain_mined for the same miniblocks. Record that in rft §13 and fill the M column.
- Class: NON-CONSENSUS. Effort 0.5 h. P3.

### GT-B18: DONE in code; the legacy fallback misjudges the two binaries that have no hash
- Evidence:
  - KAT H18 passes (5 mutations). Only gt-wallet.srchash exists.
  - gt-simulator was built 2026-11-15 01:15, but dvm/sc.go and dvm/simulator.go changed in 1ca4851f (2026-11-16). The file-time fallback looks only at cmd/simulator/*.go (gtlib.py:358-377), so it reports gt-simulator as fresh. That is wrong: it is the lesson-26 class.
  - gt-dero-miner is reported stale only because gametag.go's mtime is 2026-11-18 05:00, after the binary (11-17 08:44:59). The last commit to that file is bb9b331d at 08:42, so this is probably a false positive. UNVERIFIED whether its content changed.
- Plan:
  - With no `.srchash`, treat the binary as stale, so it is rebuilt once and gets a hash recorded.
  - Add a KAT mutation for this ("no hash → fresh by mtime").
  - Rebuild gt-simulator at the R34 sim pre-flight. Leave gt-dero-miner to the earn job's next `--rebuild` relaunch; never rebuild it under the running job.
- Class: NON-CONSENSUS. Effort 1.5 h. P2.

### GT-B20: DONE; R34 needs one extension
- Evidence:
  - VB1 and VB2 pass with 8/8 mutations.
  - harness/round.json has r34 as `planned` with version_suffix and new_tests_base both `pending`, so check_round returns `skip` (test_version_bump_r33.py:58-59).
  - config/version.go:23 carries +22102026.r32a.
  - is_consensus counts dvm/*.go (non-test) as consensus (:32-38). That makes R34's DVM work (user item 5) exactly the case the KAT must catch.
- Plan:
  - Add KAT VB3: a round that is planned or in progress, with a pending suffix, and with any non-test consensus file changed between its new_tests_base (set when the round opens) and HEAD, FAILS.
  - Set r34 new_tests_base at the R34 open.
  - Bump to +22102026.r34 with the first consensus-package change. Any DVM change must still be NON-CONSENSUS (D-21).
- Class: NON-CONSENSUS (KAT). Effort 2 h. P1.

### GT-B37: OPEN (confirmed in code)
- Evidence:
  - gt_cycle.py:433-435 builds task 3's SCID list only from `self.run.state['scids']` (the cycle's own contracts). There is no SCID-list flag (:640-641).
  - audit_tasks.py already accepts 1-32 SCIDs (MAX_SCIDS = 32, :44).
  - The pool and beacon SCIDs are in the pool records under `scids` (gt_pool_mainnet_20261118T115043.json).
  - The pool's recorded balance is 195,780 atomic, with 41,000 burned, in the last epoch record. So a turnstile over it attests a non-zero total. Live GetSC was not read (UNVERIFIED for the present balance).
- Plan:
  1. `gt_cycle.py --audit-scids S1,S2|@pool|@all`. `@pool` is the union of `scids` from harness/runtime/gt_pool_<net>_*.json. `@all` is that plus the cycle's own contracts plus the retired R32 run state (private GT_HOME).
  2. Lowercase, sort and dedupe the list; refuse more than 32 entries or malformed SCIDs.
  3. On mainnet, refuse a total of 0 unless `--allow-zero` is given.
  4. The record stores only n, total and the sha256 of the sorted list, never the SCIDs (header rule at gt_cycle.py:10).
  5. KAT H37 in test_gt_harness_r34.py, with a fake rpc, checks that:
     - the flag reaches AT.compute,
     - `@pool` resolves from the records,
     - a zero total on mainnet is refused,
     - no 64-hex string appears in the record.
     Add 4 or more mutations.
  6. Sim pre-flight over the gt_pool_sim records.
  7. Mainnet: an audit-only task-3 round over the pool and beacon, combined with the GT-B16 drill.
- Gates:
  - Sponsor and every auditor match.
  - The contract settles.
  - An independent `audit_tasks.py --task 3` gives the same answer at the same topoheight.
  - The chain audit sum equals −fees.
- Class: NON-CONSENSUS. Effort 4 h. P1. Mainnet m1-m5.

## Suggested R34 order
1. §7 sync and generator KAT.
2. GT-B20 VB3, before any DVM work lands.
3. GT-B37 and GT-B16 code, then sim pre-flight, then one mainnet audit-only run with 2 rounds.
4. GT-B12 (a)(b) code, then a sim run with `--epochs 4`, then a mainnet run with `--epochs 6` in the background.
5. GT-B3 DVM gas for pool and audit, plus the census refresh.
6. GT-B18 fallback.
7. GT-B11 record refresh.
8. GT-B17 live check after the earn relaunch.
9. GT-B2 row update.
