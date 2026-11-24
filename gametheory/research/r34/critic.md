<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 discovery phase: completeness critic (label critic)

Date 2026-11-18. Read-only. I read all 18 discovery reports and the 7 verify-* notes in scratchpad/r34/reports. No clone, no commits, no RPC and no network.
Repo HEAD at review time: **6ec573cc**. The reports were written against 758b9097 or 968972ef (see CRIT-04).

## A. Spot-checks I ran myself (9; 5 required)

| # | Claim (report) | My check | Result |
|---|---|---|---|
| S1 | nogo-2 ALT-N4-a: a tx fee is added to full_reward and split per miniblock, with the leftover to the integrator | blockchain/transaction_execute.go:127 `full_reward := base_reward + fees`, :133 `share := full_reward / uint64(len(bl.MiniBlocks))`, :134 leftover | CONFIRMED. Caveat in CRIT-10 |
| S2 | backlog-sim/ops: the generator shows the §7 status as first recorded | `grep` gen_gametheory.py: `def backlog_status` is now at :1277 and the note at :1311 (the reports cite :1192 and :1225/:1226). Page text extraction: the GT-B15/B27/B37 rows render the R32/R33-era text | CONFIRMED; the line anchors are stale (CRIT-04) |
| S3 | backlog-sim §3: gt_earn_mainnet.json has balance_matches_chain False for every wallet; credited ≈ 9.87 vs wallets ≈ 25.63 | python3 -I over the record: all 5 False; chain_credited m1..m5 = 2.85975/4.08975/1.10700/0.79950/1.01475 (sum 9.87075); wallet 4.73809/6.77673/4.73053/4.66826/4.72009 (sum 25.6337) | CONFIRMED, and it leads to a new contradiction (CRIT-06) |
| S4 | backlog-ops GT-B18: with no .srchash, stale_bins falls back to file times of the command directory only | playbooks/gtlib.py:370-375 | CONFIRMED |
| S5 | dvm-perf DVM-C2: interpret_LET parses without `replacer` | repo dvm/dvm.go:684 `parser.ParseExpr(strings.Join(line[2:], " "))`, while :565, :774 and :816 apply `replacer.Replace` | CONFIRMED |
| S6 | backlog-sim GT-B10: chi² 10.34, df 5, p ≈ 0.066 | recomputed from rft:443 (u1 56, m2 53, m3 52, j1 45, j2 77, m1 113 over 2 processes; N 396): chi² 10.34, p 0.066; j2 alone gives 7.38 | CONFIRMED. The record gt_pool_sim_20261117T190627.json has only the 5 credited tags (sum 340). The untagged u1 = 56 comes from the rft text only |
| S7 | audit-gt_prize line 4: "Deployed parameters (record gt_cycle_mainnet_20261118T050346.json params.prize)" | record: 18 calls, all `sc == audit`; sc_balances {'audit': 0}; plan {abond, audits, bounty, rounds 0} | CONTRADICTED: gt_prize v2 is not deployed. params.prize are planned values only (CRIT-09) |
| S8 | dvm-sec produced nothing | clone dvm-sec: branch r34-dvm-sec, HEAD 37205248 (the R33 base), `git status` clean, no report | CONFIRMED (CRIT-01) |
| S9 | dvm-perf: the caches are bounded and mutex-guarded | clone dvm-perf dvm/r34_perf.go:30-34 (limits), :64 and :89 (drop when full); execution writes only `dvm.Locals` (dvm.go writes at 305/332/663/711 are interpreter-local) | CONFIRMED. But the consensus guard was never run (CRIT-02) |

## B. Findings

### CRIT-01 (P0): the DVM security dimension is missing
- The dvm-sec agent died. Its clone holds no commit and no report (S8).
- User item 5 asks for DVM performance **and** security after a deep analysis. Only the performance half exists.
- The security material that does exist came in by accident:
  - DVM-C2 and DVM-C3, from dvm-perf §5;
  - DVM-I12 (a duplicate-SCID burn: the chain uses `=`, the estimate uses `+=`), from dvm-integration;
  - GT-B7 own-asset underflow, from backlog-contracts.
- Nobody security-reviewed the new attack surface either. The dvm-perf caches are a process-global shared state on the block-validation path (memory, the thrash policy, and a parse cache shared across goroutines).
- Plan: re-run dvm-sec on its own. Scope:
  - the panic/recover paths (transaction_execute.go defer at :282-296);
  - LIMIT_evals and string growth (DVM-C3);
  - gas-versus-CPU mispricing (DVM-C1): after the speed-ups, measure the worst-case CPU per gas unit;
  - UPDATE_SC_CODE;
  - the asset-transfer arithmetic (simulator.go:211-229);
  - the anonymous signer;
  - the DVM-C2 LET parse quirk (enumerate the contracts it can break);
  - a review of the R34 caches (adversarial unique-expression flood, cache-key collisions, concurrent drop);
  - a fuzz target over ParseSmartContract and eval, run on both legacy and R34 paths.
- Classify every finding by D-21.

### CRIT-02 (P0): the dvm-perf changes are in a consensus-guarded package, but the guard and the version bump were never addressed
- harness/consensus_guard.py:23 lists `'dvm/'` in CONSENSUS. The dvm-perf commit 3ea553a3 edits dvm/dvm.go and dvm/sc.go, and adds dvm/r34_perf.go.
- `grep -i 'guard\|version.go\|bump' dvm-perf.md` finds no run of the guard. The only "guard" hit is a word in prose.
- dvm-integration did run the guard, but only because its changes avoid dvm/.
- So the merged tree would fail the guard unless an exemption entry is added. Compare the existing `dvm-sim-trace-needs-debug` style entries at consensus_guard.py:73-84.
- GT-B20 / lesson 33 also require the build-metadata bump to +22102026.r34 on the first consensus-package change. backlog-ops proposes KAT VB3 for exactly this case.
- The differential proof is unit-level only:
  - 130/130 tests;
  - 1,500 random programs;
  - byte-identical R23-R33 logs.
- What is missing is a **real-chain replay**: every SC install and call in mainnet blocks ≥ 7,498,540, run on legacy and R34 paths, comparing the data-tree writes, transfers and err==nil.
- Node-level benefit is unmeasured. dvm-integration measured RPC handlers at 0.69 ms on average. What share of block validation the DVM takes is not in any report (UNVERIFIED).
- Minor imprecision: "gas is not consensus state" (dvm-perf §1) is only half true. `Execute_sc_function` takes `tx.Fees()` as its limit (transaction_execute.go:359, :395), and running out of gas turns into a revert. The proof still holds, because gas is shown to be identical.
- Plan:
  1. Add a guard exemption with an assignment proof.
  2. Add the VB3 KAT, then bump the version.
  3. Write a mainnet SC replay differential (read-only GetBlock/GetTransaction on 10102, ≥ 7,498,540), with a mutation that must FAIL.
  4. Measure the DVM share of block-validation CPU before claiming a "massive" improvement.

### CRIT-03 (P1): backlog coverage has a hole (GT-B15), and none of the rows were checked against the newest HEAD
- §7 (rft:296) has GT-B15 = **OPEN**. §8.2 (rft:447) says DONE (W15, KAT H15), and step 3c ran it on mainnet (rft:474, :720).
- None of the three backlog agents covered it. backlog-sim took B1/4/6/8/10/13/14, backlog-ops B2/3/11/12/16/17/18/20/37, and backlog-contracts B5/7/9/19/21/26-29/34.
- GT-B15 is therefore a stale row that nobody has reconciled, and it shows as OPEN on #decisions.
- The other §7 rows not covered (B22-25, B30-33, B35, B36) are DONE, CONFIRMED, FIXED or CLOSED in their status cells, so they fall outside the user's item 1 filter.
- GT-B38 was added in fb43cfa8 after discovery ran. Its status reads DONE, but nobody verified it.
- Plan: add GT-B15 to the §7 sync (DONE (W15; step 3c)). Have the sync KAT enumerate **every** §7 row, not a hand-picked list. Re-run the reconciliation script at merge HEAD.

### CRIT-04 (P1): HEAD moved during discovery, so anchors and clone bases are stale
- `git log 758b9097..HEAD` shows 2 commits: fb43cfa8 (GT-B38) and 6ec573cc. `git diff --stat` reports 11 files, +744/-30, including harness/pipeline/fix_build_verify.py, regen_round.py, STEP_BUDGETS.json and the page.
- The rft grew from 754/756 to 759 lines. Citations such as rft:280-293 and gen_gametheory.py:1192/1225 are now off.
- Every clone branches from 758b9097 or 37205248. dvm-perf and dvm-sec use 37205248, which is older than 758b9097.
- infra-playbooks INF-P1 (GP0 page stale at 968972ef) may already be moot or may have changed. UNVERIFIED.
- Plan:
  1. Rebase every clone branch onto the merge HEAD.
  2. Re-derive the line anchors by grep text, not by number.
  3. Run test_gt_page_r33 at the merge HEAD.

### CRIT-05 (P1): the R33 "all FIXED" security claims are contradicted three times
1. **GT-A16** (§7 row: FIXED, "a notarization stores only the height ... a copied digest can front-run"):
   - The fix records `by`=SIGNER.
   - audit-gt_service SV-01 (medium, CONFIRMED; verify note: NOT REFUTED) and backlog-sim GT-B6 show that a copier still front-runs, and now becomes the recorded author.
   - So the fix changed the symptom, not the attack. §8.2 W6 ("front-running harmless") overstates the result.
2. **R33 GT-05 fix item 3** (bind the commit to the entrant) was **not applied** to gt_prize. audit-gt_prize P3, CONFIRMED by TestR34AuditPrizeCommitCopy.
3. **R33 GT-03 fix** (`STRLEN(answer) == 64`): 1..256 was implemented instead. audit-gt_audit GA34-04.
- In addition, the verify notes say several proposed R34 fixes are themselves incomplete:
  - AT-01: "INCOMPLETE / partly unsafe";
  - GA34-02: "only partly correct";
  - SV-01: "incomplete as written";
  - severities downgraded: AT-03 and P2, medium → low.
- Plan:
  - Reopen GT-A16 as PARTLY in the rft. Record GT-05 item 3 and GT-03 as not applied.
  - Apply the corrected fixes from the verify notes, not the first-pass fixes.
  - Build the GT-B21 audit manifest (backlog-contracts) so that a "FIXED" status needs a sha-bound audit entry plus a PoC that now FAILS.

### CRIT-06 (P1): "display only" is false. The earn counter feeds sizing and the R34 rate figure
- playbooks/gt_earn.py:138 docstring: "Display only: it feeds earn_tick, never the miner". backlog-ops GT-B17 repeats "display only".
- But harness/gametheory/sizing.py:36-57 `measured_rate` sums earn_tick `chain_credited`. cycle_from_earn.py:34-41 writes that sum as `measured_dero_per_day` into gt_earn_mainnet.json, which sizing reads (sizing.py:102) and gt_status.py:157 shows on the page.
- The running earn job started before 827c800f (commit 2026-11-17 11:25:15; backlog-ops ps start 08:44:53), so the old reward // 10 counter is still feeding sizing.
- The record itself does not add up:
  - 9.80 DERO/day × 78.69 h / 24 = 32.1 DERO, from the restart-summing in sizing.py:51-55;
  - the last counter is 9.87 DERO;
  - the wallets hold 25.63 DERO, with every balance_matches_chain False (S3).
- The restart rule (`cur if cur < prev`) is a heuristic. A restart whose new counter passes the old value before the next tick is counted as cur−prev, so it undercounts. The size of that error is UNVERIFIED.
- Plan:
  - Take the rate from the chain: cycle_audit.chain_mined over the earn window, or backlog-sim's tag_share.py.
  - Make sizing refuse a rate that does not come from the chain.
  - Add a KAT whose mutation feeds the display counter into sizing and expects FAIL.
  - Fix the docstring.
  - Do not use the 9.80 figure for W13 or R34 sizing until this is reconciled.

### CRIT-07 (P1): implementations overlap and conflict across clones, and no merge owner is named
- **GT-B37:**
  - infra-playbooks INF-P4 IMPLEMENTED `--audit-scids S1,S2|@FILE` (7048dd9c);
  - backlog-ops plans `--audit-scids ...|@pool|@all`, `--allow-zero` and sha-only records, with KAT H37 in a different file;
  - objectives calls it `--scids`.
- **GT-B12 (a)(b):** INF-P8 IMPLEMENTED `--max-hours 0` and clear_targets, while backlog-ops plans the same work with different KATs.
- **ReadSC parse cache:** dvm-perf DVM-P2 implemented it in dvm/. dvm-integration DVM-I10 proposes it again.
- **§7 sync KAT:** proposed three times under different names: test_gt_backlog_sync_r34 (backlog-sim), test_gt_page_r34 (backlog-ops), COH-01 (objectives).
- **gt_cycle on-chain code guard:** proposed by backlog-contracts (GT-B9/B21), with INF-P5 nearby.
- Plan: one merge order and one owner per item:
  - GT-B37: take INF-P4 as the base and add @pool, the zero refusal and the hash-only record.
  - GT-B12: take INF-P8.
  - The cache: dvm-perf only.
  - One sync KAT, which also covers GT-B15 and the B38 row.

### CRIT-08 (P1): seven gt_pool v3 change sets are proposed one by one, with no joint gas budget
- These all ask for a new pool SCID:
  - VCT mint (GT-B5);
  - per-walk prover incentive (GT-B27);
  - PA-01..07 fixes (audit-gt_pool §5);
  - ALT-N1-a referral credit;
  - ALT-N2-a fee-on-claim;
  - ALT-N3-a inflow provenance;
  - ALT-N7-a / ALT-N8-a multi-epoch window;
  - ALT-N9-a raw 32-byte chunks.
- Headroom is already thin:
  - nogo-1: "pfee margin is only 73 over the measured 1,927 storage";
  - dvm-integration DVM-I4: ProveBlock compute headroom is about 51 % on mainnet, 63.1 % in the sim worst case.
- No report sums the added STORE/LOAD and compute cost of the combined v3 against the 10M compute limit and the storage-gas limit. Every v3 needs a full independent audit (GT-B21), and so does every new R34 contract: ALT-N6-a matching, ALT-N6-b DAC, ALT-N1-a. None of these has been written or audited yet.
- Plan:
  1. Write one consolidated `gt_pool v3` spec.
  2. Run a gas census on the worst-case mainnet block (testdata/r33_mainnet_blocks.json).
  3. Stage the features. ALT-N9-a lowers storage gas and should land first.
  4. Audit-manifest gate (GT-B21) before deploy.

### CRIT-09 (P2): the deployed and planned contract states are mislabelled, and the retired R32 SCIDs were checked only in part
- audit-gt_prize calls the step-3c params "deployed" (S7), but gt_prize v2 was never installed. backlog-contracts GT-B9 and audit-gt_attest line 5 confirm that no fixed M1-M3 is on mainnet.
- So P1 and P2 are findings on the **planned** configuration. That is fine, but the label is wrong.
- The retired R32 SCIDs run the GT-A01 code (anyone can re-initialise and drain). Only gt_service was checked live: 2 instances, balance 0 (audit-gt_service §0).
- The balances of the R32 gt_attest, gt_prize and gt_audit instances do not appear in any report. UNVERIFIED.
- Plan:
  - One read-only GetSC over every SCID in the private run state, written to a record (hash-only SCIDs).
  - A gate that every retired SCID holds 0 DERO and 0 assets.
  - Fix the audit-gt_prize wording.

### CRIT-10 (P2): the NO-GO alternatives are not tied to R33 objective KPIs, and the miner-tip GO-CANDIDATE rests on unverified points
- The miner tip (ALT-N4-a) is a real protocol path (S1), but it pays **everyone** who mines that block. At the W13 member share of 1.23 % (§8.2), about 98.8 % of a tip goes to non-members.
  - The report does say "linear, not targeted". But for the R33 objective "miners paid to mine along with the games" (OBJ-R32a-2), its cost per member-DERO is about 80× the face value. The pool delivers at most 80 % (nogo-2) minus about 62-65 % proof cost.
  - These are my own ratios from report numbers, not measured.
- Still UNVERIFIED for ALT-N4-a:
  - that the wallet can set an arbitrary fee on a 0-value transfer;
  - that the mempool and miners include a high-fee tx (DERO has no fee market ordering in the reports);
  - that a tip is visible as a tip and not as organic fee.
- No report ranks the GO-CANDIDATEs by expected DERO per member per day, using measured inputs (W13, the gas census, the fee floor). User item 2 asks for alternatives that "massively improve" miner game theory, and the reports do not quantify that improvement.
- Plan: one comparison table for each GO-CANDIDATE:
  - cost per delivered member-atomic;
  - Sybil/split neutrality (econsim check id);
  - gas;
  - required audit;
  - mainnet measurement plan.
- Then pick 2-3 for R34.

### CRIT-11 (P2): the user's infrastructure list is only partly covered
- Covered:
  - pipeline, loop, KAT, KIT, intel, guard, memory control (infra-harness);
  - playbooks, glue/httpguard (infra-playbooks);
  - walletapi, gt-wallet, rpc (infra-go, dvm-integration);
  - metrics, config, partly (dvm-integration).
- Not reviewed as areas:
  - `transaction/`: cited only, no review;
  - `config/`: only the version.go bump;
  - `cmd/` beyond derod/rpc, gt-wallet and dero-miner gametag;
  - testnet: INF-P10 found `--network testnet` starting the simulator under a testnet label; testnet/ is empty;
  - memory-mirror: INF-H12 proposed, not measured.
- infra-playbooks itself states "Not covered: glue/ Go packages beyond httpguard (Go tests not run); econsim/gas_census/gt_pipeline not read in depth".
- Plan: a second pass over transaction/ (non-consensus helpers only), config, testnet (decide: build a gt-derod or delete the label) and memory-mirror. Each gets at least one KAT with a mutation.

### CRIT-12 (P2): rft coherence items to resolve at the R34 open
- objectives COH-01..COH-18 and backlog-contracts §"Cross-cutting" agree that the §7 rows are stale.
- Not yet reconciled between reports:
  - **GT-B13:** objectives lists "members' share = hashrate prediction z +0.01" as current state. backlog-sim shows that k = 4 gives a 95 % CI of about [1.09, 10.24] miniblocks, so it is PARTLY. Use backlog-sim's statement.
  - **COH-18:** the re-audit records carry balance 110,000 / burned 33,000 for e19790/91/93, which are values at re-audit time, against rft §13 74,200 / 21,000. backlog-contracts reports the live balance 195,780 "matches the record". Records must say at which height they read.
  - **The beacon lacks pool_e19793** (backlog-contracts, live), while the e19793 re-audit PASSED. The backfill is a mainnet Publish (600 atomic).
  - **backlog-ops made no live read** (no `result` field on its RPC attempt). Its live-state statements, such as "GT-B37 pool balance", rest on records only.

## C. Coverage matrix of the user's asks

| Ask | Discovery coverage | Gap |
|---|---|---|
| 1 §7 OPEN/IN PROGRESS/PARTLY | 26 rows reconciled; plans per row | GT-B15 missed (CRIT-03); §7 sync KAT ×3 (CRIT-07) |
| 2 NO-GO N1-N9 alternatives | 3 reports, 36 alternatives with verdicts and D-21 class | no ranking by KPI; tip caveats (CRIT-10); v3 gas (CRIT-08) |
| 3 R32/R32a/R33 carry-forward | objectives: every item + COH-01..18 | earn-rate basis wrong (CRIT-06) |
| 4 contract security sweep | 6 contracts audited, PoCs, 7 verify notes | R33 FIXED claims contradicted (CRIT-05); retired SCIDs (CRIT-09); no v3 written or audited yet |
| 5 DVM perf + security | perf done (×2.2-7.3 unit); integration done | security missing (CRIT-01); guard/bump/replay (CRIT-02) |
| infra list | most areas | transaction/config/testnet/mirror (CRIT-11) |

No exploit content. No consensus change is proposed here. DVM-C1, C2, C3 and DVM-I12 stay disclosure-only (D-21).
