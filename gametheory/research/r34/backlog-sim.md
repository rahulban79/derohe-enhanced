<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 backlog reconciliation: GT-B1, B4, B6, B8, B10, B13, B14 (label backlog-sim)

Repo state read: ~/derohe-Release151 HEAD 968972ef ("R34 readiness started (D-GT-34)"). Clone used for runs:
scratchpad/r34/clones/backlog-sim, branch r34-backlog-sim (no commits; I only ran tests).

## 0. The cross-cutting finding: §7 is stale, and the published page shows it

- Child rft §7 (artifacts/dero-game-theory-rft.md:280-293) still records GT-B1, B4, B6, B10 as `OPEN`, GT-B8 as
  `OPEN (R32a design ...)` and GT-B13/B14 as `OPEN (needs GT-B12)`.
- §8.2 (lines 433-443) records all seven as `DONE` (W1, W4, W6, W8, W10, W13, W14).
- The page section #decisions renders the §7 text as is. I extracted it from artifacts/dero-enhanced-game-theory.html
  and all seven rows read OPEN there. The generator says so on purpose (artifacts/src/gen_gametheory.py:1225 note:
  "§7 keeps the status as first recorded; the tracker above carries the later stage evidence"). backlog_status()
  (gen_gametheory.py:1192-1200) only reads the first status word of the §7 cell.
- harness/kat/test_backlog_truth_r28.py checks stale rows only in the parent dero-rft.md. No KAT compares child §7
  with child §8.2.
- Effect: the user's item 1 ("all the OPEN, IN PROGRESS, PARTLY backlogs ... under #decisions") counts these seven as
  open when §8.2 calls them closed. Below, some of them really are only PARTLY closed.
- Fix (P0, 2 h, NON-CONSENSUS, docs and harness only):
  - Rewrite each §7 status cell as `DONE (R33 Wn; §8.2)` or `PARTLY (...)`, using the statuses from this report.
  - Add a KAT `harness/kat/test_gt_backlog_sync_r34.py`. GS1: every GT-B id whose §8.2 cell starts with DONE must have
    a §7 status of DONE or PARTLY. GS2: a §7 DONE must not have an §8.2 M/T stage of "—" unless the cell says "no
    mainnet stage". Mutations: flip one §7 cell back to OPEN and expect FAIL.
  - Hook it into the coherence audit (fix_build_verify gates), then regenerate the page.

## 1. Per item

### GT-B1 — multi-round sim game, N >= 6, strategy mixes
- §7 row (280): OPEN. §8.2 (433): DONE (W1). The anchor is still econsim m1_replicator, which belongs to the R32 gt_attest game.
- Current truth:
  - Record harness/runtime/gt_pool_sim_20261117T190627.json exists, audit ok=True, with 5 credited tags:
    5a96..=53, d127..=113, 0a84..=77, 3bb4..=45, fc89..=52.
  - Claims in that record are m1 20755, m2 9734, m3 19102, j1 8265, j2 14142. That matches the §8.2 text.
- What W1 covers: the R33 pool (M5) strategy mix of honest, staker, split, untagged and tag-copier.
- What it does not cover: the R32 row's M1 strategies (inflate, lazy juror, colluding jurors). gt_attest is "superseded
  for mining credit by gt_pool" (gametheory/contracts/README.md:22) and its R32 SCIDs are retired (README:9).
- status_now: **STALE-ROW** (DONE, re-scoped to M5). Remaining work: the §7 row sync only.
- If R34 redeploys gt_attest, the M1 mix must be re-opened as a new row. Do not re-use B1.
- No mainnet or user decision needed. NON-CONSENSUS. 0.3 h. P3.

### GT-B4 — juror bribery (P+epsilon) vs econsim m1_bribe_cost
- §7 (283): OPEN. §8.2 (435): DONE (W4).
- Current truth:
  - I ran TestR33WBAuditBriberyW4 (dvm/r33_wb_test.go:34) and it PASSES (`go test ./dvm -run 'TestR33WB|TestR33PoolSplitNeutral' -count=1`: ok, 8 tests).
  - That test covers k bribed **auditors of gt_audit v2**. gt_audit v2 disputes rather than overrides, so a bribe can only grief.
- The row asked about **M1 jurors**. gt_attest Finalize decides on a stake-weighted `yes > no` majority
  (gametheory/contracts/gt_attest.bas:210-240), so a bribed majority does flip the outcome there. The R33 audit already
  states this as residual risk A07 (rft §7 GT-B21 row).
- econsim m1_bribe_cost (harness/gametheory/econsim.py:83-95), my run with seed 32: bribe_cost_if_paid 216,666.67
  atomic and p_epsilon_success 0. No DVM test compares that number with gt_attest.
- status_now: **PARTLY**.
- Plan:
  - (a) A DVM test `TestR34AttestJurorBriberyPE` in a new dvm/r34_wb_test.go, reusing the gtWorld helpers. n jurors
    with uneven stakes; a briber controls the smallest set over half the stake; it measures the flip (win=1 for an
    inflated claim), the slash and the forgone coherent share. Assert that its cost equals
    econsim.m1_bribe_cost(stakes, pool) to within the integer floor.
  - (b) A Python twin KAT in harness/kat/test_gt_r34.py over the same vector (KAT R34-x).
  - (c) Design consequence, to be logged in the decision log: any new juror-style R34 contract uses the gt_audit pattern
    (a split vote leads to a dispute and a refund, never an override). Only then is bribery griefing-only, as W4 measured.
- Mainnet: not needed (gt_attest is not deployed). Tests only, so NON-CONSENSUS. 4 h. P2. If gt_attest is redeployed in
  R34 this becomes P1 and blocks the deploy.

### GT-B6 — front-running of public SC arguments (claims, Notarize digests)
- §7 (285): OPEN. §8.2 (437): DONE (W6). I ran W6a-d: all PASS.
- What W6 covers: gt_pool ProveBlock/ProveParent, Register, gt_beacon Publish and the gt_audit commit copy.
- gt_pool Claim is safe against copying: `IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900` (gt_pool.bas Claim, line 299 of
  the function body, via grep).
- Gap: the row named **Notarize digests**, and no test covers them (grep of dvm/*_test.go for Notarize with
  front/copy/race finds nothing). In gt_service.bas:104-115, Notarize is first-come:
  `IF EXISTS("d"+doc)==1 THEN GOTO 900`, then `STORE("by"+doc, SIGNER())`.
  - A copier who sees `doc` in the mempool and gets mined first takes the attribution (`by`).
  - The original then reverts; its deposit is refunded per the simulator note in r33_wb_test.go:13, and it still pays its tx fee.
  - The copier pays the same fee and gets the same rebate weight, so it gains attribution only.
- status_now: **PARTLY**.
- Plan:
  - (a) Pin the current behaviour: `TestR34WBNotarizeFrontRun` (copier owns by+doc, original reverts cleanly, rebate
    weights equal, conservation holds).
  - (b) gt_service v3, a contract upgrade and not a DVM change: bind attribution to the signer by keying on
    `doc + ":" + ADDRESS_STRING(SIGNER())` or on a SHA256 of doc||signer.
    - Alternatively, use a 2-step commit-reveal Notarize (commit H(doc||salt), reveal after 1 block). This reuses the
      gt_audit commit pattern that W6d proved copy-proof.
  - (c) Regression test that a copied commit cannot be revealed. Also run the same copy audit over gt_attest
    CommitVote/RevealVote and gt_prize Enter/Reveal (UNVERIFIED that they are covered; they were not named in W6).
  - (d) Re-run the 37-invariant suite and an independent re-audit before any deploy (GT-B21 rule: 0 open critical/high).
- Mainnet: a v3 deploy and one Notarize drill using gt wallets m1/m2 only, after the private-chain pre-flight
  (gt_cycle --network sim). The fees are small; the R32a ladder measured 0.27-0.59 % of the block reward.
- NON-CONSENSUS: the contract code changes, the DVM is untouched. 5 h. P1, because it is part of the user's item 4
  security sweep.

### GT-B8 — multi-address Sybil study
- §7 (290): OPEN ("not yet measured"). §8.2 (439): DONE.
- Current truth:
  - TestR33PoolSplitNeutral (dvm/r33_pool_test.go:286) PASSES (my run).
  - The econsim check "M5 splitting work and stake over 2-6 identities never raises the weight (4000 random uneven
    splits)" is ok=True in my econsim run (seed 32).
  - The stated limit, also ok=True: "a dominant identity (60 %) gains by splitting around the 30 % cap when the pot is large".
- Not measured on mainnet. §8.2 M column is "—".
- A zero-cost mainnet measurement exists. The earn job rotates one miner across m1..m5, which is a hashrate split across
  identities. ~/derohe-persist/gt-sim/runs/r32-mainnet-earn/events.jsonl (6,297 lines) carries 259 proc_started and
  259 proc_stopped events with wallet names, and 254 earn_balances events with chain_credited per wallet.
- status_now: **DONE (T/P), M missing**. The §7 row is stale.
- Plan: a tool `harness/gametheory/earn_split.py`:
  - From events.jsonl, take each wallet's mining seconds (start/stop pairs) and its chain-credited miniblocks (deltas,
    already chain-derived via cycle_audit.chain_mined).
  - Run a chi-square of credits against the time share (expected: proportional), and add an exact binomial per wallet.
  - Pre-flight with forged events in a KAT (H-r34-split) with 2 mutations: drop a stop event; use wall time instead of
    mining time.
  - Then run it over the real log. Read-only, no tx.
  - The 30 % cap limit stays a design statement (see the econsim check above).
- No user decision needed. NON-CONSENSUS. 3 h. P2.

### GT-B10 — sim-share anomaly (dispatch-order hypothesis)
- §7 (288): OPEN. §8.2 (440): DONE (W10, from W1): shares follow the number of processes.
- My own check on the W1 counts: per process 56, 53, 52, 45, 77 plus 113 over 2 processes, 396 in total. Against equal
  shares per process, chi-square is 10.34 with df 5, p ≈ 0.066 (computed here; j2=77 contributes 7.4 of it).
  - That is consistent with "a share follows processes, not CPU", but only at 5 %. j2 is an outlier worth one note.
- The row's literal ask, the slot order per miner per height, was not measured. No record holds the miniblock order per height.
- The decisive consequence is in force: no payoff conclusion is drawn from sim shares (lesson 0, line 495).
- status_now: **DONE (cause measured at the process level), STALE-ROW**.
- Optional remaining work: make the sim pool cycle record each block's miniblock order (index within the block, tag), so
  a per-height slot-order test can run when it is next needed.
- NON-CONSENSUS. 2 h. P3.

### GT-B13 — realized vs expected payoffs
- §7 (292): OPEN (needs GT-B12). §8.2 (443): DONE (W13), z = +0.01 from 4 / 324 = 1.23 % in cycle 1.
- Why that evidence does not close the row:
  1. **No statistical power.** With k = 4 observed, the exact (Garwood) 95 % CI for the mean is about [1.09, 10.24]
     miniblocks of 324, a share of 0.34 %-3.2 %. That cannot tell the predicted hashrate from half or three times it.
     z = +0.01 shows the prediction landed inside that range; it does not confirm it. I computed lambda = 3.985 and
     sd = 2.0 here.
  2. **No record or script.** grep of harness/runtime, harness/gametheory and playbooks for W13 finds no
     W13-specific record; the matches are RW13 reward anchors. The figures live only in the rft text.
  3. **The basis moved.** The network hashrate went from 1.89 to 4.197 to 2.707 MH/s (rft §13 lines 755-756, user
     console). The rft itself says "re-measure W13 before R34 sizing" and "must use a long window".
  4. **Later epochs cannot be pooled.** Follow-mode epochs (19,791-19,798) prove only blocks around member work
     (GT-B34), so they are biased. Only cycle 1 was a fixed-depth sample.
     - Mainnet records: credits 4, 3, 2 (audit ok=False in gt_pool_mainnet_20261118T012514.json: "contract w 4 vs chain 2").
     - The independent re-audit e19793 gives credits 4 and ok True. This is explained in rft §10 line 548
       (relaunch mid-epoch); I note it so the records are not quoted bare.
     - Then 1+1 and 3.
  5. **The original ask is not addressed.** It was the spread of realized prize-game payoffs against
     sizing.viability_n (harness/gametheory/sizing.py:222).
- status_now: **PARTLY**.
- Plan (mainnet read-only; real per D-GT-5):
  - (a) A new `harness/gametheory/tag_share.py`:
    - Scan every block in a long window (>= 5,000 heights, all >= 7,498,540) with DERO.GetBlock on 10102 and parse it
      with gt_pool_cycle.parse_block (playbooks/gt_pool_cycle.py:37).
    - Count normal miniblocks carrying the m1..m5 tags (bytes 32..39). Fall back to the member KeyHashes for slices
      mined without --game-tag.
    - Expected per block = h(t)/H(t). h comes from the miner's own TOTAL lines, which are independent of credits (e.g.
      runs/r32-mainnet-earn/mainnet-miner-m1.out: "TOTAL hashrate H/s 22,365 ... cpu_cores 6.44"), using only the
      intervals when the earn miner ran (events.jsonl). H comes from each block's difficulty and time.
    - Exact Poisson test plus a 95 % CI. Refuse to use the --from-earn-log rate of time_to_coins.py, because that infers
      h from credits and makes the test circular.
  - (b) KAT H-r34-tagshare with forged blobs (tag in, tag out, final miniblock excluded, below-floor refused) and 3 mutations.
  - (c) A prize-game spread: a sizing Monte Carlo of realized net per wallet per cycle (P(net<0), quantiles) against
    viability_n. Check it with the R32a ladder records (step 5 m2 −846, m3 −608).
  - (d) Record harness/runtime/gt_w13_tagshare_mainnet_<ts>.json. Update §8.2 with the CI, not a z.
- Mainnet: read-only RPC only (no tx, no wallet). The earn job's logs are inputs. NON-CONSENSUS. 6 h. P1 (R34 sizing depends on it).

### GT-B14 — MAT boost vs win frequency
- §7 (293): OPEN (needs GT-B12). §8.2 (443): DONE (W14).
- Current truth:
  - I re-ran econsim (seed 32). m3_draw wins [6652, 3349, 3332, 3277, 3390], chi2 2.02, df 4, check ok: an exact match with §8.2.
  - The DVM test TestR32GTPrizeFairnessAndBoost (dvm/r32_gametheory_test.go:542) runs the real gt_prize.bas over 400
    boosted plus control rounds, together with TestR32GTPrizeRound and TestR33PrizeDraw64. All PASS in my run (ok 3.082 s).
- So frequency = weight / total holds in both the Python twin and the DVM.
- §8.2's P(>= 4 of 5 at 1/3) ≈ 4.5 % is arithmetic: 5·(1/3)^4·(2/3) + (1/3)^5 = 11/243 = 4.53 %.
- status_now: **DONE (T); STALE-ROW**.
- A mainnet many-round test is not worth its fees: each round costs fees, and roughly 100+ rounds are needed for power.
  The last-revealer withholding bound is already econsim m3_withholding.
- Remaining work: the row sync only. NON-CONSENSUS. 0.3 h. P3.

## 2. Order for R34 (sim/DVM pre-flight first, then mainnet)
1. P0: §7 sync plus the backlog-sync KAT, then regenerate the page (the #decisions view the user named).
2. P1, GT-B6: the Notarize pin test, then gt_service v3 with signer-bound or commit-reveal Notarize, then the invariant
   suite and an independent re-audit, then a private-chain drill, then a mainnet drill with m1/m2.
3. P1, GT-B13: tag_share.py plus KAT, then a long-window mainnet read-only measurement, then the CI goes into §8.2 and
   the sizing inputs. Then the prize-spread Monte Carlo.
4. P2, GT-B8: earn_split.py over the earn events (mainnet split-neutrality measured, no cost).
   GT-B4: the gt_attest P+epsilon DVM test against econsim.
5. P3, GT-B10: slot-order recording in sim records. GT-B1/B14: row text only.

Gates for all of these:
- `nice -n 15 go test ./dvm -run 'R32|R33|R34' -count=1`
- harness/kat/test_gt_r33.py and the new test_gt_r34.py, with planted mutations
- econsim checks all ok
- coherence_audit FAIL 0
- the gt_pipeline stages
- for any contract change: 37/37 invariants plus 0 open critical/high from an independent re-audit before deployment

## 3. Observations outside the 7 items (not investigated further)
- harness/runtime/gt_earn_mainnet.json (written 2026-11-18T10:35) has balance_matches_chain False for all five wallets.
  Its chain_credited_dero totals ≈ 9.87 DERO while wallet balances total ≈ 25.63 DERO, and measured_dero_per_day is 9.80
  over 78.69 h. These are mutually unexplained in what I read. Explain them before using the file for W13 inputs. UNVERIFIED cause.
- No consensus-class change is proposed in this report. Every plan is tests, harness tools, or a game-contract upgrade
  that leaves the DVM untouched.
