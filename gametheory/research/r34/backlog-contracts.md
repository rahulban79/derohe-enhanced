<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 backlog reconciliation: the contract and pool rows (GT-B5, B7, B9, B19, B21, B26, B27, B28, B29, B34)

Label: backlog-contracts. Date: 2026-11-18. Read-only on ~/derohe-Release151 (branch local-enhancements, HEAD 758b9097 at clone time).
Own clone: scratchpad/r34/clones/backlog-contracts (branch r34-backlog-contracts). I made no commits because no code change was needed for the reconciliation.

## What I ran (evidence base)

| Check | Command / source | Result |
|---|---|---|
| DVM R32/R33 tests | clone: `nice -n 15 go test ./dvm -run 'R32\|R33' -count=1 -v` | `ok`, 87 `--- PASS`, 0 FAIL |
| R33 KATs | clone: `nice -n 15 python3 -I harness/kat/test_gt_r33.py` | `9/9 ok` |
| Live mainnet, read-only (<node-ip>:10102) | `DERO.GetInfo` | height 7,922,799, prunedheight 7,498,540 |
| Deployed code = repo code | `DERO.GetSC code:true` for pool b24dab3e…, beacon dcd9e2f0… vs `gametheory/contracts/gt_pool.bas`, `gt_beacon.bas` | both `code_match True`. Pool balance 195,780; beacon balance 0 |
| Live pool variables | `DERO.GetSC variables:true` (pool) | nm 5, 5 `tag_` keys, all 5 are the operator tags of `gt_pool_mainnet_20261118T115043.json` (0 outside), burned 41,000, TW epochs [19790, 19791, 19793, 19796, 19798] |
| Live beacon variables | `DERO.GetSC variables:true` (beacon) | nsub 0, nent 6; entries pool_scid, pool_census, pool_e19790/19791/19796/19798 (**no pool_e19793**) |
| Mainnet pool records | `harness/runtime/gt_pool_mainnet_*.json` (5) + `gt_pool_reaudit_mainnet_e*.json` (5) | see GT-B27/B29/B34 below. All 5 re-audits `ok: True` |
| Contract history | `git log -- gametheory/contracts/*.bas` | last .bas change 07370677 (2026-11-17 08:42, header line only), before the re-verification commit 68bb4edb (08:55) |

## Summary table

| Item | §7 row says | status_now | Consensus class | Mainnet | User-gated | Priority | Effort (estimate) |
|---|---|---|---|---|---|---|---|
| GT-B5 | OPEN | STALE-ROW → CLOSED for R33 (D-GT-26). Residual: M1–M3 boosts still rest on MAT | NON-CONSENSUS (new contract) | yes (new SCIDs, m1–m5) | no | P2 | 10 h |
| GT-B7 | OPEN | STALE-ROW → DONE (W7) | NON-CONSENSUS (tests only) | no | no | P3 | 0.5 h |
| GT-B9 | DONE + "OPEN (user-gated)" | STALE-ROW → DONE for the R32 contracts. PARTLY for R34: the fixed M1–M3 v2 never ran on mainnet | NON-CONSENSUS | yes | no (D-GT-4 covers gt wallets) | P1 | 6 h |
| GT-B19 | OPENED → GT-B26 | OPEN (user decision), engineering prerequisites partly missing | NON-CONSENSUS | yes (read-only measures) | YES | P2 | 4 h |
| GT-B21 | IN PROGRESS, "STILL OPEN independent re-audit" | PARTLY: invariant re-verification 37/37 covers all six, gt_pool and gt_beacon are on mainnet with matching code. The deploy gate is not machine-bound to an audit manifest, gt_cycle.py has no on-chain code guard, and the residual-risk parameter rules A05/A06 are not checked | NON-CONSENSUS | no for the gate; yes before the v2 M1–M3 deploy | no | **P0** | 8 h |
| GT-B26 | DESIGN | PARTLY: research, beacon, README and announcement draft are done. The draft's figures are stale, OR-2 (Gnomon) is unmeasured, the post is the user's | NON-CONSENSUS | yes | posting yes | P2 | 3 h |
| GT-B27 | IN PROGRESS, "independent audit pending" | STALE-ROW → DONE (v2 verified 7/7, 5 mainnet epochs, re-audits PASS, code_match) | NON-CONSENSUS | done | no | P3 (row fix) | 0.5 h |
| GT-B28 | IN PROGRESS, "cost per update pending" | STALE-ROW → DONE except OR-2. Publish measured: fee 600, gasstorage 283 | NON-CONSENSUS | done | no | P3 | 1 h |
| GT-B29 | SIM PRE-FLIGHT PASS, "mainnet cycle next" | STALE-ROW → DONE (5 mainnet epochs) | NON-CONSENSUS | done | no | P3 | 0.5 h |
| GT-B34 | OPEN (with MEASURED in the text) | PARTLY: follow mode built and measured. The proof budget is a static CLI value, and the anchor latency, which sets the walk length, is not attacked | NON-CONSENSUS (playbook) | yes | no | **P1** | 6 h |

## Per item

### GT-B5: MAT value assumption
- Rows: §7 line 284 says OPEN. §8.2 (rft:436) says "CLOSED for R33 (D-GT-26)"; decision D-GT-26 is at rft:115. The two rows conflict, so the §7 row is stale.
- Current truth: M5 pays DERO for verified work (gt_pool.bas Claim, lines 285-302 of the body), so it has no MAT dependence. M1–M3 still use MAT: gt_prize.bas:99 `ASSETVALUE(LOAD("mat"))` and gt_service.bas:153.
- Key fact for an alternative: gt_prize and gt_service take the boost asset from `SetMAT(scidhex)` (gt_prize.bas:74-79, gt_service.bas:58). Any SC's own asset can serve as the boost token, and the DVM provides `send_asset_to_address` / `assetvalue` (dvm/dvm_functions.go:80, 82).
- Remaining work and plan (R34 alternative that removes the assumption): a pool v3 (`gt_pool.bas` v3, new SCID per D-GT-20) whose `Claim(e)` also mints its own asset 1:1 per credited miniblock ("verified credit token", VCT). M1–M3 v2 are then initialised with `SetMAT(<pool v3 scid>)`, so a boost is backed by verified mainnet work instead of an unpriced attestation.
  - Tests: a DVM test `TestR34PoolVCTMint` (mint = credits, once per claim, no mint without a credit) and `TestR34PrizeBoostVCT` (prize weight uses VCT, frequency = weight/total as in W14). The invariant suite r33_verify_pool extended with the ledger "VCT supply = Σ credits claimed".
  - KAT: R34-x lint "the boost asset of every M2/M3 plan is a pool SCID".
  - Mainnet: a v3 install plus one epoch and one prize round on m1–m5.
- Consensus: NON-CONSENSUS. These are new contracts. The DVM is unchanged, and the own-asset path is pinned by GT-B7/W7.
- P2, about 10 h. This needs its own audit (GT-B21 gate) before deploy.

### GT-B7: DVM own-token stored balance
- Rows: §7 line 286 says OPEN. §8.2 rft:438 says DONE (W7).
- Current truth, verified in the source: dvm/simulator.go:211 and :223 skip the over/underflow checks for `asset == scid`. :229 computes `stored_value-value` and passes it to StoreSCValue. dvm/sc.go:395-398 `StoreSCValue` returns without writing when the key equals the scid. Own-asset deposits are dropped the same way (sc.go:209-213 → StoreSCValue). The test `TestR33WBOwnAssetCounterW7` (dvm/r33_wb_test.go:390) PASSES in my run.
- Status: STALE-ROW → DONE. Remaining: rewrite the §7 row from the §8.2 text, and keep the residual (a holder minted ≥ 2^64 in total) as a disclosure note. The VCT proposal (GT-B5) relies on exactly this behaviour, so W7 becomes a prerequisite test for it.
- Consensus: NON-CONSENSUS (a test only; changing the behaviour would be CONSENSUS → disclosure only, D-21). P3, 0.5 h.

### GT-B9: mainnet game after earning
- Row: §7 line 287 says "DONE (R32 cycle …; R32a ladder …)" in the text and "OPEN (user-gated)" in the status column. That is internally contradictory, so the row is stale.
- Current truth: `gt_cycle_audit_mainnet_20261116T011609/050315/090416.json` have `game_settled: True` for 3/4/5 players, and `gt_cycle_mainnet_20261115T102653.json` settled (G36 PASS, rft live log). So DONE for the R32 contracts.
- Gap for R34: the R32/R32a mainnet games used the contracts later found vulnerable (GT-A01) and retired (D-GT-20, rft:109). The contracts each mainnet record touched:
  - 20261115/20261116 records: `attest`, `prize`, `service` and `audit`.
  - 20261118T050346: only `audit` (gt_audit v2).
  - So the fixed gt_attest/gt_service/gt_prize v2 have never been installed or played on mainnet.
- Plan (R34):
  1. Add the code guard to `playbooks/gt_cycle.py` `deploy()` (lines 308-325 reuse any SCID in run state without the on-chain code check that `gt_pool_cycle.py:86-92` performs). See GT-B21.
  2. Pre-flight on the private chain: `gt_cycle.py --network sim --contracts attest,service,prize` with v2, 5 wallets.
  3. Mainnet: one ladder step with fresh v2 SCIDs (m1–m5, `--mainnet-confirm`), record and chain audit (gate: sum = −fees, as R32a).
  4. Optional: the boost asset = VCT (GT-B5).
- Consensus: NON-CONSENSUS. Mainnet yes (gt wallets only, already authorised by D-GT-4; the start is pipeline-owned). P1, about 6 h of build time plus about 2.5 h of mainnet wall time (R32a steps took 7,128–8,771 s).

### GT-B19: outside participation
- Row: §7 line 298 says "OPENED by the user (D-GT-21) → GT-B26"; §8.2 rft:420/423 says "outside members stay the user's decision".
- Current truth (live read-only): the pool has nm 5, all 5 `tag_` keys are operator tags (0 outside); beacon nsub 0. Register is open to anyone (gt_pool.bas Register, fee 1000), so nothing on chain blocks an outsider.
- Missing prerequisites (my greps found no implementation): OR-7 (outside counts exclude operator wallets, checkable against `opset_root`) and OR-8 (aggregates k ≥ 5) from `gametheory/research/r33_outreach.md:195-196`. `grep -rln "opset_root\|outside" gametheory/contracts harness/gametheory playbooks` finds only unrelated hits in econsim.py and gtlib.py.
- Plan:
  - (a) Extend `harness/gametheory/pool_census.py` with `--operator-tags` (the record `tags` map). It reports outside tags, outside verified miniblocks and outside share per epoch, from the contract's `tag_*` and `w<e>_<tag>` keys (read-only), and suppresses any bucket with < 5 outside keys (OR-8).
  - (b) Publish `opset_root` = sha256 over the sorted operator tags on the beacon (owner Publish, 600 atomic measured), so OR-7 can be checked.
  - (c) Add a KAT for (a)/(b) with planted outside tags.
  - (d) The user decides whether outsiders are invited (post the announcement). Nothing is sent by the pipeline (D-GT-22).
- Consensus: NON-CONSENSUS. P2, about 4 h. USER-GATED for the invitation itself.

### GT-B21: full security audit of every game contract
- Row: §7 line 300 says IN PROGRESS, "STILL OPEN: an independent full re-audit of gt_attest, gt_prize, gt_audit and gt_service v2, and of gt_pool v2 after the height check". §8.2 rft:424 is all ✓ ("37/37 invariants").
- Current truth:
  - `gametheory/audit/r33_verify.md:193-216`: per-contract invariant verification (model-predicted outcomes, conservation, ledger, gas, liveness) found 5 FAILs and fixed them. "HOLDS after the fixes: gt_attest 6/6, gt_service 6/6, gt_prize 6/6, gt_audit 6/6, gt_beacon 6/6, gt_pool 7/7".
  - The verification ran after the last behavioural contract change (2d433432 / bb9b331d at 08:37–08:42). Its re-verification commit 68bb4edb came at 08:55, and 07370677 changed only a header line.
  - Tests pass: 87 PASS, KAT 9/9.
  - Deployed pool/beacon code equals the repo (code_match True).
  - So the "independent re-audit" text is largely superseded for content.
- What is still missing (PARTLY):
  1. No audit manifest binds each audited `.bas` to its sha256. `grep sha256` over gametheory/audit/*.md finds no hash, so the rule "deployed only with 0 open critical/high" is not machine-checked. Current hashes: attest ec25f4e9…, audit 74193f50…, beacon 40e25f4e…, pool 73456c6c…, prize db823cbe…, service 3bdce779….
  2. `playbooks/gt_cycle.py` `deploy()` (308-325) skips installation when run state has a SCID and never compares on-chain code (gt_pool_cycle.py:86-92 does).
  3. Residual-risk parameter rules from the §7 row: A05 rbond ≥ prize is applied only as `rbond = max(1000, S)` in sizing.py:270; A06 maxn × fee ≥ prize is not among the sizing checks (`grep maxn harness/gametheory/sizing.py` shows only a comment at :206).
  4. The R34 contracts (pool v3/VCT, any new one) need the same audit and verification before deploy.
  5. The §7 row text is stale.
- Plan:
  - `gametheory/audit/audited.json`: {file, sha256, audit report, verify commit, tests, open_critical_high: 0}.
  - KAT `test_gt_audit_manifest_r34.py`: every `.bas` hash must be in the manifest with 0 open critical/high, and a mutation (changed .bas) must fail.
  - `gt_cycle.py` and `gt_pool_cycle.py` refuse to install a `.bas` whose hash is not in the manifest, and gt_cycle gets the on-chain code guard for reused SCIDs (port gt_pool_cycle.py:86-92).
  - Add sizing checks `h_reveal_bond` (rbond ≥ prize) and `i_sybil_fill` (maxn × fee ≥ prize), each with a mutation.
  - Pipeline step: `go test ./dvm -run 'R33Verify|R34Verify'` whenever any .bas changes.
  - An independent code audit (a separate agent, code only, PoC per finding) of the v2 M1–M3 before the GT-B9 mainnet run, and of every R34 contract.
- Consensus: NON-CONSENSUS (harness/contracts only). P0, because it gates GT-B9 v2 and every new R34 contract. About 8 h.

### GT-B26: outreach and discovery
- Row: §7 line 305 says DESIGN; §8.2 rft:423 is all ✓.
- Current truth:
  - The beacon is live on mainnet: code_match, nent 6, nsub 0, and the header keys nameHdr/descrHdr/iconURLHdr are present.
  - `gametheory/ANNOUNCE_DRAFT.md` (32 lines) exists. Its figures are stale: it cites the census over 19,790–19,791 (378 miniblocks, 19 miners, top 17.7 %), while `gt_pool_census_mainnet.json` per rft:419 has 5 epochs, 918 miniblocks, 23 KeyHashes and top 18.7 %.
  - OR-2 (Gnomon indexes the beacon within 1 day) has no measurement: rft grep shows only design mentions. UNVERIFIED.
  - OR-3 holds by measurement: each Publish costs 600 atomic, 2–3 per epoch = 1,200–1,800 ≤ 3,000.
- Plan:
  - Generate ANNOUNCE_DRAFT.md from the records (`harness/gametheory/announce_gen.py`), with a KAT that every figure equals the latest census and pool records.
  - Measure OR-2 with a Gnomon indexer. This is third-party software, so download it into dl/ and run it read-only against 10102; mark it UNVERIFIED until it runs.
  - The posting stays the user's.
- NON-CONSENSUS. P2, about 3 h. Posting is user-gated.

### GT-B27: M5 gt_pool
- Row: §7 line 306 says IN PROGRESS, "independent audit pending".
- Current truth:
  - The verify report shows gt_pool 7/7 HOLDS (r33_verify.md:216), and the second re-audit pass closed RA-P1..P4 (§7 row 300).
  - On mainnet: 5 epochs, each with an independent re-audit `ok: True` (`gt_pool_reaudit_mainnet_e19790/91/93/96/98.json`). Live code equals the repo. Live balance 195,780 matches the record (rft:700 "contract balance 195,780 = burned + pools + stakes").
  - DVM tests TestR33Pool* and TestR33VerifyPool* PASS.
- Status: STALE-ROW → DONE.
- R34 enhancement candidates (contract v3, needs GT-B21):
  - VCT mint (GT-B5).
  - A prover incentive for chain-back walks. Today the prover fee is paid only when the proven block credits n > 0 (gt_pool.bas pproc lines 290-330), so ProveParent walks through blocks with no member work are pure cost and no outside prover will do them. A v3 could pay a smaller fee per walk step that ends at a credited block. It must be designed against the drain bound: P0 caps the payout, and `IF pget(e) < pay` already guards it.
- NON-CONSENSUS. P3 (row fix 0.5 h).

### GT-B28: M6 gt_beacon
- Row: §7 line 307 says IN PROGRESS, "independent audit pending; mainnet cost per update pending".
- Current truth:
  - Audit: gt_beacon 6/6 HOLDS (r33_verify.md:141, 216); the second pass found it clean (§7 row 300).
  - Cost per update: measured in every pool record. Every `Publish` call has fee 600 and gas_est {gascompute 221,000, gasstorage 283} (`gt_pool_mainnet_20261117T191844/212105/20261118T074545/115043.json` calls).
  - Live: nent 6, nsub 0.
  - Gap: the beacon has no `pool_e19793` entry. The driver audit of that relaunched epoch failed (lesson 38, rft:546-552), so nothing was published, although the independent re-audit later PASSED.
- Status: STALE-ROW → DONE, with two leftovers: OR-2 Gnomon (GT-B26) and a backfill publish of e19793 from `gt_pool_reaudit_mainnet_e19793.json`.
- Plan: let the cycle's beacon publish accept a re-audit record (publish from pool_audit's PASS), plus a KAT that every epoch with TW on the pool has a beacon entry. Mainnet backfill: one Publish of 600 atomic from m1.
- NON-CONSENSUS. P3, about 1 h.

### GT-B29: playbooks (tags, prover loop, pool chain audit)
- Row: §7 line 308 says "SIM PRE-FLIGHT PASS …; mainnet cycle next".
- Current truth: 5 mainnet records `gt_pool_mainnet_*.json`. Driver audits PASS except e19793, which was a harness defect fixed by lesson 38 and whose re-audit PASSED. Tags verified on chain (5 `tag_` keys live). `pool_audit.py` and `pool_census.py` exist. KAT R33-6/7/9 ok.
- Status: STALE-ROW → DONE. Remaining: none beyond GT-B34. NON-CONSENSUS. P3, 0.5 h for the row fix.

### GT-B34: proof economics
- Row: §7 line 313 says OPEN, but its text says "MEASURED 2026-11-17: follow mode 0.20 credits per proof vs 0.11 …".
- Current truth, computed from the 5 mainnet records:

| epoch | mode | proofs | credits | credits/proof | fees_total | walk lengths (ProveBlock + its ProveParents) |
|---|---|---|---|---|---|---|
| 19,790 | anchors | 36 | 4 | 0.111 | 64,756 | fixed depth |
| 19,791 | follow | 15 | 3 | 0.200 | 28,138 | 3, 6, 5, 1 |
| 19,793 | follow | 15 (+6 by the first process; re-audit 21 proven, 4 credits) | 2 in the driver / 4 in the re-audit | 0.13 / 0.19 | 26,657 | 3, 4, 8 |
| 19,796 | follow | 15 | 2 | 0.133 | 28,919 | 5, 10 |
| 19,798 | follow | 15 | 3 | 0.200 | 28,728 | 4, 11 |

  Proof fees were 1,673–1,765 atomic each. The budget was always the CLI value `--max-proofs 15` (rft:686), and every follow epoch hit that budget exactly (15 proofs), so the budget, not the member work, ended proving.
- Cause of the cost: `prove_follow` (gt_pool_cycle.py:206-235) polls headers every 20 s and only for blocks ≤ tip−1. It then sends an Anchor, which lands at H, and must walk H → m. The walk costs H − m + 1 proofs, measured 1–11, and only the member block pays the 2,000 prover fee (pproc line 290). The anchor latency is the lever.
- Plan (R34, mainnet-measurable):
  - (1) Anchor on the miner's own accepted-miniblock event. The earn job's miner knows the height of each accepted miniblock, so `gt_earn.py` writes `found.jsonl`, and the cycle anchors immediately instead of waiting for headers.
  - (2) Coalesce: when two member blocks fall within the same window, one anchor walks both.
  - (3) Size `--max-proofs` per epoch from the measured member share and the walk-length distribution: the expected member miniblocks per epoch ≈ 400 blocks × 9 normal miniblocks × member share (W13 measured 1.23 %, ≈ 44 per epoch over all blocks; only the proven blocks count). The rule: stop when the marginal proof's expected credit × claim value < the fee. Record the decision in the epoch record.
  - (4) Gate per epoch: credits/proof ≥ 0.30 target (it is a target, not a measurement), the chain audit PASS, and the beacon publish.
  - Pre-flight on the private chain, then 2 mainnet epochs with `--follow --epochs 2`.
  - KAT: anchor-on-event mutation (disable the event, the walk length must rise in the sim fixture).
- NON-CONSENSUS (playbook only; the contract is unchanged). P1, about 6 h of build time plus about 4.5 h of mainnet wall time (2 epochs at 400 blocks of ~19 s each; averageblocktime50 18.98 s live).

## Cross-cutting findings for the R34 coordinator
1. Rewrite the §7 rows of GT-B5, B7, B9, B27, B28 and B29 from their §8.2 rows; they are stale since R33 closed. The page `artifacts/dero-enhanced-game-theory.html` renders the stale §7 text for GT-B9/B27/B29, which I checked by extracting the text. A KAT should require §7 status == §8.2 status for every GT-B id.
2. The beacon is missing epoch 19,793 (live read), and ANNOUNCE_DRAFT figures are stale. Both are fixed by generating from records.
3. gt_cycle.py lacks the D-GT-20 on-chain code guard that gt_pool_cycle.py has. This must be fixed before any v2 M1–M3 mainnet run.
4. No DVM change is proposed. Everything above is NON-CONSENSUS (playbooks, harness, new contracts with new SCIDs).
