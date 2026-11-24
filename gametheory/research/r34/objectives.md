<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 readiness — objectives carry-forward (R32, R32a, R33) and coherence check

Label: `objectives`. Read-only on `~/derohe-Release151` (branch `local-enhancements`, HEAD 758b9097 at clone time).
A clone `scratchpad/r34/clones/objectives` (branch `r34-objectives`, no commits) was used only to run tests.
Paths are repo-relative unless stated. `rft` = `artifacts/dero-game-theory-rft.md` (756 lines at read time).
Units: 1 DERO = 100,000 atomic (rft live log: "0.15375 DERO = … 5 normal miniblocks × 3,075 atomic").

## 0. Commands run (evidence for "current measured state")

| command (in the clone) | output |
|---|---|
| `nice -n 15 go test ./dvm -run 'R32\|R33' -count=1` | `ok github.com/deroproject/derohe/dvm 12.536s` |
| same with `-v`, count of `^--- PASS` | 87; `^--- (FAIL\|SKIP)`: none |
| `python3 -I harness/kat/test_gt_r33.py` | `r33 game-theory KATs: 9/9 ok` |
| `python3 -I harness/gametheory/econsim.py` | `econsim: 26/26 checks ok` |
| `harness/runtime/gt_pipeline_last.json` | ts 20261118T103448, stages 6/6, econsim_ok 26, dvm_tests_pass 86, sim_checks "pending" |
| `harness/runtime/gt_pool_census_mainnet.json` | epochs 19790/91/93/96/98, 918 miniblocks, 23 KeyHashes, top_share 0.1874, state "no alarm" |
| `harness/runtime/gt_pool_reaudit_mainnet_e*.json` | 5/5 `"ok": true`; tags credited: b8deacdd…(m1, e19790/91/93/96), a8ed82b1…(e19796), 6d6da53b…(m2, e19798, weight 600 for 3 credits) |
| `harness/runtime/gt_earn_mainnet.json` | 78.69 h measured, 9.80 DERO/day, gt wallet balances sum 25.634 DERO, written 2026-11-18T10:35 |
| `pgrep -fl 'gt_earn\|gt_pool_cycle\|gt-dero-miner'` | the earn job runs (`gt_earn.py --wallet m1..m5 --mainnet-confirm … --max-hours 48`) plus its gt-dero-miner; no pool cycle runs |
| `harness/runtime/gt_gas_census_mainnet.json` | 453 calls from 5 records; last pool record included = `gt_pool_mainnet_20261117T191844.json`; git last change 2026-11-17 11:34 |

## 1. The objectives, their state, and the R34 enhancement

Sources: rft §2 items 1–9 (R32, lines 149–167), R33 additions items 10–15/13a–13c (lines 170–200), §8.1 (349),
§8.2 tracker (410–449), §12/§13 (616–756); `harness/round.json` r32/r32a/r33; `harness/areas.json` area `gametheory`.

### R32 (child rft §2 items 1–9; round.json r32 "measured", pipeline_20261115T141331, go mutations 1761/1761)

- **OBJ-R32-1 parking + child rft (items 1–2).** State: parent D-37 (dero-rft.md:1304) and child D-GT-18/24; the
  parent stays parked. R34: the parent names R34 in the header, registry line and How to start (COH-10..12), and
  D-GT-34 stays the only route. The child §0.2 instruments table and How to start get rebuilt for R34 (COH-13).
- **OBJ-R32-3 DVM/SC/DAG reward analysis grounded in Go (item 3).** State: 59 reward anchors, reward_intel live sample
  (rft §3, §13 R32: reward 30,750 atomic in 60/60 blocks; supply = formula). R34: re-run `reward_intel.py --check`
  after every DVM change in the R34 DVM pass, add the pool's per-block fee and burn to the analysis, and use the
  live network rate over a long window, since 4.197 MH/s at close and 2.707 MH/s at 18:10 differ (rft:756).
- **OBJ-R32-4 research first (item 4).** State: dossier 55 sources (rft §3 O1); R33 46 + 10 failed (§12 R33).
  R34: an alternatives dossier for each NO-GO N1–N9 (user point 2), with URLs fetched and tagged `steer` vs evidence.
- **OBJ-R32-5 zero-touch pipeline + playbooks (wallets, miners, deploy, play) (item 5).** State: gt_pipeline 6/6
  (record above), G36 PASS (rft §13 2026-11-15 10:26:53), gt_pool_cycle continuous epochs measured on mainnet (§13
  682–716). R34: run the continuous mode unattended for N epochs. Each epoch is gated by `pool_audit.py`. The earn job
  loses its 48 h lifetime, still in `playbooks/gt_ladder.py:54` and the live job args. The leftover `earn_targets.json`
  gets cleaned up: `gt_ladder.py` has no unlink, and the file was rewritten 2026-11-18 04:38.
- **OBJ-R32-6 the user's address is never used (item 6).** State: banguard sha256 (D-GT-2), scans 0 hits at each
  public sync (rft:754). R34: run banguard over every new contract, record and page in the pipeline. Already
  done per sync; R34 adds a gate row for records written during continuous runs.
- **OBJ-R32-7 the artifact page + PDF (item 7).** State: GT-B36 DONE (rft:316), kitgate G5–G14, test_gt_page_r33.
  R34: fix the stale decisions ledger (COH-01), add N9 (COH-07) and status-aware pills, and add an R34 objectives
  matrix built from the R34 tracker.
- **OBJ-R32-8 the git push under the existing rules (item 8).** State: b302bf1 (R32), 718eab4 (R32a), 1758bb3 (R33)
  pushed by the user (rft:755). R34: same; round.json r32 lacks `public_commit` (COH-14).
- **OBJ-R32-9 evidence loop + harness-tracked background run (item 9).** State: full pipeline_20261118T025648 Go stages
  PASS + project-only 20261118T103001 PASS (round.json r33). R34: one full run on the merged R34 tree (D-GT-34 re-check).

### R32a (rft D-GT-11..16; round.json r32a "measured", pipeline_20261116T155640, 1762/1762)

- **OBJ-R32a-1 the mainnet ladder 3 → 5 wallets.** State: steps 3/4/5 settled, 15/15 genuine prize rounds, 6/6 audit
  rounds, every chain-audit sum = −fees (rft §13 2026-11-16 09:04:16). R34: move from a ladder to a mixed game. Each
  continuous epoch runs pool + audit task 3 together over the explicit SCID list (GT-B37), with ≥ 5 wallets, and a
  chain audit per epoch.
- **OBJ-R32a-2 miners paid to mine along with the games (network hashrate).** State: fees 0.27–0.59 % of the block
  reward (rft §4 goal 5); R33 pays verified work, members' share = hashrate prediction z +0.01 (§8.2:443); **0 outside
  tags** (only the three gt tags appear in the 5 re-audits). R34: make "outside tags credited" a KPI with a gate
  (OR-7..OR-10), re-derive the W13 basis over a long network window, and state the bound per §4 goal 3.
- **OBJ-R32a-3 security concerns addressed where a game can (detection).** State: M4 v2 dispute-not-override, task 3
  on mainnet (rft §13 step 3c: 4/4 matched, sum = −fees). Limit: it summed only its own SCID (GT-B37 OPEN). R34:
  implement GT-B37 (`--scids` pool, beacon, retired R32 contracts), and run one mainnet round with a non-trivial total.

### R33 (rft §2 items 10–15, 13a–13c; round.json r33 "measured", pipeline_full 20261118T025648 1763/1763)

- **OBJ-R33-S security limits of R32a: collusion, Sybil auditors (item 10).** State §8.2:418 all ✓: check-don't-vote
  block proofs, W4 bribery is griefing only, W6 front-running harmless. Gap: the independent full re-audit is
  PARTIAL (COH-04). R34: complete the independent re-audit with DVM PoCs for all six contracts as deployed.
- **OBJ-R33-1 deflation (11.1).** State: 41,000 atomic burned (0.41 DERO) cumulative, contract balance 195,780 =
  burned + pools + stakes (rft §13 e19798). §8.2:419 has E = "—" (not enhanced). The burn is operator-funded (20 %
  of sponsor + entry fees). R34: (a) a gate that re-reads `burned` ≤ balance at several heights (the §8.1
  measurement (2)); (b) burn per epoch on the beacon with height ranges; (c) state its size against supply (formula
  supply, blockchain/supply.go) so the page does not overstate.
- **OBJ-R33-2 chain/block forensics through contracts (11.2).** State: census 918 / 23 / 18.7 %, no alarm (record
  above). R34: a census refresh per epoch as a gate input, a timestamp-gap series from the contract's verified
  timestamps, and an off-chain cross-check of the census against `DERO.GetBlock` headers over the same heights
  (read-only, ≥ 7,498,540).
- **OBJ-R33-3 more miners, reward sharing for all (11.3).** State: 5 epochs, three member tags credited (re-audits),
  0 outside. R34: the beacon + README path stays pull-only (D-GT-22). The ANNOUNCE_DRAFT post is the user's
  decision (GT-B19). Measure the cost per credited miniblock (fees per epoch / credits: e19790 64,756/4; e19798
  28,728/3) and lower it through B34 sizing.
- **OBJ-R33-4 stake-weighted without plutocracy (11.4).** State: e19798 m2 1 DERO matured → 200 per credit (2× ceiling), claim =
  30 % cap (re-audit e19798). Only the ceiling point was measured. R34: an epoch with two stakers at different s/S
  (e.g. 0.25 and 1.0), to measure the min(s/S,1) curve on mainnet. Also an epoch where the cap does not bind, so
  that the stake actually changes the payout.
- **OBJ-R33-5 secure blocks from peer attacks (11.5).** State: detection only, honestly bounded (§8.1). R34: publish the
  census alarm and orphan-free payment fact each epoch; nothing more is claimable (a contract has no P2P view).
- **OBJ-R33-12 the harness/tools/KAT/KIT upgrade.** State: KATs test_gt_r33 9/9, econsim 26/26, DVM R32|R33 87 PASS (run
  above). Gaps: area registry not updated for R33 (COH-08). No gate covers the pool re-audits: `pool_audit` is
  referenced only by pool_audit.py, two KATs and the generator, and run_gates has only G35/G36 (run_gates.py:934-940).
  The gas census is stale (COH-09). R34: register R33/R34 files in areas.json, add a gate (e.g. G37 "every
  gt_pool_mainnet record has a re-audit ok"), and run gas_census in the pipeline.
- **OBJ-R33-13 R33 only in the child rft.** State: kept (D-GT-18; parent has only pointers, D-GT-24). R34: same rule
  (D-GT-34), but the pointers must be current (COH-10..12).
- **OBJ-R33-13a every open R32/R32a objective through R33 (tracker §8.2).** State: 32 rows (lines 418–449). GT-B9,
  GT-B12 and GT-B19 have no tracker row. R34: one source of status. The tracker drives §7 status, or the generator
  reads the tracker for the ledger (COH-01..03).
- **OBJ-R33-13b/13c the page as a developer's guide + network benefits + all objectives visualized.** State: GT-B36 DONE.
  R34: the decisions/backlog ledger is the one section still showing R32-era statuses (COH-01). Fix it, and visualize
  the R34 carry.
- **OBJ-R33-14 every contract audited + contracts README.** State: GT-A01..A17 FIXED, 37/37 invariants
  (gametheory/audit/r33_verify.md:216), README DONE (GT-B22). Independent re-audit PARTIAL: the persisted scratch
  `r33/audit/r33_reaudit.md` says "PARTIAL (status note, not a completed audit)… No PoC test file… was added", and
  RA-P3 was NOT REVIEWED there. R34: complete it (user point 4), with new contracts held to the same bar.
- **OBJ-R33-15 outside participation / beacon.** State: gt_beacon on mainnet, Publish measured at fee 600 / storage
  283 (gas census, 2 calls), ANNOUNCE_DRAFT.md for the user. R34: verify Gnomon/TELA indexing from outside
  (UNVERIFIED today), keep Subscribe opt-in, and count outside tags.
- **OBJ-GT-B12 continuous game mode (user, 2026-11-16).** State: implemented and measured in `gt_pool_cycle.py`
  (`--epochs`, 3-failure stop at gt_pool_cycle.py:382-404; mainnet epochs 19,791–19,798). Not done: earn without 48 h,
  removal of earn_targets.json. R34: finish both, then run long continuous mode.
- **OBJ-GT-B37 turnstile over explicit SCIDs.** OPEN (R34) everywhere (rft:317, ARCH §53.6, memory). R34: implement + one mainnet round.

## 2. Coherence check — every contradiction found

| id | where | contradiction |
|---|---|---|
| COH-01 | rft §7 lines 281–300 vs §8.2 lines 433–449; page `artifacts/dero-enhanced-game-theory.html` #decisions; generator `artifacts/src/gen_gametheory.py:699-707` | §7 still says OPEN for GT-B1, B3 (PARTLY), B4, B6, B7, B8, B10, B11, B13–B18, B20 and OPEN for B2/B5. The §8.2 tracker marks these DONE (B1, B3, B4, B6, B7, B8, B10, B11, B13–B18, B20) or CLOSED (B2/B5, D-GT-26). The page copies the §7 status verbatim (parsed from the HTML: 22 stale rows), and the generator wraps every status in `st pend` (line 706), so DONE rows also render as pending. The generator's own note (gen_gametheory.py:1226) says "§7 keeps the status as first recorded". |
| COH-02 | rft:288 GT-B9 | Item text starts "DONE (R32 cycle…; R32a ladder…)" but the status column says "OPEN (user-gated)"; the page shows OPEN. |
| COH-03 | rft:292 GT-B12 | Status column "OPEN (R33 first)". A fifth cell appended after the anchor says "— R33 IN PROGRESS … mainnet after the first mainnet cycle's audit". Mainnet continuous epochs 19,791–19,798 are measured (rft §13 682–716). The row has 5 cells in a 4-column table, and no §8.2 row. |
| COH-04 | rft:301 GT-B21 vs §8.2:425; rft:401; RUN_REPORT.md:1946-1950; ARCHITECTURE.md §53.4 (≈2796-2799) | GT-B21 is IN PROGRESS with "STILL OPEN: an independent full re-audit of gt_attest, gt_prize, gt_audit and gt_service v2, and of gt_pool v2 after the height check, before deployment". Yet §8.2 marks the contract audit ✓ through M and E. §8.1:401 says "every contract re-audited before deploy", and RUN_REPORT says "all contracts security audited". gt_pool v2 and gt_audit v2 were deployed on mainnet (rft §13 672, 718). The persisted re-audit note (`~/derohe-persist/scratchpad/…/r33/audit/r33_reaudit.md`) is PARTIAL with RA-P3 NOT REVIEWED. The 37/37 invariant verification (r33_verify.md, base cf1daa5e, which includes the height check, re-verified at 68bb4edb) is an in-project verification, not the independent re-audit the row demands. |
| COH-05 | rft:307 GT-B27, :308 GT-B28, :309 GT-B29, :306 GT-B26, :314 GT-B34 vs §8.2:421-424 and §13 672–716 | B27 "IN PROGRESS … independent audit pending", B28 "IN PROGRESS … mainnet cost per update pending" (measured: beacon:Publish fee 600, gas census), B29 "SIM PRE-FLIGHT PASS" (mainnet cycle 1 + 4 continuous epochs measured), B26 "DESIGN" (§8.2:424 ✓ M/E: beacon on mainnet), B34 "OPEN" while its own text starts "(MEASURED 2026-11-17: follow mode 0.20 …)" and §8.2:421 cites follow-mode on mainnet. |
| COH-06 | rft §8.1 lines 361–363 and 366; rft:305 GT-B25 | §8.1 still specifies "tag = first 4 bytes of SHA3256(SIGNER())" with refused tags 00000000/ffffffff, and `ProveBlock(h, bytes, ntx, m)`. GT-B32 (rft:312), gt_pool.bas, ARCHITECTURE §53.2 and README:202/265 use 8-byte tags (refused 0000000000000000/ffffffffffffffff per r33_verify.md:202), and the contract signature is `ProveBlock(h, hx, ntx)` (gt_pool.bas:268). GT-B25 says `--game-tag=<hex8>`; GT-B32 and ARCH say `<hex16>`. |
| COH-07 | rft §9 line 480+ (N9) vs `gametheory/mechanisms.json` (N1–N8 only) → page #nogo (gen_gametheory.py:694-696 reads mechanisms.json) | N9 "batched gt_pool proofs" is in the rft ledger, which says "Full reasons: mechanisms.json", but it is absent from mechanisms.json and therefore from the page. mechanisms.json also keeps M1 `GO` with no superseded note, while §8.1:401 says M1's mining claim is superseded by M5 and M1 "stays only as the R32 record". |
| COH-08 | `harness/areas.json` area gametheory (line ≈17369) and round r33 ownership | code_paths, kat_files and metrics are R32-only: `dvm/r32_gametheory_test.go`, KATs test_gt_mechanisms_r32/test_gt_reward_r32, gates ["G35"], backlog [], history {}. The R33 KATs (test_gt_r33, test_pool_cycle_r33, test_gt_harness_r33, test_version_bump_r33, test_gt_page_r33, test_pdfsync_r33) and `cmd/dero-miner/gametag.go` are missing. The metric `gt_dvm_tests_pass` is described as "R32 DVM … (dvm/r32_gametheory_test.go)" but its record value is 86 (R32+R33). areas.json rounds end at r33; r34 is absent while round.json has r34 "planned". |
| COH-09 | §8.2:435 GT-B3 "DONE … 453 mainnet calls in 5 records" vs `harness/runtime/gt_gas_census_mainnet.json` | The census inputs stop at `gt_pool_mainnet_20261117T191844.json` (file last changed 2026-11-17 11:34). The 4 later pool records (e19791–e19798; 92 calls by the record counts: 23 + 20 + 25 + 24) and `gt_cycle_mainnet_20261118T050346.json` (step 3c, 18 calls) are not in it. Rollover is absent from the census. |
| COH-10 | `artifacts/dero-rft.md:3` vs `:34` | The header says "Round 33 is measured", but the registry line says "current `r33` **in-progress**". round.json r33 status = "measured". |
| COH-11 | `artifacts/dero-rft.md:8` and `:11-13` | "Round 32a is in progress there" and "The next round to run is **Round 32a**": stale twice over (R32a and R33 measured; R34 planned). |
| COH-12 | `artifacts/dero-rft.md:48` (How to start "Round 33 delegated"), `:2821` (§8 "Round 33 dimension plan"), `:3781` (§12 R33 scope "D-GT-18..32") | There is no R34 pointer, though D-GT-24 requires the parent to name the current round's delegation. The decision range omits D-GT-33/34. |
| COH-13 | rft §0.2 lines 52–70, How to start 22–31, §6 A line 267, §1 line 127 | The instruments table is R32-era: contracts "gt_attest, gt_service, gt_prize", DVM tests "9 tests", econsim "14 checks", KATs "7 KATs". The real figures are 6 contracts, 87 DVM tests PASS, econsim 26/26 and test_gt_r33 9/9. How to start reads `r32_NOTES.md`. §6 A opens "r32 in-progress". The §1 prompt is still "Round 33" (expected until the R34 prompt is written; D-GT-34 says §8.4). |
| COH-14 | `harness/round.json` r32 `github_sync` | It has no `public_commit`, while r32a (718eab4) and r33 (1758bb3) do. b302bf1 / 5e5172f are recorded only in the rft live log. |
| COH-15 | ARCHITECTURE.md:2777, rft §12 R33 (line ≈638 "lessons 34–38; D-GT-18..28"), RUN_REPORT.md (≈1960 "lessons 37–39", "closed by a project-only run (D-GT-32)"), memory dero-r33-round.md ("D-GT-18..32, lessons 34–39") | Lessons run to 40 (rft §10, lesson 40 at ≈line 559) and decisions to D-GT-33/34. The run that closed R33 was the second project-only run, pipeline_20261118T103001 (round.json r33, D-GT-33), after 20261118T090148 failed coherence_audit. RUN_REPORT names only D-GT-32. The §10 heading still says "Lessons (R32)". |
| COH-16 | §7 GT-B30 (rft:310 "econsim 25/25") vs §12 R33 ("econsim 26/26") and the run above (26/26) | Count drift: the row kept the count from the time it was written. |
| COH-17 | RUN_REPORT.md:1946 title "R32/R32a objectives closed", memory dero-r33-round.md ("open items: GT-B37") vs rft §7 | §7 still carries IN PROGRESS/OPEN/DESIGN rows B21, B26, B27, B28, B29, B34, plus B12 (see COH-03..05). Either the rows are stale or the summaries overstate. On the evidence, B21's re-audit is genuinely open (COH-04), and the rest are stale. |
| COH-18 | `harness/runtime/gt_pool_reaudit_mainnet_e19790/91/93.json` vs rft §13 e19790 ("balance 74,200 = burned 21,000 + …") | The re-audit records carry `balance 110000 / burned 33000` for all three epochs. These appear to be read at re-audit time, not at the epoch (inferred from the identical values; UNVERIFIED in pool_audit.py). The field names do not say so, so a reader can take them as per-epoch figures. |

## 3. Recommendations for the R34 plan (from the above)

1. Make one status source: the generator builds the §7 ledger from the §8.2 stage cells, or §7 statuses get rewritten
   from §8.2 with the evidence anchor. Add a coherence KAT so that a §7 status OPEN with a §8.2 row DONE fails
   (closes COH-01/02/03/05/16/17).
2. Treat GT-B21 as the R34 security priority: a completed independent re-audit with DVM PoCs of the six deployed
   contracts (RA-P3 included). Until then §8.2:425 is downgraded to "invariants verified; independent re-audit open".
3. Fix §8.1 (8-byte tags, 3-argument ProveBlock), add N9 to mechanisms.json, and mark M1 superseded (COH-06/07).
4. areas.json: register the R33 files, KATs, gates and metrics, and add round r34 (COH-08). Re-run gas_census over all
   records (COH-09). Add a gate that reads every `gt_pool_mainnet_*` record against its re-audit.
5. Parent pointers: header, registry line, How to start and §8 title name R34 (COH-10..12). round.json r32
   public_commit (COH-14).
6. Measurements still owed on mainnet (R34, after the user's start): GT-B37, a two-staker epoch with the cap
   non-binding, outside-tag KPI, burn-locked at several heights, long-window network hashrate for the W13 basis.

All DVM items above are harness/test/doc changes: NON-CONSENSUS (no file under dvm/ or blockchain/ non-test is
proposed here).
