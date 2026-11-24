# gt_pool v4: adversarial re-audit loop (R34 WS5, D-GT-37, D-GT-53)

Object: `gametheory/contracts/r34/gt_pool_v4.bas` (14,099 bytes) against the archived v3 source
`gametheory/contracts/r34/gt_pool_v3.bas`. The v3 to v4 diff touches Initialize, Register, Lock, Unlock and credit and adds
tierf. Every other function is byte-identical (TestR34PoolV4ProofPathsIdentical, KAT K8), so the v3 audit
(`audit-gt_pool.md`) and its re-audits still cover the proof paths, Late, Claim, Rollover, Fund and the burn. This loop
audits the diff and how it interacts with the unchanged code.

Method per loop: for every entrypoint the diff touches, take an attacker's role (a member, a non-member, the owner, the
installer, an operator holding several identities, an anonymous ring > 2 caller). For each finding, write a contract test
that would fail if the finding were real or unfixed, and run it. Severity: critical / high / medium / low / info.
Exit rule (D-GT-37): stop when a full loop leaves 0 findings of medium or above open.

Who ran it: the implementing agent of WS5, in two loops, each backed by tests. It is adversarial but not independent of
the author. Before the mainnet install, the main session should run one review loop by a separate reviewer over this
diff (the install step below lists it).

Evidence commands (all pass at the commit that adds this file):

```text
go test ./dvm -run 'R34(InstallCap|PoolV4)' -count=1 -v      # 12 v4 tests + 3 install-cap tests
go test ./dvm -count=1                                          # the whole dvm package (33 s)
python3 -I harness/kat/test_gt_pool_v4_r34.py                   # 12 KATs, 39/39 planted defects caught (loop 3)
python3 -I harness/gametheory/pool_v4.py --check-preflight harness/runtime/gt_pool_v4_sim_preflight_20261120.json
python3 -I harness/gametheory/pool_audit.py --state-file harness/runtime/gt_pool_v4_sim_preflight_20261120.json
```

## Loop 1

| id | role / attack | finding | severity | resolution | evidence |
|---|---|---|---|---|---|
| PV4-01 | member: lock and keep the boost without a commitment | In v3, a stake keeps its full boost after `since + lockh`, while it can be unlocked at any time. So the boost paid for no commitment at all. | medium (a v3 design gap, the reason for v4) | v4: f = 0 from h >= ul_, and Unlock opens exactly at ul_ | TestR34PoolV4TiersDecayExpiry (remaining 0 and -7: weight 100), KAT K3 (tierf evaluated from the source), mutation "f > 0 at h == ul" caught |
| PV4-02 | member: extend after mining, before the proof, to boost already-mined work at a longer tier | Not possible. Every Lock sets since = h, and credit applies a boost only if since + epochlen <= h. So whenever a boost applies, s_ and ul_ are the values they had at the credited block. A late extension only removes the boost of not-yet-proven blocks, which harms only the member itself. | info (self-harm only; LK-5: never top up mid-epoch) | none needed | TestR34PoolV4NoRetroactiveExtension (W 900 = no boost; the block one epoch later gets 1,800) |
| PV4-03 | operator holding identities in a pool with outside miners | The boost moves up to 0.1716 of a pot to boosted work. If only the operator locks, that share comes from outside miners' work. The contract cannot tell an operator wallet from any other. | medium (an economic extraction channel, off-chain) | R4 operator-neutral gate in `playbooks/gt_pool_cycle.py` / `harness/gametheory/pool_v4.py`: an operator Lock needs 0 external accounts (gt_external) and 0 external credited tags (storage), and is capped by the WS2 sizing surplus. At claim time, an epoch with an external credit and a boosted operator tag withholds that operator Claim. Every record carries `r4.operator_stake_with_external` (must be 0). Residual: trust in the operator following its own playbook, which anyone can audit publicly (W<e>_<tag> keys show every boosted credit next to every external one) | KAT K6 (5 refusal cases, the withhold rule, the cycle hooks; 3 planted defects caught), the lock-plan record (r4 field: externals 0, blocked on the missing WS2 surplus; superseded in loop 3 by `gt_pool_lockex_plan_mainnet_20261120T114008.json`) |
| PV4-04 | member: shorten a commitment by topping up on a shorter tier | Not possible: ul' = max(ul, h + T) | info | none needed | TestR34PoolV4TiersDecayExpiry (a 2,000 top-up inside 128,000 keeps ul), KAT K4 (Lock evaluated from the source), mutation "a top-up shortens the commitment" caught |
| PV4-05 | rounding | `min(100 s / S, 100) * f / 100` truncates: a stake below S/25 on the 25 tier, or below S/50 on the 50 tier, gets 0 boost. The truncation always favours the pot. | info | stated in gt_pool.md; S is chosen from the WS4 lock_leverage table so that the low tier stays within reach of small miners | sim pre-flight: m1 at S/4 on the 2,000 tier earns weight 106 (6 % boost) |
| PV4-06 | installer: a degenerate S | S = 0 would divide by zero, and S > 10^13 would make the full boost unreachable. A missing S argument fails the install. | low (install-time; the owner is us) | Initialize line 15 bounds S to 1..10^13 | TestR34PoolV4InstallAndBounds (S 0, 10^13 + 1 and a missing S refused; 1 and 10^13 accepted; a second Initialize refused) |
| PV4-07 | anyone: wrap lkb so the identity breaks, or block Lock | A Lock that would wrap lkb is refused and keeps nothing. Reaching the bound takes about 8.6 x 10^6 blocks with the whole DERO supply locked, so lock-blocking cannot be reached in practice. | info | line 78 guard | TestR34PoolV4LkbOverflowRefused (15 x 10^13 x 128,000: exactly the 15th refused, lkb = 14 x 1.28 x 10^18) |
| PV4-08 | anyone: take or redirect principal | Unlock pays s_ to SIGNER(), which must equal tag_<t>, and only from ul_ on. No other function sends a stake. The owner has no path to it. SweepAsset still refuses DERO. An anonymous (ring > 2) caller has SIGNER() = 0 and fails the tag check. | info (holds) | none needed | TestR34PoolV4UnlockRules (refused at ul - 1 for each tier, accepted at ul, exact principal by the ledger, second Unlock refused), KAT K2 (3 planted defects caught) |
| PV4-09 | gas: the extra ul_ read and tierf call on every credited miniblock | Worst-case ProveBlock (280 txs, 9 boosted members): 7,731,800 compute (77.3 %) and 19,675 storage (98.4 %; v3 19,666). The storage edge comes from v3's hex proof at maxtx; the chunk proofs use 6 %. | low (inherited from v3, +9 bytes) | stated; the playbook already estimates gas per proof and sets fees = estimate + 200 | TestR34PoolV4GasBudget |
| PV4-10 | tooling: unlock height | v4 stores no `lockh`. gt_status.pool_state and gt_contracts still compute since + lockh, so for v4 they would show a wrong "withdrawable", and a premature Unlock reverts (a fee is lost, not principal). | low (tooling) | gt_pool_close reads ul_<t> for v4 (KAT K9). gt_status / gt_contracts / pool_audit v4 reads are integration items (WS4 / final stage) | KAT K9 (v4 unlock at ul_, mutation caught) |
| PV4-11 | burn paths | Only inflow() adds to burned, and only Register and Fund call it. Claim, Unlock, Lock, Late and Rollover never touch it. | info (holds) | none needed | TestR34PoolV4ProofPathsIdentical, KAT K1 (2 planted defects caught), unlock4/claim4 assert burned unchanged after every Unlock/Claim in the random run |
| PV4-12 | identity split around the 30 % cap | Unchanged from v3: an operator with several identities splits around the per-identity cap, at the entry fee each. Weight is never gained by splitting. | low (v3 residual, documented) | none (the documented v3 limit) | TestR34PoolV4SplitNeutral (96 weight cases, 52 pay cases under the cap) |
| PV4-13 | DVM expression parse of the tier check | `T != 2000 && T != 8000 && ...` binds as intended (Go expression precedence). Invalid tiers 0, 1,999, 2,001, 4,000, 64,000, 128,001 and 2^40 are all refused. | info | none needed | TestR34PoolV4TiersDecayExpiry |

Medium or above after loop 1: PV4-01 (fixed by the v4 design) and PV4-03 (mitigated by the R4 gate, residual low).
Fixes were then made inside the loop, before loop 2:
- The cycle gated a relaunch whose stake was already locked, which made it refuse needlessly. It now gates only pending locks.
- The v3 Rollover effect check in gt_pool_close had no `effect` record. It now records the 8 spread targets.

## Loop 2 (after the fixes)

The whole surface was re-run: the 12 v4 tests plus the install-cap tests, the whole dvm package, the v4 KAT with its
21 planted defects, the existing v3 / close / shrink KATs (unchanged results), the pre-flight record check, and
consensus_guard. The diff was re-read, entrypoint by entrypoint, against the roles above.

| id | finding | severity |
|---|---|---|
| none new | Lock / Unlock / credit / tierf / Initialize / Register re-read: no state that a non-owner can change for another member, no path from a stake to anyone but its tag key, no weight above 200, no boost without matured stake and a running commitment, no change to the proof paths | none |

Loop 2 closed at 0 medium or above, but loop 3 (below) showed that PV4-03 had been rated too low: the claim
"0 medium+ after loop 2" did not hold, and it is withdrawn.

## Loop 3 (an independent verifier, 2026-11-20; findings B1-B3)

| id | finding | severity | resolution | evidence |
|---|---|---|---|---|
| B1 = PV4-03 reopened | Withholding the operator's Claim is not operator-neutral. An outside member's payout is P0 W / TW, and TW already contains the operator boost, whoever claims and in whatever order. The withheld operator share rolls over into later pots, and the still-locked, still-boosted operator takes part in those again. A v4 lock cannot be undone before ul_ (up to 128,000 blocks). `r4.operator_stake_with_external` was the literal 0, and check_exercise accepted any realized transfer up to 0.1716. Example: 5 operator tags at W 200 and 1 outside member at W 100 with P0 1,000. The outsider gets 90 instead of 166, with or without withholding. An operator that follows its own playbook exactly still extracts value. | medium (CONFIRMED on the contract) | Withholding is removed. (1) Gate: an operator Lock needs 0 external tags REGISTERED in the pool (Register always comes before a credit) as well as 0 external accounts and 0 credits, the shortest tier (2,000 blocks, which bounds the duty below), and the WS2 surplus. `operator_stake_with_external` is now measured (our locked stake while an external tag is registered), and the gate refuses unless it is 0. (2) Make-whole: from the first claimed epoch with an external credit next to an operator boost weight B > 0, each outside member x is owed min(P0 W_x / (TW - B), cap) - min(P0 W_x / TW, cap). The figures come from pool storage (`pool_v4.epoch_neutrality`, the contract's own floors). The playbook pays this amount from our wallet that holds the boosted stake to the address the pool stores for x's tag (the key is checked against the tag, and the ban guard runs). It pays once per (epoch, tag) across relaunches. (3) Record: every epoch carries W / w by 8-hex tag, P0, cap, B, and owed / paid / txid per outsider. check_exercise RECOMPUTES all of them and requires net_external_transfer_atomic = sum max(0, owed - paid) = 0. The guarantee is per realized pot: each outsider receives at least its share of every pot as if our tags were unboosted. | `dvm/r34_pool_v4_neutral_test.go` TestR34PoolV4OperatorNeutralDrill. The same blocks are credited twice on the contract (P0 100,600). The outsider claims first, so every operator claim is still withheld when it claims, and it gets 9,145 boosted against 16,766 unboosted. The formula owes 7,621, which equals the contract difference. The record's `r4_drill` is re-checked by pool_v4.check_preflight. KAT K6 runs the verifier's example (76 owed), 4 record checks, and the cycle's makewhole() on a fake cycle (paid once, to the tag's key, banned refused); 10 planted defects caught. Mainnet plan re-run read-only at height 7,928,999 (`gt_pool_lockex_plan_mainnet_20261120T114008.json`): externals registered 0, accounts 0, credited 0, measured operator stake 0; gate closed only on the missing WS2 surplus |
| B2 (= PV4-10, pool_audit part) | pool_audit weighed v4 epochs with the v3 boost (no tierf, no ul_), and nothing ran it on the sim record. | medium (an audit gap: a v4 epoch would show a W / TW mismatch) | pool_audit v4 path: the weight is 100 + min(100 s / S, 100) x tierf(ul_, h) / 100, using the stake at PROOF time. Storage holds only the latest stake, so the audit replays a given Lock/Unlock history; without one it uses storage and says so. Lock identities: stk = sum s_, ul_ >= since_ + 2,000, lkb >= sum s (ul - since), and with history: lkb = the replayed increments, final state = storage, no Unlock before ul. `--state-file` audits without RPC. The pre-flight record now carries `audit_input` (every variable in GetSC form, the proven blocks, the history; tags pseudonymized, addresses and block ids dropped), and check_preflight runs pool_audit on it | pool_audit --state-file on the pre-flight: PASS v4, proven 6, TW 7,572, P0 100,500, lkb replayed. m1 unlocked after the epoch, so a storage-only audit could not explain its W 1,272. KAT K10: an early Unlock and lkb + 1 refused, 4 planted defects caught; K7: a tampered audit-input lkb and a dropped history refused |
| B3 | The econsim lock gates (WS4), the S chosen from lock_leverage and the WS2 surplus are not in this tree, so "econsim lock gates PASS" could not be checked here. | medium (acceptance unverifiable) | `pool_v4.py --integration` (KIT, exit 0 PASS / 2 PENDING / 3 FAIL). It runs econsim's lock gates over the tier table v4 ENFORCES (V4_TIER_TABLE = tier_f in econsim's form): tier_max must equal tier_f at every boundary, the table must stay inside the 2x / 0.1716 envelope, every `[lock_*]` check must pass, and LOCK_TIERS must carry a v4 entry. It also needs an S record (`gt_pool_v4_S_*.json`) and the WS2 `surplus_atomic`. Any missing input is reported as PENDING by name | This tree: PENDING (no lock gates; no S record; no surplus). Against the WS4 working tree's econsim (read-only): v4 tier_max = tier_f on 9 boundaries, envelope ok, 8/8 `[lock_*]` gates ok, lock_leverage over the v4 table 20 rows (S 25,000..500,000). Still PENDING on three items: no v4 entry in LOCK_TIERS, no S record, no surplus. These are WS4 / WS2 deliverables and the integration step; the v4 install stays blocked until the check is PASS. KAT K11 (6 fake-econsim cases, 3 planted defects caught) |

**Loop 3 open findings: 0 critical, 0 high, 0 medium in the v4 code and its tools.** B3 stays an open integration
dependency (PENDING by name, not a code defect), and it blocks the install. Open low: PV4-06, PV4-09, PV4-10
(gt_status / gt_contracts v4 reads), PV4-12, and B1-residual (a make-whole transfer is a private DERO transfer: its
amount is visible only to the recipient's wallet, so a published record proves the obligation and its txid, not the
amount received). Open info: PV4-02, 04, 05, 07, 08, 11, 13. Loop 3 was a verifier's review followed by the
implementer's fixes. A separate reviewer must re-run it over this diff before the install.

## Loop 4 (the R34 close, contracts/pool workstream, 2026-11-20): the GT-B47 / GT-B86 revision of v4

v4 was not yet installed, so the v3 re-audit low/info findings (GT-B47) and the private make-whole (GT-B86) were fixed
in place. Each has a PoC against the LIVE v3 source and a regression on v4 (`dvm/r34_pool_v4_ra_test.go`); the
invariants I1..I15 and the stated limits L1..L7 are in `gametheory/contracts/gt_pool.md` (v4, "Revision"). Author's
loop, not independent: the D-GT-37 independent loop must cover this diff too.

| id | finding (on v3) | v3 PoC | v4 | evidence |
|---|---|---|---|---|
| RA1-01 (low) | a whole-block miner gets the shifted parse (ntx = true - 1) accepted, stores a fake tip, the walk-back stops | CONFIRMED (hex and chunk form; 10 credits from the shifted window) | FIXED: start anchor q == 112 + hvl(h) (pproc 115); stated limit L1 (header format) | TestR34PoolV4RA101ShiftedParse; KAT K14 |
| RA1-02 (info) | > 280 txs unprovable, walk-back stops | CONFIRMED (400 txs) | FIXED: Stage / ProveS (maxtx 16,383); 400 / 2,000 / 5,000 txs proven; limit L2 about 6,062 txs | TestR34PoolV4RA102StagedBigBlock; KAT K16 |
| RA1-03 (info) | the Rollover caller's timing picks the start epoch after e + 6 starts | CONFIRMED (3 calls, 3 start epochs) | FIXED for [(e+5)L+grace, (e+7)L+grace): always e + 6; limit L3 (no rule is caller-independent and live) | TestR34PoolV4RA103RolloverWindow; KAT K15 |
| RA1-04 (info) | a block producer copies a pending proof, takes pfee | PLAUSIBLE, measured on v3 and v4 | DECIDED limit L4: <= pfee per proof, <= pcap % of inflow per epoch, credits unchanged | TestR34PoolV4RA104CopiedProofBound |
| RA1-05 (info) | SweepAsset pays the owner | CONFIRMED | FIXED: SweepAsset(asset, amt, to); limit L5 (the owner names to) | TestR34PoolV4RA105SweepRecipient; KAT K15 |
| PA-03 (note) | register only once the epoch looks rich (Late) | CONFIRMED (lag 440) | FIXED: Late needs rh_ <= h + grace; limit L6 | TestR34PoolV4PA03LateRegisterBound |
| GT-B86 / B1-residual | a make-whole is a private transfer | CONFIRMED (no on-chain path) | FIXED: MakeWhole / ClaimMW escrow (mw, mp, inM, outM); check_exercise counts a v4 make-whole only up to mw | TestR34PoolV4MakeWholeEscrow; KAT K13 |
| GT-B78 | audit readiness | - | every entrypoint called by a v4 test and in the sidecar; every no-deposit entrypoint refuses one; the diff to v3 is exactly the named lines | TestR34PoolV4EveryEntrypointTested, TestR34PoolV4NoDepositRefused, TestR34PoolV4RevisionDiffExact, TestR34PoolV4RevisionGas |

Install: 16,746 bytes, 17,379 storage gas (target 18,500, cap 20,000). The sim pre-flight record was regenerated
(the synthesized blocks now carry their height in the header); pool_audit v4 and pool_v4 --check-preflight PASS on it.

## Independent audit round 1 (R34c, 2026-11-20): gt_pool v4 and gt_beacon v3 after loop 4

The independent auditor's PoCs (uncommitted `dvm/r34c_audit_pool_r1_test.go`) were turned into regressions and bounds in
`dvm/r34_pool_v4_ap1_test.go`; v4 and beacon v3 are not installed, so they changed in place. 0 medium or above.

| id | sev | finding | disposition | evidence |
|---|---|---|---|---|
| AP1-01 | low | a member's own Lock top-up or Unlock between a block and its proof removed the block's boost (1,800 -> 900; 1,125 -> 900) | FIXED: snap() keeps ps_/pul_/psince_ at the first Lock/Unlock of a block; credit() weighs h with the state after block h - 1. Residual limit L8: changes in two or more blocks between h and its proof credit h at 100 (never above the at-block weight); l8_pending defers a playbook Lock/Unlock | TestR34PoolV4AP101WeightFixedAtBlock (1,800 = 1,800; bob 1,125 = control 1,125; L8 900 <= 1,800); KAT K17, K20; pool_v4.snap_state / replay_weight_problems; pool_audit replays the same rule |
| AP1-02 | info | the same work credits in every pool deployment the miner registered in (tag has no SCID) | ACCEPTED as limit L9: binding the tag to the SCID changes mytag and the proof path v4 keeps byte-identical to v3, and needs a per-pool miner tag (one 8-byte tag per miniblock) | TestR34PoolV4AP102CrossDeploymentBound (once per pool, each pool pays from its own pot, conservation in both) |
| AP1-03 | info | staged parts never consumed by their stager's ProveS stay for good | FIXED: DropStage(h, i) deletes the caller's own part; the cycle drops its leftovers before staging (stage_leftovers) | TestR34PoolV4AP103DropStage; KAT K18 |
| AP1-04 | info | Initialize accepts S = 1 (a 1-atomic lock saturates the boost) | FIXED: S >= 25,000 (the smallest lock_leverage candidate; mainnet S 500,000) in the contract and install_args | TestR34PoolV4AP104SBound, TestR34PoolV4InstallAndBounds; KAT K19 |
| AP1-05 | info (PLAUSIBLE) | s + DEROVALUE() could wrap in theory (Lock 62, MakeWhole 70) | FIXED anyway: `DEROVALUE() > 10^13 - s` (and `- mw`). Unreachable on chain (the deposit is a real balance of a ~2.1e12-atomic supply); the simulator does not bound a deposit, and there the old MakeWhole booked mw 5 for a 2^64 - 5 deposit | TestR34PoolV4AP105CapNoWrap |
| AB1-01 | info | beacon sub_<SHA3256(key)> starts with the gt_pool tag | FIXED: sub_<SHA3256(SCID() + key)> | TestR34BeaconV3AB101SubKeyScidBound; KAT B6 |
| AB1-02 | info | Publish lets from move backwards | ACCEPTED (bounded): the cycle legitimately widens pool_e<e> backwards (a ProveParent of h - 1 after h); owner only, upto monotone, the replaced range stays in the history | TestR34BeaconV3AB102FromRegressBound; KAT B7 |

Install after the fixes: 17,428 bytes, 18,061 storage gas (target 18,500, cap 20,000); worst-case ProveBlock 7,917,400
compute (79.2 %), 19,673 storage (98.4 %). The sim pre-flight record was regenerated (weights carry the proof height ph).

## Independent audit round 2 (R34c, 2026-11-20): gt_pool v4 and gt_beacon v3 after round 1

The auditor's PoCs (uncommitted `dvm/r34c_audit_pool_r2_test.go`: AP2-01 FAILS on the fixed source with no W key, as
intended; AP2-02 / AP2-03 / AB2-01 still demonstrate their limits) were turned into a regression and three bound tests
in `dvm/r34_pool_v4_ap2_test.go`. 0 medium or above. The PoC file is not committed (superseded).

| id | sev | finding | disposition | evidence |
|---|---|---|---|---|
| AP2-01 | low | the registration bound (h + grace) held only on Late: a delayed proof credited a miner registered after h + grace (registered at h + 300, credited 900 by a proof at h + 301) | FIXED: credit line 35 `IF LOAD("rh_" + f) > h + LOAD("grace") THEN GOTO 200` (a non-member for h, to u<h>, Late refuses it). The Go model (prove4: rh <= h + grace, late4), pool_audit v4 (registered_by; a Late credit of a late registration FAILs) and pool_v4.check_preflight (members carry rh) apply the same rule; sidecar L6 corrected, I16 added | TestR34PoolV4AP201DelayedProofGraceBound; TestR34PoolV4Random (eve registers late, 5 miniblocks refused per seed); dropping line 35 FAILS both (W106_.. = 500, model 0; "AP2-01 NOT FIXED"); KAT K21 (7 mutations CAUGHT) |
| AP2-02 | low | one saturating stake boosts any volume of work mined under its tag (merging work gains) | ACCEPTED as L10: the tag is miner-chosen and the DVM cannot attribute hash power; a volume quota stays rentable and makes a block's weight depend on proof order (breaks I6 / AP1-01) | TestR34PoolV4AP202BoostRentalBound: weight <= 200, merged claim <= 30 % P0, gain <= 0.1716 P0 (measured +0.0549 / +0.0143 / -0.0750 P0 for 1 / 2 / 4 moved blocks) |
| AP2-03 | info | a make-whole deposit has no expiry and no return | ACCEPTED as L11: a return path needs a depositor key per deposit and would let the operator take back a make-whole (GT-B86); pool_v4.deposit_precheck: only a credited, owed external, amount == owed; gt_pool_cycle makewhole refuses otherwise | TestR34PoolV4AP203EscrowHeldForTag; KAT K22 |
| AB2-01 | info | sub_<SHA3256(SCID + key)> is recomputed from the pool's published keys | ACCEPTED, documentation corrected (gt_beacon.md AB1-01 row and AB2-01 limit: a pseudonym, not unlinkable); the round-1 test renamed TestR34BeaconV3AB101SubKeyScidBound | TestR34BeaconV3AB201SubKeyPseudonym (2 of 3 subscribers linked from pool keys, the third not); KAT B6 |
| AP2-04 | info (PLAUSIBLE) | a reverted anonymous Fund / MakeWhole destroys its deposit | ACCEPTED as L12: chain revert rule, no contract fix; the cycle and the close pre-check every v4 Fund (window, 20-block inclusion margin) and MakeWhole; our calls are ring 2 | KAT K22 |

Install after the fix: 17,484 bytes, 18,117 storage gas (target 18,500, cap 20,000); worst-case ProveBlock 8,074,000
compute (80.7 %), 19,691 storage (98.5 %); RevisionGas 280 txs 7,238,400 / 19,634. The sim pre-flight record was
regenerated (members carry rh, storage carries grace).

## Independent audit round 3 (R34c, 2026-11-20), closed in R34d closure round 2

The auditor's PoCs (uncommitted `dvm/r34c_audit_pool_r3_test.go`) live on in `dvm/r34_pool_v4_ap3_test.go`; the
AP3-01 PoC fails on the fixed source by design ('AP3-01 not reproduced: worst case 5000 txs proven'), so the file is
not committed. 0 findings left open.

| id | sev | finding | disposition | evidence |
|---|---|---|---|---|
| AP3-01 | low | ProveS ran out of the 10M compute before the storage bound L2 stated: worst-case credit path limit 4,668 txs (the auditor's 4,663 by bisection to 10) | FIXED: ProveS line 145 `DELETE(k + ITOA(i))` inside the join loop, the second delete loop (lines 180-215) removed; a refused proof returns 1 and the call reverts, so the parts stay. Compute per 6,000-byte part 63,600 -> 47,000. L2 restated as min(compute, storage) = storage, 6,048 txs on the worst case (compute alone 6,543, one tag 6,098) | TestR34PoolV4AP301StagedWorstCase (fails on the old source: 'AP3-01 NOT FIXED: worst-case staged block of 5000 txs (27 parts) refused: ... Insufficient Gas'); TestR34PoolV4RA102StagedBigBlock worst-case search (old source: 'the worst-case staged limit 4668') |
| AP3-02 | low | gt_pool_cycle staged blocks ProveS can never prove, and kept the parts of a height that stays unproven | FIXED (tooling): STAGE_PROVABLE_TX = 6,048 (the dvm test fails when it differs from the measurement); stage_leftovers drops parts of a closed height and of a reverted ProveS (failed=); prove_call drops the prover's parts when ProveS did not record pr<h>; drop_stale_parts runs first in prove / prove_follow / prove_follow_events | KAT test_gt_integrate_r34c IG2 + IG8 (5 new mutations CAUGHT); KAT K18 |
| AP3-03 | info | GasBudget did not cover the snapshot path: hex worst case 8,222,000 / 19,704 above the stated 8,074,000 / 19,691 | FIXED: TestR34PoolV4GasBudget runs the snapshot path and checks that gt_pool.md states its figures (fails on the old sidecar) | TestR34PoolV4GasBudget |
| AP3-04 | info | a failed gas estimate sent the proof with a 3,000 storage fee that reverts | FIXED (tooling, r34c integrate 40b4e6a7): nothing is sent, proof_refused, RuntimeError | KAT test_gt_integrate_r34c IG3 |

Install after the fix: 17,411 bytes, 18,044 storage gas (90.2 % of 20,000; target 18,500). A new private-chain cycle
record of this generation backs the call plan's 'cycle' exclusions (harness/runtime/gt_pool_sim_<ts>.json).

## Before the mainnet install (main session)

1. One independent review loop over the v3 to v4 diff INCLUDING the loop-4 revision (D-GT-37), ending at 0 medium or above.
2. S from the WS4 lock_leverage table (`--S`, `--S-source`). The install-cap test with that S: an 8-byte argument, so
   the gas is the same size.
3. The WS2 sizing surplus recorded (`surplus_atomic`), so that the R4 gate can open.
4. `python3 -I harness/gametheory/pool_v4.py --integration` returns PASS (B3): the WS4 lock gates are in the tree with a
   v4 LOCK_TIERS entry, and the S record `harness/runtime/gt_pool_v4_S_<ts>.json` names the S chosen from lock_leverage.
