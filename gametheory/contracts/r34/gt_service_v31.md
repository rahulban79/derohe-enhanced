# gt_service v3.1: design notes and comments

Source: `gametheory/contracts/r34/gt_service_v31.bas` (R34 closure GT-B49). v3.1 is a NEW contract (a new SCID): the
installed v3 has no code update, and its source `gametheory/contracts/gt_service.bas` stays byte-identical (on-chain
code = repo file). The v3.1 source carries no comment beyond its first line (D-GT-44 precedent,
`gametheory/contracts/gt_pool.md`); every note is here. Selected by an explicit version flag:
`playbooks/gt_cycle.py --service-version v3.1` (default `v3` = the live source; with v3.1 deploy() also calls
`SetMinW` when the plan names `minw`); `harness/gametheory/econsim.py m2_rebate_share(..., minw=..., known_sponsor=...)`
mirrors the v3.1 pool rule. `Initialize` stores `ver` = 31 and `minw` = 10,000.

Tests: `dvm/r34c_service_v31_test.go` (PoC on the live source, regression on v3.1, a random model, gas, the sim
pre-flight); install cap `dvm/r34_install_cap_test.go` (`r34/gt_service_v31.bas`, target 18,500; measured 10,689
storage gas for 10,603 bytes before the audit round 1 fixes; 11,168 for 11,080 bytes after them; 11,340 for 11,252
bytes after the audit round 2 fixes; 11,472 for 11,384 bytes after the audit round 3 fixes; 11,593 for 11,505 bytes after
the audit round 5 fix; 11,514 for 11,426 bytes after the audit round 6 fix, measured by TestR34InstallCapEveryContract); static KATs
`harness/kat/test_gt_prizesvc_v3x_r34.py` (Q14 = audit round 1, Q15 = audit round 2, Q16 = audit round 3); audit
regressions `dvm/r34c_audit_prizesvc_r1_test.go` (round 1), `dvm/r34c_audit_prizesvc_r2_test.go` (round 2),
`dvm/r34d_audit_prizesvc_r3_test.go` (round 3), `dvm/r34d_audit_prizesvc_r4_test.go` (round 4; no contract change,
Q17 = audit round 4) and
`dvm/r34d_audit_prizesvc_r5_test.go` (round 5, Q18 = audit round 5) and
`dvm/r34e_audit_prizesvc_r6_test.go` (round 6, Q19 = audit round 6).

## v3 header and comments (verbatim from gametheory/contracts/gt_service.bas; every rule still holds unless changed below)

```text
/* gt_service.bas -- R32 mechanism M2 "useful service + bounded fee rebate + miner boost", DVM-BASIC. R33: audit fixes.
   R34 v3: audit fixes SV-01..SV-06 (frozen R33 source: gametheory/contracts/r33/gt_service.bas).
   A notary service. R34 SV-01 / GT-B6: notarization is commit-reveal and bound to the signer, so a copier who
   sees a document digest in the mempool cannot become its recorded author:
     Commit(h), fee attached: h = HEX(SHA256(doc + ":" + ADDRESS_STRING(SIGNER()) + ":" + salt)); stored per
       (h, SIGNER) with its height; the fee and the rebate weight are charged and credited here.
     Notarize(doc, salt), no deposit, in (commit height, commit height + rw] (rw = 200 blocks): recomputes h for
       SIGNER; records "d" + doc = the COMMIT height and "by" + doc = SIGNER when no record exists or when this
       commit is strictly earlier than the recorded one. A copier can only commit after it saw the doc (in the
       victim's Notarize), so its commit is later and loses. A record is final at its commit height + rw.
   rho percent of every fee goes to the epoch's rebate pool, the rest to the treasury. After the
   epoch ends each fee payer claims pool * weight / total weight. Weight = fee, or fee * (100 + boost)
   / 100 while the payer keeps >= minmat (>= 1, R34 SV-03) MAT (the M1 token, set by SetMAT) staked here.
   No-wash condition (enforced by SetParams): rho * (100 + boost) <= 10000, so a payer's rebate can never
   exceed the fee it paid unless other payers' fees or a sponsor subsidy fund it. A sponsor may add DERO to
   the current epoch's pool (Sponsor, after Freeze); that subsidy is competed for by fee payers (see the child rft).
   No payout is funded by a later participant's deposit: epoch e's pool is closed when e ends.
   R33 A10 + R34 SV-06: a pool whose epoch ended with no fee payer (W = 0) is reclaimable by each known
   (non-anonymous) sponsor for its own part (RefundSponsor); only the rest (anonymous sponsorship, earlier rolls)
   rolls forward into the next epoch with a Commit or Sponsor call ("R" + e records where it went).
   R34 SV-02: StakeMAT needs Freeze (mat cannot change under a stake). R34 SV-04: MAT is refused by every
   entrypoint except StakeMAT; another asset sent by mistake can be returned by the owner (SweepAsset).
   R34 SV-05: claims stay open max(10 epochs, 4800 blocks) after the epoch ends; then Sweep.
   R33 A13: the floor remainder of an epoch's rebates goes to the treasury with the epoch's last claim; an
   entrypoint that expects no DERO refuses a deposit. R33 A01/A12: Initialize runs once, never anonymously.
   R33 A15: fee <= 10^12, boost <= 1000, epoch <= 10^7; pool * weight is computed exactly when it fits in
   64 bits and with a 10^-5 scaled share otherwise (never wraps; R34 SV-07: pay <= the exact share).
   R34 SV-08 (client rule): a reverted call from an anonymous signer burns its deposit, so never Sponsor
   anonymously before Freeze.
*/

// r34 v3: 1 when MAT is set and this call carries any (MAT is accepted by StakeMAT only, SV-04)
// r34 v3 (SV-05): end of epoch e's claim window: max(10 epochs, 4800 blocks) after the epoch ends
// R34 SV-01: commit to a document (fee and rebate weight here); see the header for h
// R34 SV-01: reveal a committed document; the earliest commit is its recorded author
// R34 SV-06: a known sponsor of an epoch that ended with no fee payer takes its own part back
// r33 verify (liveness), r34 SV-05: claims close at cend(e); then anyone may move what is left of e (P - Q,
// the shares of payers who never claimed and the rounding remainder) to the treasury, once
// R34 SV-04: the owner may return a foreign asset sent by mistake; never DERO, never the staked MAT. An over-send
// fails the run (SanityCheckExternalTransfers underflow), so only what the SC holds can leave.
```

## v3.1 changes (each: finding, line, PoC on the live source, regression on v3.1)

| finding | v3.1 rule (gt_service_v31.bas) | PoC (live, CONFIRMED) | regression |
|---|---|---|---|
| RA2-SV-01 / RA-1 (low): an equal commit height is decided by reveal order (live Notarize 120 refuses `d <= c`), so a premature reveal or an orphaned-and-re-mined commit block lets a copier that commits in the same block take the record by revealing first | Notarize 120-230: a strictly earlier commit takes the record (and clears `tie<doc>`); an EQUAL height by another signer makes the record CONTESTED: `by<doc>` = "" and `tie<doc>` = 1 (the timestamp `d<doc>` stays); the same signer cannot tie itself; a later commit is refused. The outcome no longer depends on the reveal order | TestR34cSvcV3TieByRevealOrderPoC: the first revealer (copier) holds the record, the victim's equal-height reveal refused | TestR34cSvcV31TieContested: both reveal orders end contested at 200; the strictly earlier commit 199 takes it back; self-tie refused |
| RA2-SV-02 / RA-2 (low): one minimum-fee Commit in the last block of an otherwise payer-less epoch makes W > 0, takes a known sponsor's whole subsidy (pay = P * w / W = P) and RefundSponsor is refused (live :60 `W != 0`) | A known sponsor's part pays out only when the epoch's total weight reaches `minw` (default 10,000 = 10 default fees; `SetMinW` 1..10^13 before Freeze; minw 1 = the v3 rule). `epool(e)` = P when W >= minw, else P - S. ClaimRebate 80 and Sweep 100-110 use epool; RefundSponsor 60 is allowed while W < minw. P - S is unchanged by a refund (both drop by the refunded amount), so a refund never changes a claimant's share | TestR34cSvcV3LastBlockSubsidyPoC: a 1,000-fee last-block Commit claimed 1,000,500; refund refused | TestR34cSvcV31SubsidyNeedsMinW: the sniper gets 500 (its own rebate), the sponsor refunds 1,000,000; at W = minw ten payers share the subsidy and the refund is refused; a below-minw Sweep leaves S refundable |
| RA2-SV-03 / RA-3 (info): SweepAsset has no nomat() (live 329-339): MAT attached to it is kept, is nobody's stake, and can never leave | SweepAsset 35: nomat() | TestR34cSvcV3SweepAssetNomatPoC: 10 MAT stranded | TestR34cSvcV31AssetGuards |
| RA2-SV-04 (info): SetMAT accepts the all-zero id (live 68-77); after Freeze nomat() sees every DERO deposit as "MAT" and refuses every Commit and Sponsor | SetMAT 35 refuses the zero id | TestR34cSvcV3SetMATZeroPoC | TestR34cSvcV31AssetGuards |
| RA-4 (info, owner path): an asset deposited before SetMAT (nomat() is 0 while mat is unset) and then named as mat is stranded (live SweepAsset 60) | SweepAsset 60-65 refuse the mat asset only AFTER Freeze. StakeMAT needs Freeze, so before Freeze no stake exists and the mat asset held is a stray | TestR34cSvcV3AssetBeforeSetMATPoC: 25 units stranded | TestR34cSvcV31AssetGuards: 25 returned before Freeze; after Freeze 40 staked MAT kept and SetMAT re-point refused |

## Independent audit round 1 (AUD1-S1..S4; fixed in the same new source, before any deployment)

| finding | v3.1 rule after the fix | regression / bound |
|---|---|---|
| AUD1-S1 (medium): the f - r part of every fee went to the treasury, which only the owner withdraws, so for the OWNER the fees that buy W >= minw came back in full and its capture of a known subsidy S netted S, not the stated bound | Commit 245-250: f - r is parked per epoch in `T<e>` (and the rebate parts summed in `F<e>`); nothing goes to the treasury at Commit. `settle(e)` runs exactly once, at the epoch's last claim (ClaimRebate 99) or its Sweep (100): when `epool(e) > F<e>` (the payers shared any subsidy: known sponsorship at W >= minw, anonymous sponsorship or a roll-in) `T<e>` is added to `burned` (DERO the SC keeps for ever; no entrypoint spends it), otherwise to the treasury. So a fee paid in a subsidised epoch costs every party, the owner included, its f - r, whatever the order of Commit and Sponsor (round 2 weakened this to a MIN(T<e>, epool - F<e>) burn, AUD2-S1; round 6 restored the whole burn, AUD6-S1) | TestR34cAud1SvcOwnerCaptureBounded: the owner's own capture nets 995,000 = the bound (treasury 0, burned 5,000, WithdrawTreasury refused); commits made before the sponsor arrives also burn; a no-subsidy epoch pays its 500 to the treasury. TestR34cAud1SvcSettleBySweep: the Sweep path burns. TestR34cSvcV31Random: burned == the model (sum of T of settled subsidised epochs) |
| AUD1-S2 (low): nothing tied minw to fee; fee 10,000 with the default minw 10,000 froze, and one last-block Commit took the subsidy (the RA2-SV-02 snipe) | Freeze 18: refused while `minw < 5 * fee * (100 + boost) / 100`, i.e. minw is at least five maximally boosted Commits (default 10,000 = 5 x 2,000 passes) | TestR34cAud1SvcMinWFeeBound: fee 10,000 freezes only at minw >= 100,000; the one-Commit snipe then gets its own 5,000 rebate and the sponsor refunds 1,000,000; boost 1000 needs 55,000 |
| AUD1-S3 (info): Commit accepted a 64-character h that was not lower-case hex: charged, weighted, never revealable | Commit 75: `HEX(HEXDECODE(h)) == h` (as gt_prize P6) | TestR34cAud1SvcUpperHexRefused: upper-case and non-hex refused, no epoch opened; the lower-case h commits and reveals |
| AUD1-S4 (info, ACCEPTED): a payer that tips W over minw takes a weight share of S | no change: minw is a threshold on the TOTAL weight; paying payers is the subsidy's purpose | TestR34cAud1SvcTipOverMinWBounded: the tipper gets exactly epool * w / W, the same 100,500 as each of the 9 honest payers |

## Independent audit round 2 (AUD2-S1, AUD2-S3, AUD2-P1; fixed in the same new source, before any deployment)

| finding | v3.1 rule after the fix | regression / bound |
|---|---|---|
| AUD2-S1 (low): settle burned ALL of `T<e>` whenever `epool(e) > F<e>`, so a 1-atomic Sponsor (anonymous at any W, known once W >= minw), or 1 atomic sponsored into a payer-less epoch and rolled in, burned the epoch's whole treasury share for 1 atomic + a tx fee | SUPERSEDED by AUD6-S1 (round 6): the MIN rule below let the owner's f - r come back; settle again burns all of T<e> and the dust grief is bounded by Sponsor 20 (>= one fee) instead. Round-2 rule, as it was: settle 5-80: the burn is `MIN(T<e>, epool(e) - F<e>)` (the subsidy the payers actually shared, at most the treasury share) and the rest of `T<e>` goes to the treasury. The AUD1-S1 bound holds: an owner capturing S alone pays the fees F + T, gets back epool = S + F and the treasury rest T - MIN(T, S), net MAX(0, S - T) <= S - minw * 100 / (100 + boost) * (100 - rho) / 100 | TestR34cAud2SvcDustSponsorBounded, TestR34cAud2SvcDustRollBounded and TestR34cAud2SvcOwnerCaptureSmallS now assert the round-6 rule (see AUD6-S1): a known 1 and 999 refused, one fee (anonymous, known or rolled in) burns T 5,000 and pays the payers +100 each; S 3,000 < T nets the owner -2,000 = S - n * (f - r). TestR34cAud1SvcOwnerCaptureBounded (S 1,000,000: burned 5,000, net 995,000) and TestR34cAud1SvcSettleBySweep (now burned 5,000 = all of T, AUD6-S1) unchanged in meaning; TestR34cSvcV31Random: burned == the sum of T<e> of settled subsidised epochs (AUD6-S1) |
| AUD2-S3 (info): Commit set `ml` = e for every staker, also one below minmat whose Commit got no boost, so its stake was locked for the epoch; minmat had no upper bound | Commit 255: `IF w == f THEN GOTO 290` (an unboosted Commit leaves `ml` unchanged; the lock exists only to stop a boosted Commit followed by a same-epoch unstake). SetParams 37: minmat <= 10^12 (as gt_prize v3.2) | TestR34cAud2SvcUnboostedCommitNoLock: minmat 10^12 + 1 refused; a 50-MAT staker (minmat 100) commits at weight 1,000 and unstakes in the same epoch; a 100-MAT staker commits at 2,000 and is locked until the next epoch |
| AUD2-P1 (info, ACCEPTED): an anonymous (ring > 2) Commit reverts at line 40 and the chain destroys its fee (a zero-signer revert is never refunded) | no contract fix is possible: a reverted call cannot pay anyone back, and there is no signer to pay. Stated below; client rule: every gt_cycle SC call and install is sent with ringsize 2 | KAT Q15 (static: one wallet 'transfer' site, two send sites, both ringsize 2; driven: Cycle.call with a stub wallet sends ringsize 2 with and without a deposit). The DVM simulator cannot replay it (it panics on an anonymous revert with a deposit, dvm/simulator.go) |

## Independent audit round 3 (AUD3-S1, AUD3-S2, AUD3-C1; fixed before any deployment)

| finding | v3.1 rule after the fix | regression / bound |
|---|---|---|
| AUD3-S1 (low): Freeze 18 tied minw to 5 boosted fees but ignored rho; SetParams accepts rho 100 with boost 0, where every Commit keeps f - r = 0, so a sniper buying W = minw got every fee back and netted the whole known subsidy (auditor PoC: rho 100 net 1,000,000, treasury 0, burned 0) | Freeze 19: refused unless `minw / wmax * (fee - fee * rho / 100) >= fee`, wmax = `fee * (100 + boost) / 100` (the largest weight one Commit can add). Reaching minw needs at least `minw / wmax` Commits and each keeps exactly `fee - fee * rho / 100` (Commit 120, 250), so a capture of a known subsidy costs at least one full fee that the capturer does not get back (settle burns it or the treasury keeps it). rho 100 never freezes; rho 99 (boost 0, fee 1,000) needs minw >= 100,000 | TestR34dAud3SvcRhoPricedCapture: Freeze refused at rho 100 (minw 10,000 and 10^13), rho 99 / minw 99,999 and rho 90 / minw 9,999; accepted at rho 99 / 100,000, rho 80 / 5,000, the default and rho 9 / boost 1,000 / 55,000. Measured captures of a known 1,000,000: default (rho 50, unboosted sniper) net 995,000 = price 5,000; rho 99 / minw 100,000 net 999,000 = price 1,000; rho 80 / minw 5,000 net 999,000 = price 1,000. On the round-2 source the first case fails (Freeze accepted) |
| AUD3-S2 (info): StakeMAT stored `ml` = the current epoch, so a fresh stake was locked for the rest of its epoch with no Commit (auditor PoC: staked at 1201, unstake refused at 1299) | StakeMAT no longer stores `ml` (old line 100 removed); UnstakeMAT 15 skips the lock when `ml<signer>` does not exist; Commit 260 creates `ml` = e on the first boosted Commit (was: GOTO 290 when `ml` did not exist, because StakeMAT had always created it). An unboosted Commit still locks nothing (AUD2-S3, line 255) | TestR34dAud3SvcStakeNoLockWithoutCommit: no `ml` after StakeMAT; unstake in the same block and at 1299 succeed; after a boosted Commit (weight 2,000, `ml` = 12) unstake is refused in epoch 12 and accepted at 1300. TestR34cAud2SvcUnboostedCommitNoLock now asserts the unboosted staker has no `ml` key (was `ml` = 12) |
| AUD3-C1 (low, PLAUSIBLE): an orphaned-and-re-mined Commit block lets a copier that saw doc and salt land a strictly earlier commit | client rule (no contract change), stated below: m2_epoch sends Notarize only once every Commit block is 8 deep | KAT IG5 of `harness/kat/test_gt_integrate_r34c.py`; KAT Q16 checks the wait precedes Notarize. The DVM simulator cannot reorg |

## Independent audit round 4 (AUD4-S1, AUD4-S2; no contract change)

| finding | v3.1 rule after the fix | regression / bound |
|---|---|---|
| AUD4-S1 (info): the stated invariant omitted burned and every unsettled T<e>, so it was false after the first Commit (auditor: held 1,000, formula 500) | sidecar corrected below to the formula the test checks (svcLiab31, dvm/r34c_service_v31_test.go): treasury + burned + every unsettled T<e> + the per-epoch terms. The code was right | TestR34dAud4SvcSidecarInvariant: one default 1,000 Commit at 200: held 1,000 == the corrected formula 1,000; the old formula gives 500; r.check31() holds |
| AUD4-S2 (info, ACCEPTED): SV-01 authorship holds per deployment only; a doc revealed on the live v3 SCID can be claimed on the new v3.1 SCID by a copier who commits there first | no contract fix is possible: the doc and salt are public once notarized on v3, and binding h to the SCID does not stop a copier from building its own h. Stated limit and client rule below | TestR34dAud4SvcCrossDeploymentBounded: the v3 record (victim, commit 200) is unchanged by the v3.1 calls; on v3.1 the copier (commit 202) is recorded and the victim's later Notarize refused; the victim's v3.1 loss = fee 1,000 - rebate 500 = 500, at most one fee. KAT Q17 (m2_epoch makes a fresh doc per Commit) |

## Independent audit round 5 (AUD5-S1; fixed in the same new source, before any deployment)

| finding | v3.1 rule after the fix | regression / bound |
|---|---|---|
| AUD5-S1 (low): in an unsubsidised epoch (epool = F<e>) settle returns all of T<e> to the treasury, which only the owner withdraws, so an owner Commit cost the owner only r minus its rebate share while its boosted weight took a share of the OTHER payers' rebate parts (auditor, default boost 100, 9 honest payers: n = 10 owner Commits -> honest rebate 327 instead of 500, owner extra 1,557 = honest loss; n = 200 -> 255, 2,205). The v3 header's no-wash condition bounds a payer's rebate by its own fee, not by the other payers' rebate parts, and the round-1 statement "holds for EVERY party, the owner included" covered only subsidised epochs | Commit 182/195: each payer's own rebate parts are summed in `f<e>:<signer>` (r = fee * rho / 100 per Commit, unboosted). ClaimRebate 80: `pp = epool(e) - F<e>`, the subsidy part only (known sponsorship at W >= minw, anonymous sponsorship, roll-ins; epool >= F<e> always, as P<e> = F<e> + every sponsorship + roll-ins and a roll or refund never takes F); it is shared by boosted weight as before (80-93, the 64-bit-safe path unchanged) and 94 adds the payer's own part. 99 settles with `epool(e) - Q<e>` (was pp). So every payer gets back exactly its own r per Commit plus its weight share of the subsidy, and the boost moves only subsidy: an owner's wash Commit pays f and gets back r (rebate) + f - r (treasury), net 0, and takes nothing from another payer. In a subsidised epoch the AUD1-S1 / AUD2-S1 burn and the capture bound are unchanged (the subsidy part is the same epool - F the burn already used) | TestR34dAud5SvcOwnerBoostWashBounded (the auditor's PoC as a regression): boost 100 / rho 50 and boost 1000 / rho 9 (minw 55,000), n = 10, 50, 200 owner boosted Commits: every honest rebate == r (500 / 90) == the no-wash baseline, owner extra 0, burned 0, the SC empty after the last claim and the withdrawal. On the round-4 source it fails at n = 10 (honest 327, owner extra 1,557, the auditor's numbers). TestR34dAud5SvcSubsidyStillBoosted (control): a known 1,000,000 at W 11,000: unboosted 500 + 90,909, boosted 500 + 181,818, burned 5,000, treasury 1 (rounding). TestR34cSvcV31Random: every paid claim lies in [own f<e>:<signer>, own + (epool - F) * w / W]. KAT Q18 (lines, econsim m2_rebate_share driven, 8 mutations) |

## Independent audit round 6 (AUD6-S1; fixed in the same new source, before any deployment)

| finding | v3.1 rule after the fix | regression / bound |
|---|---|---|
| AUD6-S1 (low): since AUD2-S1, settle burned only MIN(T<e>, epool(e) - F<e>) and sent the rest of T<e> to the treasury, which only the owner withdraws. In a subsidised epoch where the subsidy part epool - F<e> was no larger than the honest payers' own T_h the burn was complete without the owner, so the f - r of every owner Commit came back and its r came back as rebate: an owner Commit cost nothing, and its boosted weight took a share of the subsidy from the honest payers. The AUD1-S1 claim ("costs every party, the owner included, its f - r") and the capture bound below were false (auditor, S = 4,000 before 10 honest payers: n = 10 boosted owner Commits -> owner extra 2,670 = honest loss, stated bound -1,000; n = 200 -> 3,910 against -96,000) | settle 5-50: when the payers shared a subsidy (`epool(e) > F<e>`) ALL of T<e> is added to `burned` and the treasury gets 0 from T<e>; otherwise T<e> goes to the treasury (unchanged). So in a subsidised epoch the f - r of every Commit is non-recoverable for every party, the owner and any wallet it controls included (the contract cannot tell the owner's other wallets apart, so the rule cannot depend on the signer). The claim rule (ClaimRebate 80-94: own rebate parts + the subsidy part by boosted weight) is unchanged, so an honest payer's rebate is unchanged; only the owner's treasury share of a subsidised epoch moves to burned. Sponsor 20: a sponsorship below one fee is refused (was: only 0), which bounds the dust grief AUD2-S1 had fixed with the MIN rule (stated limit below). Why not keep a dust-safe burn: any rule that burns at most c x the subsidy leaves the owner's marginal f - r recoverable once the honest T_h >= c x the subsidy, which is exactly this finding (c = 1 was the MIN rule) | TestR34eAud6SvcOwnerSubsidisedWashBounded (the auditor's PoC with honest payers present; defaults and rho 9 / boost 1000 / minw 55,000; known and anonymous S 4,000 and 1,000,000; n = 1, 10, 200): baseline honest rebate = r + S / honest (900 at the defaults, the round-5 value: unchanged); owner extra <= S - n * (f - r) in every case (S 4,000: n = 10 -> -2,330 <= -1,000, n = 200 -> -96,090 <= -96,000); the honest rebate is identical when a rival that is not the owner makes the same Commits, and the owner's gain equals the rival's plus only the claim rounding remainder (R33 A13, at most 43 atomic measured); burned == T<e>. On the round-5 source it FAILS: 'owner extra 2670 > stated bound -1000 (honest each 633, baseline 900)'. TestR34eAud6SvcSponsorFloorGriefBounded (stated limit). TestR34cSvcV31Random: burned == the sum of T<e> over settled subsidised epochs; a known Sponsor below the fee (250 there) is refused. KAT Q19 (lines, model, regression, record, sidecar; 9 mutations) |

Invariants (TestR34cSvcV31Random, 2 seeds x 700 calls, minw 2,500): after every call DERO held == treasury + burned +
every unsettled T<e> (AUD4-S1; T<e> waits until the epoch's last claim or its Sweep) + for each
epoch (W = 0: P; 0 < W < minw: S + epool - Q while claims are open; W >= minw: P - Q while open) and MAT held == the
stakes; every record is the earliest revealed commit, contested when two signers hold that height (14 and 13 contested
docs, seeds 34 / 3401; pinned by the AUD7-S1 check in that test). Gas (TestR34cSvcV31Gas): Commit / Notarize (64-byte doc and salt, the tie path) within the limits.

## Independent audit round 7 (AUD7-S1; sidecar only, no contract change)

| finding | rule after the fix | regression / bound |
|---|---|---|
| AUD7-S1 (info): the Invariants paragraph above stated "16-18 contested docs per seed" for TestR34cSvcV31Random; the test measured 14 and 13 (seeds 34 / 3401) on the round-6 source and 14 and 12 at the round-2 merge, so the number was stale since the random walk changed after the phrase was written. The test asserted only that some contested doc exists | the paragraph states the measured "14 and 13 contested docs, seeds 34 / 3401"; no contract line changed (gt_service_v31.bas byte-identical) | TestR34cSvcV31Random now records the contested count per seed and FAILS unless the sidecar contains "(<seed 34> and <seed 3401> contested docs, seeds 34 / 3401;" (log: "AUD7-S1: sidecar states the measured (14 and 13 contested docs, seeds 34 / 3401;"); with the stale "16-18" or "14 and 12" put back it fails 'AUD7-S1: gt_service_v31.md does not state the measured ...'. the pin reads only the Invariants paragraph, so this row does not satisfy it. KAT Q20 (sidecar + test pin, 5 mutations) |

## Stated limits (no contract change; damage bounded by a test)

- RA-5 anonymous sponsorship: an anonymous Sponsor cannot be refunded (there is no signer to pay) and refusing it
  would be worse: a reverted call from an anonymous signer burns its deposit (SV-08). It rolls to the next epoch's fee
  payers (W = 0) or goes to this epoch's payers (W > 0, also below minw: it is in P - S). It never touches a known
  sponsor's refundable part. Bounded by TestR34cSvcV31AnonSponsorBounded.
- minw prices a capture, it does not forbid one: a party that buys W >= minw itself takes the subsidy S. Its net is
  at most S - price, price = n * (fee - fee * rho / 100) for the n >= minw / wmax Commits it needs (wmax = fee * (100 +
  boost) / 100; integer division as in the contract), i.e. the fees it must pay minus their rebate share. AUD3-S1:
  Freeze 19 refuses a setting whose lowest price minw / wmax * (fee - fee * rho / 100) is below one fee (rho 100 never
  freezes); measured prices in TestR34dAud3SvcRhoPricedCapture.
  Since AUD6-S1 this holds for EVERY party, the owner included, in a SUBSIDISED epoch, also when honest payers are
  present: the f - r part of every fee is burned (all of T<e>), never the owner's treasury, so n owner Commits add at
  most S - n * (f - r) to the owner's net, and they take from the honest payers exactly what the same Commits by any
  other payer would (TestR34eAud6SvcOwnerSubsidisedWashBounded). In an UNSUBSIDISED epoch the owner does get
  its f - r back through the treasury, and since AUD5-S1 that buys it nothing: there each payer receives exactly its
  own rebate parts (f<e>:<signer>) and only the subsidy part epool - F<e> is shared by boosted weight, so an owner
  wash nets 0 and every other payer keeps its r (TestR34dAud5SvcOwnerBoostWashBounded). Owner rule: size minw to the expected subsidy (Freeze enforces minw >= 5 boosted fees,
  AUD1-S2). Bounded in TestR34cSvcV31SubsidyNeedsMinW (net 995,000 = the bound for S = 1,000,000, minw 10,000, rho 50,
  unboosted) and, for the owner, TestR34cAud1SvcOwnerCaptureBounded.
- AUD5-S1 the MAT boost applies to the subsidy part only: an unsubsidised epoch pays every payer exactly its own rebate
  parts, boosted or not (the v3 header's "pool * weight / total weight" now reads: own rebate parts + (epool - F) *
  weight / total weight). The no-wash condition rho * (100 + boost) <= 10000 (SetParams 50) is kept; with the fix a
  payer's rebate exceeds its own rebate parts only by a subsidy share.
- AUD1-S4 minw is a threshold on the total weight, not on any one party's weight: once honest payers stand just below
  it, one more Commit unlocks S for all payers, the tipper included, each by weight share. That is the subsidy's
  purpose; no party receives more than its share (TestR34cAud1SvcTipOverMinWBounded).
- AUD1-S1 owner revenue: the treasury share of an epoch arrives when the epoch settles (its last claim, or the Sweep
  at cend(e)), not at Commit. Since AUD6-S1 the part burned is all of T<e> whenever the payers shared a subsidy
  (epool(e) > F<e>), and in an epoch without one all of T<e> goes to the treasury (AUD2-S1 in round 2 had cut the burn
  to MIN(T<e>, epool(e) - F<e>); AUD6-S1 superseded it). From a subsidised epoch only the claim rounding remainder and
  the shares nobody claimed by cend(e) reach the treasury.
- AUD6-S1 one-fee sponsorship (ACCEPTED): a sponsorship d >= one fee (Sponsor 20; below it is refused, and an
  anonymous one below it reverts and loses its deposit, SV-08, so the client sends at least the fee:
  `playbooks/gt_cycle.py m2_epoch` sponsors exactly `s['fee']`) makes its epoch subsidised, so the owner's treasury
  share T<e> of that ONE epoch is burned. No other party loses: the payers receive all of d on top of their own rebate
  parts, the sponsor gains nothing, and the next unsponsored epoch pays the treasury its whole T<e> again. The owner's
  loss is at most T<e> per sponsored epoch. A bound tighter than this is not possible without re-opening AUD6-S1: a burn
  capped at c x d leaves the owner's f - r recoverable once the honest T_h >= c x d. Bounded by
  TestR34eAud6SvcSponsorFloorGriefBounded: 1 and 999 refused; one fee 1,000 before 10 payers burns 5,000 = T<e>, each
  payer gets 500 + 100, the treasury +0, then +5,000 in the unsponsored epoch; with 50 payers 25,000 = T<e>, +20 each.
- AUD2-P1 anonymous call: any call from an anonymous signer (ring size > 2) that reverts loses its whole deposit and
  fee; the chain cannot refund a zero signer. Commit refuses the zero signer (line 40), so an anonymous Commit always
  loses its fee; Sponsor is the only deposit-carrying entrypoint an anonymous signer can use successfully (RA-5). Client
  rule: send every SC call with ringsize 2 (`playbooks/gt_cycle.py` Cycle.call and the install; KAT Q15).
- AUD2-S3 / AUD3-S2 stake lock: a boosted Commit locks the stake until the next epoch (at most one epoch); an
  unboosted Commit and StakeMAT itself lock nothing.
- RA-1 guessable doc: a doc an observer can guess from h (empty or short salt) can be committed by a copier in the
  same block as the victim; v3.1 then makes the record contested (not the copier's). Client rule: a random salt of
  32 hex characters (`gtlib.new_password()`), as `playbooks/gt_cycle.py m2_epoch` uses.
- RA2-SV-05 client rule: `h` must use the mainnet `dero1` form of the address (ADDRESS_STRING(SIGNER()) is always the
  mainnet form); `gtlib.service_commit_v3` applies `mainnet_form`, so a `deto1` wallet address on the sim still
  commits a revealable `h`.
- Unrefunded known sponsorship of a below-minw epoch stays refundable for ever (as a payer-less epoch's in v3).
- Reorg of a Commit block (audit round 3 AUD3-C1, PLAUSIBLE): a copier that saw doc and salt could land a strictly
  earlier commit if the victim's Commit block is orphaned. Client rule, no contract change: playbooks/gt_cycle.py
  m2_epoch sends Notarize only once every Commit's block is STABLE_LIMIT = 8 deep (config/config.go:79).
- AUD4-S2 cross-deployment authorship (ACCEPTED): a v3.1 record orders only the commits made on THIS SCID. A doc already
  revealed on the live v3 SCID (or anywhere else) is public and can be committed and notarized on v3.1 by anyone; the
  first committer on v3.1 is recorded there. The v3 record is not affected. Damage: the victim's v3.1 fee minus its
  rebate share (at most one fee), and a v3.1 record naming the copier. Client rule for the v3 -> v3.1 move: never
  re-notarize on v3.1 a doc revealed on v3; cite the v3 record for those docs. `playbooks/gt_cycle.py m2_epoch` makes a
  fresh doc per Commit (`gtlib.commit_num(time.time_ns(), ...)`), so it never re-notarizes a doc (KAT Q17). Bounded
  by TestR34dAud4SvcCrossDeploymentBounded.

## STORED KEYS (v3.1)

global: owner, fee, rho, boost, epoch, minmat, mat, frozen, treasury, ndocs, rw, minw, ver, le, burned. Per epoch e: W<e>,
P<e>, C<e>, Z<e>, Q<e>, S<e>, T<e> (unsettled treasury share), F<e> (sum of the rebate parts), R<e>, sw<e>; payer: w<e>:<signer>, f<e>:<signer> (its own rebate parts, AUD5-S1), z<e>:<signer>; sponsor: s<e>:<signer>; commit:
k<h><signer>; record: d<doc>, by<doc>, tie<doc> (only once an equal height occurred); stake: ms<signer>, ml<signer> (only after a boosted Commit, AUD3-S2).
