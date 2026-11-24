# gt_attest v4: design notes and comments

`gametheory/contracts/r34/gt_attest_v4.bas` is gt_attest **v4** (R34c). It is a NEW contract file and, when
installed, a NEW SCID. The live v3 source, `gametheory/contracts/gt_attest.bas` (installed on mainnet 2026-11-19,
SCID prefix a409fd99e526), is byte-identical to its install and is not changed. v4 is selected by an explicit version
flag: `--attest-version 4` on `playbooks/gt_cycle.py`, `playbooks/gt_playbook.py` and `playbooks/gt_watch.py --drill`
(`playbooks/gtlib.py` `ATTEST_SRC` / `attest_src`). Without the flag every tool installs and plays v3 exactly as before.

Every comment of v4 is in this file (D-GT-44, GT-B59). The source holds one comment line (line 1, a pointer here),
so the install pays for statements only: v3 needs 19,016 storage gas of the 20,000 cap (95.1 %), v4 needs 14,982
(74.9 %, 5,018 headroom (r6: the round-5 figure was stated as 14,981, measured 14,982; AUD-ATT4-R6-01, pinned by
`TestR34EAttestV4R6InstallGasStated`); 13,094 before the audit round 1 fixes, 14,865 before the round 2 fixes, 14,966 before the
round 3 fixes below, 14,997 before the round 4 fixes, 14,998 before the round 5 fix; to pay for round 3 the line-1
pointer was shortened again, round 4 replaced the two-branch juror payout by one exact loop, and round 5 shortened the
pointer to `./gt_attest_v4.md`, dropped Claim's `b` variable and replaced the unreachable Freeze window check, below), measured by `dvm/r34_install_cap_test.go`
`TestR34InstallCapEveryContract` (target 15,000) and `dvm/r34_attest_v4_test.go` `TestR34CAttestV3HeadroomPoC`
(<= 75 % of the cap).

## What changed from v3, and why

| Row | Finding (PoC on live v3) | v4 change | Regression on v4 |
|---|---|---|---|
| GT-B42 | RA1-01: on a revealed tie the claimant forfeited `tf(b)` with the ESCALATED `b = (g+1) cb`, the griefer `tf(cb)`: an honest claimant that a griefer ties burned 72 `tf(cb)` against the griefer's 16 over two cycles (`TestR34R3ReauditAttest1TieGriefRatioUnbounded`, 9:2) | Finalize line 257/264: every undecided outcome (a revealed tie AND no reveal) charges the claimant `tx = ceil(cb * slash / 100)` and each challenger the same `tx`, whatever the generation; `c<i>tf = c<i>tx = tx`; `burned += tx + n * tx`. The escalation of `b` on ReClaim is KEPT: it is what a REJECTION takes | `TestR34CAttestV4TieOneToOne` (16 ties: honest miner 1,600,000 = griefer 1,600,000, 1:1; the range then mints 1000 MAT), `TestR34CAttestV4EscalationKeptOnReject` (a rejected escalated claim loses its whole 2b) |
| GT-B43 | RA1-02 / RR2-02: `maxch = 32` slots; 32 claimant Sybils took every slot and locked the honest challenger out (`TestR34R3ReauditAttest1SlotFillResidual`) | No challenger cap (`maxch` and Challenge line 88 removed). Finalize no longer loops: it stores the due of every challenger `c<i>xr` (tie / no reveal: `cb - tx`; rejected: `cb + each`, `each = floor((floor(b/2) - fb0) / n)`, `fb0 = floor(floor(b/2) / 2)`, and each of the `n0` challengers of the first challenge block also `c<i>xf = floor(fb0 / n0)` (audit r1 + r2); upheld: 0) and adds `n * xr` to the global `owed`; each challenger PULLS it with the new entrypoint `ClaimChallenger(i)` (once: `c<i>xp<signer>`; no deposit; only after Finalize; only a challenger of claim i) | `TestR34CAttestV4UncappedChallengers` (40 Sybils, the honest 41st admitted, the rejection pulled by all 41, owed back to 0, conservation), `TestR34CAttestV4FinalizeGasFlat` and `TestR34DAttestV4R3FinalizeGasStated` (juror-less Finalize compute gas 468,400 with 1 and with 100 challengers, measured r34d; AUD-ATT4-R3-03) |
| GT-B44 | RA1-03 / RR2-04: the juror commit had no SCID, so a salt and index reused on two deployments disclosed the vote on the second (`TestR34R3ReauditAttest1CommitNotBoundToSCID`) | RevealVote line 120: the preimage starts with `HEX(SCID()) + ":"` (below) | `TestR34CAttestV4CommitBoundToSCID` (different commits across deployments; A's reveal does not open B; a v3-format commit is refused), `TestR34CAttestV4CommitVector` (the Go and Python helpers agree on a fixed vector) |
| GT-B59 | v3 installs at 95.1 % of the cap: no change fits | every comment moved here | `TestR34CAttestV3HeadroomPoC`, `TestR34InstallCapEveryContract` |
| GT-B60 | the M1 claim rule (does a final miniblock count?) was not stated anywhere | the rule below is stated here, in `mechanisms.json` M1, in the README §10a, and in v4 storage (`m1rule`, Initialize line 146); `ver` = 4 (line 149) | `TestR34CAttestV4Outcomes` (m1rule, ver), `TestR34WatchDrillV4`, KAT `harness/kat/test_gt_attest_v4_r34.py` AV4 |

## The M1 claim rule (GT-B60, settled)

**k counts the claimant key's NORMAL miniblocks in [from, upto]: header slots 0..8 of a 10-miniblock block (the
`miners` list of `DERO.GetBlock`). The final slot 9 does not count.**

Why (code evidence):

- A normal miniblock carries the miner's key: `KeyHash` = the hash of the miner address
  (`blockchain/miner_block.go` `ConvertBlockToMiniblock`, the `len(bl.MiniBlocks) < BLOCK_TIME - MINIBLOCK_HIGHDIFF`
  branch), and the consensus pays that key one share (`blockchain/transaction_execute.go`, the loop over
  `bl.MiniBlocks` that skips `mbl.Final`).
- The final miniblock's `KeyHash` is the block-header hash, not a key (the same function, `mbl.Final = true` branch).
  Slot 9 of the header `miners` list is filled from `Miner_TX.MinerAddress` (`cmd/derod/rpc/blockheader.go`
  `header_miners`), which is the assembling node's `--integrator-address` (`Create_new_miner_block(chain.integrator_address)`
  in `blockchain/miner_block.go`; the dev address by default). It names the node operator that integrated the block,
  not a miner: a node operator would be credited one "miniblock" per block its node assembles whoever mined it, and
  the dev default address would be credited for every node that left it unset.
- gt_pool (M5) already credits only non-final miniblocks for the same reason.

So the honest claim is `k = normal`. Since audit round 4 (AUD-ATT4-R4-02) the contract also refuses any k above
the rule's maximum by itself: `maxmb` = 9 = `BLOCK_TIME - MINIBLOCK_HIGHDIFF` (Initialize line 70, SetParams line 55
refuses `maxmb > 9`; consensus makes every block exactly 10 miniblocks, 9 normal, `blockchain/miniblocks_consensus.go`),
so Claim line 90 refuses `k > 9 * (upto - from + 1)`; the tools' parameter tables use 9 (`playbooks/gtlib.py`,
`playbooks/params_r32.json`, `harness/gametheory/gt_pipeline.py` enhancement). The tools apply it: `playbooks/gtlib.py` `m1_slots` (every slot but slot 9 of a
10-miniblock block), `playbooks/gt_cycle.py` `mined_range` / `mined_counts`, `playbooks/gt_playbook.py`
`count_miniblocks` (it used to count slot 9 too), `harness/gametheory/gt_external.py` `chain_counts` (normal, final and
unknown counted apart) and `b60_rule(k, counts, ver)`:

| decision | when | challenged |
|---|---|---|
| ok | k <= normal | never |
| unresolved | normal < k <= normal + unknown (an unresolved slot may be the key's) | never |
| final-band | v3 and older only (no `ver`; the rule was not stated when the claim was made): normal + unknown < k <= normal + final + unknown | never (an over-claim under the rule, reported, grandfathered) |
| over-claim | above that; on v4 (`ver` >= 4) every k > normal + unknown | yes, inside the window |

The outside claims c3 (k = 20 = 18 normal + 2 final) and c4 (k = 12 = 9 + 3) on the v3 gt_attest are final-band
over-claims by 2 and 3 under the rule; they are reported and not challenged, because v3 never stated the rule. On v4
the same shape is an over-claim (`TestR34WatchDrillV4`: the final-band claim is challenged and rejected).

## The juror commit (GT-B44)

    v4:  HEX(SHA256(HEX(SCID()) + ":" + ITOA(i) + ":" + ITOA(vote) + ":" + salt + ":" + ADDRESS_STRING(SIGNER())))
    v3:  HEX(SHA256(ITOA(i) + ":" + ITOA(vote) + ":" + salt + ":" + ADDRESS_STRING(SIGNER())))

`HEX(SCID())` is the lower-case 64-hex SCID of the v4 deployment (`dvm/dvm_functions.go` `dvm_scid` returns the raw 32
bytes, `dvm_hex` encodes them). `ADDRESS_STRING(SIGNER())` is the juror's address in its MAINNET form (dero1...), on
every network. Helpers: `playbooks/gtlib.py` `commit_vote(i, vote, salt, address, scid=<64-hex>)` (v4) and
`commit_vote(i, vote, salt, address)` (v3, unchanged); `dvm/r34_attest_v4_test.go` `at4CommitVote`. Fixed vector
(both): SCID = 32 bytes of 0x11, i = 7, vote = 1, salt = `s4lt`, address string `dero1qy-test-juror` ->
`edc7d86028c1b9ae4b164a1a1a40fe43900b71390dd67e917099efde77e6e695`.

## Audit round 1 (AUD-ATT4-R1-01..08)

An independent audit of v4 returned 3 low and 5 info findings. Each is fixed in this file with a regression in
`dvm/r34c_attest_v4_r1_test.go`, or ACCEPTED as a stated limit with a test that bounds it.

| ID | Finding | Disposition | v4 change | Regression / bound |
|---|---|---|---|---|
| AUD-ATT4-R1-01 (low) | the same mined range can be attested and minted on every deployment (v3 and v4) | FIXED for every range the older versions attested before the cutover; residual ACCEPTED (below) | `minfrom` (Initialize line 150, default 0; since r2 Freeze refuses 0 and SetMinFrom refuses `h > BLOCK_HEIGHT()`, AUD-ATT4-R2-02), new owner entrypoint `SetMinFrom(h)` (only before Freeze, so it is frozen with the rules), Claim line 45 refuses `from < minfrom`. Tools: `gtlib.attest_minfrom(v3 storage)` = one past every older `c<i>u`; `gtlib.check_cutover` refuses a lower minfrom; `gt_cycle.py --attest-version 4` calls SetMinFrom before Freeze and on mainnet requires `--attest-minfrom` and `--attest-v3-run` (the cutover is checked against the live v3 storage, read only), and checks `minfrom` after Freeze; `gt_watch.py --cross-run` reports a claim whose claimant attested an overlapping range on another deployment (`cross_attested`, alert `cross-deployment`) | `TestR34CAttestV4R1MinFrom` |
| AUD-ATT4-R1-02 (low) | an unpulled challenger due stayed in `owed` forever | FIXED | `cclaim(i, who)` (the body of ClaimChallenger) and new `ClaimChallengerFor(i, n)`: after the same timeout as ClaimJurorFor (`h + window + commitw + 11 * revealw`) anyone settles challenger n; the due goes to the challenger's address from `c<i>x<n>`, once (`c<i>xp<addr>`), owed falls by it | `TestR34CAttestV4R1ChallengerFor` |
| AUD-ATT4-R1-03 (low) | Sybil challengers dilute the honest challenger's reward on a rejection to `floor(b/2 / n)` -> 0 | FIXED (floor), residual stated; r2 changed slot 0 to the first BLOCK (AUD-ATT4-R2-01) | Finalize lines 400-435: `fb0 = floor(floor(b/2) / 2)` is reserved for the FIRST challengers: since r2 the `n0` challengers whose Challenge executed at the height of the first one (`c<i>h0`, `c<i>n0`) each get `c<i>xf = floor(fb0 / n0)`; the rest `floor(b/2) - fb0` is split equally over all n (`each`), the rounding to the treasury (burned since r3, AUD-ATT4-R3-01); `owed += n * (cb + each) + n0 * xf`; cclaim pays a first-block challenger `xr + xf`. With one challenger the payout is unchanged (`cb + floor(b/2)`) | `TestR34CAttestV4R1FirstChallengerFloor` (the honest first challenger alone in its block, 200 Sybils in the next: +251,243 atomic, >= b/4, was 2,487; the claimant group still loses >= b - floor(b/2)); `gt_watch` alerts `many-challengers` when `nx > 8` and `shared-first-block` when `n0 > 1` |
| AUD-ATT4-R1-04 (info) | MAT sent to the SC with any call was accepted and destroyed | FIXED | every public entrypoint (17) refuses `ASSETVALUE(SCID()) != 0`; the revert returns the MAT to the sender. `minted` is the GROSS mint (MAT sent elsewhere or burned by its holders is not subtracted) | `TestR34CAttestV4R1OwnMatRefused` (each entrypoint first with 1 MAT: reverts; then the same call without: succeeds) |
| AUD-ATT4-R1-05 (info) | the challenger list `c<i>x<n>` was written and never read | FIXED (used) | ClaimChallengerFor reads it (line 70) | `TestR34CAttestV4R1ChallengerListUsed` (a mutant without the STORE cannot settle) |
| AUD-ATT4-R1-06 (info) | a forced tie is a 1:1 war of attrition per cycle | ACCEPTED | none (the GT-B42 trade-off) | `TestR34CAttestV4TieOneToOne`, `TestR34CAttestV4R1TieWarBounded` (3 forced ties: each side burns 3 tf(cb), nothing minted, the escalated b at stake); `gt_watch` alert `repeated-ties` (>= 2 undecided claims of one claimant and range) |
| AUD-ATT4-R1-07 (info) | burned DERO stays in the SC; the owner collects the treasury (juror cuts, rounding) | ACCEPTED (narrowed in r34d: the challenger-split rounding is burned, the treasury keeps only juror cuts not paid to coherent jurors) | none | `TestR34CAttestV4R1BurnedAndTreasuryBounded` (no SEND reads `burned`; every read of `burned` is its own increment; the owner cannot withdraw above `treasury`) |
| AUD-ATT4-R1-08 (info) | carried: stake-majority bribery, last-revealer advantage, an unchallenged claim mints | ACCEPTED | none | `TestR34CAttestV4R1CarriedResiduals` (a 300,000-weight bribed majority upholds a false claim; the tally is public before the last reveal), `TestR34CAttestV4Outcomes` (unchallenged mint), `TestR34AttestJurorBriberyPE` (v3, the bribery cost) |

**MAT is per SCID.** Each gt_attest deployment (r32, r33, v3, v4) mints its OWN asset, the SCID of that deployment.
MAT of two versions is never one balance and must never be added as one: `gt_external.py` keeps `mat_by_scid` per
external and `external_mat_by_scid` in the summary (`external_mat` is a gross count over SCIDs, labelled so),
`miner_value.py` keeps `mat_by_scid` per label, `gt_contracts.py` totals one contract (one SCID) at a time.

## Audit round 2 (AUD-ATT4-R2-01..04)

An independent audit of the round-1 version returned 1 low and 3 info findings. All four are FIXED in this file with
a regression in `dvm/r34c_attest_v4_r2_test.go` (the auditor's PoCs turned around); each regression also plants the
defect as a source mutant and requires its own check to report it.

| ID | Finding | Disposition | v4 change | Regression |
|---|---|---|---|---|
| AUD-ATT4-R2-01 (low) | block templates order txs by fee per byte (`blockchain/mempool/mempool.go`, `blockchain/miner_block.go`), so a claimant that sees a watcher's Challenge in the mempool can execute Sybil challenges BEFORE it in the same block and take the whole slot-0 reserve; the R1-03 "pre-emption forces the dispute" argument had no cost then | FIXED (option b of the audit) | Challenge lines 147-155: the first challenge stores `c<i>h0 = BLOCK_HEIGHT()`; every challenge executing at that height sets `c<i>n0 = n + 1` (the first-block challengers are slots `0 .. n0-1`, contiguous). Finalize lines 402-403: `xf = floor(fb0 / n0)`; cclaim line 90 pays `xf` to every slot `< n0`. Order inside a block no longer matters | `TestR34CAttestV4R2SameBlockFrontRun` (3 Sybils executed before the watcher in its block, one more in the next block: watcher `cb + each + floor(fb0/4)` = profit 112,500 atomic at b = 1,000,000 (the slot-0-only rule: 50,000); the front-running slot 0 gets exactly the watcher's due; the later-block Sybil `cb + each`; claimant group loss 612,500 >= b - floor(b/2) = 500,000; the slot-0-only mutant is reported) |
| AUD-ATT4-R2-02 (info) | SetMinFrom took any h: an owner could freeze a v4 that refuses every Claim, and a Freeze without SetMinFrom left the R1-01 cutover to the tooling | FIXED | SetMinFrom line 37 refuses `h > BLOCK_HEIGHT()` (a cutover is one past a range already attested, never above the current height); Freeze line 19 refuses `minfrom == 0` (a deployment with no predecessor sets 1). Tools: `gtlib.minfrom_ok(minfrom, height)`; `gt_cycle.py` and `gt_playbook.py` set minfrom >= 1 on every v4 install and check the bound before sending | `TestR34CAttestV4R2MinFromBounded` (Freeze at minfrom 0, SetMinFrom(2^64-1) and SetMinFrom(height + 1) refused; a claim at minfrom accepted after Freeze; both guard mutants reported) |
| AUD-ATT4-R2-03 (info) | the sidecar gave the round-0 due `cb + floor(b/2 / n)` for a rejection | FIXED (documentation) | the GT-B43 row and the v3 notes below state `each = floor((floor(b/2) - fb0) / n)`, `fb0 = floor(floor(b/2) / 2)`, `floor(fb0 / n0)` to each first-block challenger | `TestR34CAttestV4R2SidecarEachFormula` (code due and sidecar text) |
| AUD-ATT4-R2-04 (info) | `c<i>inc` was written on every disputed Finalize and read by nothing (inherited from v3) | FIXED (the round-2 change ships with this install) | the three `STORE(p + "inc", ...)` removed (Finalize former lines 252, 317, 417) | `TestR34CAttestV4R2NoDeadIncKey` (no `c<i>inc` after a rejection, an upheld and an undecided Finalize; the source names no "inc") |

## Audit round 3 (AUD-ATT4-R3-01..04)

An independent audit of the round-2 version returned 1 medium (CONFIRMED) and 3 info findings. All four are FIXED in
this file with a regression in `dvm/r34d_attest_v4_r3_test.go` (the auditor's PoCs `TestR34CAuditAttestR3SelfJuryRecoversPool`
and `TestR34CAuditAttestR3DeadRzKey` turned around); each regression also plants the defect as a mutant and requires its
own check to report it.

| ID | Finding | Disposition | v4 change | Regression |
|---|---|---|---|---|
| AUD-ATT4-R3-01 (medium) | a claimant-owned juror that votes the truth on its own false claim is coherent and took back the juror pool `b - floor(b/2)`; a caught false claim cost only 0.53 % (99 front-running Sybils) to 25.27 % (no front-run) of b, so the bound "the claimant group loses at least `b - floor(b/2)`" was false; the same held for a griefer's yes-juror on an upheld claim (`lb - floor(lb/2)`) | FIXED (the audit's option: burn the loser part) | Finalize line 320 (upheld) `burned += lb - floor(lb/2)`, line 420 (rejected) `burned += b - xf * n0 - each * n`, `xf = floor(fb0 / n0)` (the loser part `b - floor(b/2)` AND the challenger-split rounding, which went to the treasury before); lines 322 / 422 `pot = floor((cw - cwin) * slash / 100)`: coherent jurors are paid ONLY from the escrow forfeited by incoherent or unrevealed jurors; the keys `c<i>pool` (and the tie's `c<i>pot`) are removed; jclaim line 420 sweeps `cuts - paid` to the treasury. Not the treasury for the burned part: the owner may be the claimant | `TestR34DAttestV4R3SelfJuryBound` (8 cases, below; the pool-to-pot mutant reproduces the audit's 0.52 % / 9.55 % / 25.27 % of b and is reported in 3 of the 3 Sybil cases); `TestR34CAttestV4UncappedChallengers`, `TestR34CAttestV4R1FirstChallengerFloor` and `TestR34CAttestV4R2SameBlockFrontRun` now each include a coherent claimant-owned juror `J` (its pay is 0 and the group loss is still >= `b - floor(b/2)`) |
| AUD-ATT4-R3-02 (info) | `c<i>rz` was written on the D-GT-41 restart and read by nothing | FIXED (the round-3 change ships with this install) | ReClaim former line 220 removed; the restart is `c<i>rc` set plus the new claim's `g == 0` and `b == cb` | `TestR34DAttestV4R3NoDeadRzKey` (8 juror-less ties to the restart: c7rc = 8, c8g = 0, no `c<i>rz`; the source names no "rz"; the mutant that writes it is reported) |
| AUD-ATT4-R3-03 (info) | this file stated the Finalize compute gas as 503,800; the test measures another figure | FIXED (documentation, from the measurement) | the GT-B43 row states the measured 468,400 (r34d: two STOREs left the tie path) | `TestR34DAttestV4R3FinalizeGasStated` (measures 1 and 100 challengers and requires this file to state that figure, not 503,800) |
| AUD-ATT4-R3-04 (info, PLAUSIBLE) | claims had no freshness bound and ReClaim no deadline, so a watcher had to check any range of any age at any time | FIXED | new key `maxage` = 50,000 blocks (Initialize line 151, about 10.4 days at 18 s, frozen at install); Claim line 75 refuses `BLOCK_HEIGHT() - upto > maxage`; ReClaim line 65 refuses after `c<i>h + window + commitw + 11 * revealw` (the settle-for timeout, 1,400 blocks with the defaults) | `TestR34DAttestV4R3Freshness` (a range 50,001 blocks old refused, exactly 50,000 accepted; ReClaim refused one block after the deadline, accepted at it; both guard mutants reported) |

**The rejection-loss bound, as the contract now guarantees it (AUD-ATT4-R3-01).** Let G be every key the claimant
controls: its challengers in any block, its jurors (coherent, incoherent, unrevealed) and the owner key (treasury).
On a rejection G loses at least `b - floor(b/2) - Cout`, where `Cout` is the escrow forfeited by jurors OUTSIDE G (an
outside juror that voted the lie or did not reveal). With every outside juror revealing the truth, `Cout = 0` and the
loss is at least `b - floor(b/2)`, whatever roles G owns. Why: `b - floor(b/2)` and the split rounding are burned, the
honest watcher's due is >= `cb`, and the only DERO a G juror can win is a share of forfeited escrow. The same bound
holds for a griefer group on an upheld claim with `lb - floor(lb/2)`, `lb = n * cb`. Measured with b = 1,000,000
(`TestR34DAttestV4R3SelfJuryBound`): 0 Sybils 1,000,000; 9 Sybils (front-run) 550,000; 99 Sybils (front-run) 505,000;
99 Sybils after the watcher 752,500; 9 Sybils + coherent, incoherent and unrevealed claimant jurors 553,636; 99 Sybils +
those jurors + an outside juror voting the lie (Cout = 20,000) 485,029 (>= 480,000); upheld, 4 griefer challengers +
a coherent griefer juror 4,000,000 (floor 2,000,000), and with the other roles and Cout = 20,000 3,980,029.

**The cost of the fix (stated).** Coherent jurors are no longer paid from the loser's bond: a decided dispute pays
them `floor((cw - cwin) * slash / 100)` pro rata, the escrow forfeited by the jurors who voted against the outcome or did
not reveal. When every juror votes the truth they get their escrow back and nothing more; the reward to vote exists only
when someone votes the lie, and the juror's own cost is the call fees. This is the price of a bound that a claimant cannot
buy back with its own jurors.

## Audit round 4 (AUD-ATT4-R4-01..02)

An independent audit of the round-3 version returned 2 info findings (both CONFIRMED, 0 medium+). Both are FIXED in
this file with a regression in `dvm/r34d_attest_v4_r4_test.go` (the auditor's PoCs
`TestR34DAuditAttestR1FallbackRoundingPoC` and `TestR34DAuditAttestR1MaxmbAboveRulePoC` turned around); each regression
also plants the defect as a mutant and requires its own check to report it. The auditor's refuted checks are kept as
`TestR34DAttestV4R4RefutedChecks`.

| ID | Finding | Disposition | v4 change | Regression |
|---|---|---|---|---|
| AUD-ATT4-R4-01 (info) | when `pot > (2^64-1)/w` the jclaim fallback paid `x/1e6 * floor(w*1e6/cwin) + ...`, which truncates `w/cwin` to 6 decimals: a coherent juror lost up to `pot/1e6` (6,166 atomic each in the auditor's 185-juror case) and the shortfall went to the owner's treasury (`cuts - paid`, +18,500 against the stated bound of 189) | FIXED (the audit's first option) | jclaim lines 150-177: one exact path for every pot, `pay = floor(pot / cwin) * w + floor((pot % cwin) * w / cwin)`, the last term by binary long multiplication over bits 30..0 of w (line 150 `m = 2^30`; line 155 `e = e % cwin * 2 + bit * (pot % cwin)`, line 160 `pay = pay * 2 + e / cwin`); `e < 3 * cwin`, so nothing wraps while cwin < (2^64-1)/3 (cwin is escrowed DERO, below the total supply), and w <= maxstake = 10^9 < 2^30 (Initialize line 110, the only STORE of `maxstake`; CommitVote lines 85-87 cap w). The old fast path `x * w / cwin` is gone (it computed the same value); ClaimJuror compute gas is 1,325,600 on the coherent path (of the 10,000,000 limit, `dvm/sc.go` line 241) | `TestR34DAttestV4R4FallbackExact` (A: the auditor's case, 3 coherent at maxstake, 185 unrevealed, slash 10; B: slash 100, 25 coherent of distinct weights, 30 unrevealed + 10 liars, where `(pot % cwin) * w > 2^64`; C: a small pot; every coherent juror paid exactly the big-integer `floor(pot * w / cwin)`, treasury gain <= one per juror plus one, conservation; the round-3 payout planted as a mutant is reported in A and B; the test also fails if maxstake reaches 2^30 or is stored twice) |
| AUD-ATT4-R4-02 (info) | `maxmb` = 10 (SetParams up to 100) admitted k no key can have under the M1 rule (9 normal miniblocks per block): k = 100 over 10 blocks was accepted and minted unchallenged | FIXED (the audit's first option) | Initialize line 70 `maxmb` = 9; SetParams line 55 refuses `maxmb > 9`; Claim line 90 then refuses `k > 9 * span`. Tools: `gtlib.PARAMS`, `params_r32.json` and the `gt_pipeline.py` generator use 9 (v3 accepts 9 too) | `TestR34DAttestV4R4MaxmbNormalSlots` (maxmb == `BLOCK_TIME - MINIBLOCK_HIGHDIFF` == 9; k = 100 over 10 blocks refused, k = 90 accepted and minted; SetParams maxmb 10 refused, 9 accepted; the Initialize-10 and SetParams-100 mutants both reported) |

## Audit round 5 (AUD-ATT4-R5-01)

An independent audit of the round-4 version (closure round 2) returned 1 info finding (CONFIRMED, 0 medium+). It is
FIXED in this file with a regression in `dvm/r34d_attest_v4_r5_test.go` (the auditor's PoC
`TestR34DAuditAttestR2ChallengeCapitalPoC` turned around); the regression plants three mutants and requires its own
check to report each. The auditor's refuted checks are kept as `TestR34DAttestV4R5RefutedChecks`. The aggregate
residual is a stated limit (ACCEPTED AUD-ATT4-R5-01, below).

| ID | Finding | Disposition | v4 change | Regression |
|---|---|---|---|---|
| AUD-ATT4-R5-01 (info) | a challenge must deposit exactly `cb = k * bond` from ONE key (Challenge line 70; no partial or pooled deposit) and Claim admitted k up to `maxmb * maxspan` = 9,000, so one false claim asked one watcher for 9,000 bonds (900,000,000 atomic at the Initialize bond, 18,000,000 at the mainnet bond 2,000) and minted unchallenged when no single watcher key held that much | FIXED per claim (the audit's option b: bound cb); the aggregate over many claims ACCEPTED | new key `maxcb` = 3,000,000 atomic (30 DERO; Initialize line 152, frozen at install, no setter); Claim line 130 refuses `DEROVALUE() > maxcb` (with `DEROVALUE() == k * bond` on the same line), so `cb <= maxcb` for every claim and a ReClaim keeps the claim's `cb`; Freeze line 18 refuses `bond > maxcb` (k = 1 is always claimable). Freeze line 18 used to re-check `window >= 200, commitw >= 50, revealw >= 50`: unreachable, because the only STOREs of those keys are Initialize lines 40-60 (200, 100, 100) and SetParams lines 80-100 after SetParams line 50 refused anything lower; the bounds stand there. The payout and the 1:1 deposit are unchanged. Tools: `gtlib.claim_k_cap(k, storage, bond)` cuts a claim to `floor(maxcb / bond)` miniblocks (an under-claim is honest; v3 storage has no `maxcb`, k unchanged), used by `gt_cycle.py` `claims` / `m1_claim` and `gt_playbook.py` `game_attest`; `gt_watch.py --free-atomic N` reports alert `challenge-capital` when the cumulative cb of the challenges due in one poll exceeds the watcher key's free DERO (`capital_alerts`) | `TestR34DAttestV4R5ChallengeCapitalBounded` (the k = 9,000 claim refused; k = `maxcb / bond` + 1 refused, k = `maxcb / bond` = 30 accepted with `c<i>cb` = maxcb; two cap-size false claims from two attacker keys, each challenged by a DIFFERENT watcher key depositing exactly maxcb, both rejected, 0 minted, owed 0; Freeze refused at bond = maxcb + 1, accepted at maxcb; mutants: the Claim cap removed, `maxcb` = 900,000,000, the Freeze check removed, each reported); `TestR34DAttestV4R4MaxmbNormalSlots` now uses a 3-block range (k = 30 refused by maxmb at cb = maxcb, k = 27 minted); KAT `harness/kat/test_gt_attest_v4_r34.py` AV4-R5 (claim_k_cap, capital_alerts) |

Why `maxcb` = 3,000,000: the largest honest claim on the mainnet table is k = 20 (`harness/runtime/gt_contracts_mainnet.json`,
k 4..20) = 40,000 atomic at bond 2,000, so the cap is 75 times that and an honest mainnet miner is not cut; at bond 2,000
a claim holds up to 1,500 miniblocks. The sim chain mines far more per key (k = 2,767 in
`harness/runtime/gt_cycle_sim_20261120T133309.json`); there the tools claim 1,500 and leave the rest unclaimed.

## Audit round 6 (AUD-ATT4-R6-01..03)

An independent audit of the round-5 version (closure round 3) returned 3 info findings (CONFIRMED, 0 medium+), all on
stated figures or wording of this file; the source is unchanged (install storage gas still 14,982). Each is FIXED here
with a regression in `dvm/r34e_attest_v4_r6_test.go` that MEASURES the figure on the simulator, requires this file to
state it, and requires the round-5 sentence to fail the same check (the auditor's PoCs turned around).

| ID | Finding | Disposition | Change | Regression |
|---|---|---|---|---|
| AUD-ATT4-R6-01 (info) | the header stated the v4 install storage gas as 14,981 (5,019 headroom); the install measures 14,982 (5,018). The round-5 commit message repeats 14,981 | FIXED (documentation) | header states 14,982 / 5,018 headroom (74.9 %) | `TestR34EAttestV4R6InstallGasStated` (parses "v4 needs G (P %, H headroom" and requires the measured G, 20,000 - G and P; the 14,981 / 5,019 sentence is reported) |
| AUD-ATT4-R6-02 (info) | the Watcher-capital limit said the challenge deposit is locked "at most window + commitw + revealw blocks, 400"; Challenge line 60 admits the claim height h and Finalize line 200 refuses `BLOCK_HEIGHT <= h + window + commitw + revealw`, so the lock is at least 401 | FIXED (documentation) | Stated limits, Watcher capital: the lock is at least the sum of the three windows plus one block (401 with the defaults) from a Challenge at the claim height, until the watcher itself calls Finalize | `TestR34EAttestV4R6ChallengeLockStated` (Challenge at h; ClaimChallenger refused before Finalize; Finalize refused at h + 400, accepted at h + 401 by the watcher; the stated 401 must equal the measured lock; the "at most" sentence is reported) |
| AUD-ATT4-R6-03 (info) | the storage list named `maxcb` as the largest bond of a claim (round-5 wording); maxcb caps the challenge bond `cb` (Claim line 130, kept by ReClaim) while the claimant bond `b` grows by `cb` on each ReClaim (line 110) while `g < maxrc` | FIXED (documentation) | `maxcb` is "the largest challenge bond `cb`"; `b` escalates to at most `(maxrc + 1) * cb` (24,000,000 atomic at `cb` = maxcb, maxrc = 7), then ReClaim line 200 resets it to `cb` | `TestR34EAttestV4R6ClaimBondStated` (a k = maxcb / bond claim, 7 juror-less ties and escalating ReClaims to c7b = 24,000,000 with c<i>cb = maxcb throughout; the 8th ReClaim refuses b + cb and resets to cb; the stated bound must equal the measured maximum; the round-5 wording is reported) |

## Entry points and storage (v4)

Entry points: `Initialize`, `SetParams`, `SetMinFrom` (r1), `Freeze`, `Claim`, `ReClaim`, `Challenge`,
`ClaimChallenger` (new), `ClaimChallengerFor` (r1), `Stake`, `Unstake`, `CommitVote`, `RevealVote`, `Finalize`,
`ClaimJuror`, `ClaimJurorFor`, `WithdrawTreasury`, `SweepAsset`. Internal: `mk`, `jclaim`, `cclaim` (r1).

New keys: `ver` (4), `m1rule` (the GT-B60 rule as text), `owed` (the sum of challenger dues not yet pulled),
`c<i>xr` (the due of each challenger of claim i), `c<i>xf` (r1: the first challenger's reserve on a rejection),
`c<i>xp<signer>` (pulled), `minfrom` (r1), `c<i>h0` / `c<i>n0` (r2: the height of the first challenge and the number of
challenges executed at it), `maxage` (r3: the oldest `upto` a Claim may name, 50,000 blocks), `maxcb` (r5: the largest challenge bond `cb`, so the largest
single challenge deposit, 3,000,000 atomic; the claimant bond `b` escalates to at most `(maxrc + 1) * cb` on ReClaim,
24,000,000 atomic at `cb` = maxcb and maxrc = 7, then ReClaim line 200 resets it to `cb`; AUD-ATT4-R6-03, pinned by
`TestR34EAttestV4R6ClaimBondStated`). Removed: `maxch`, `c<i>inc`
(r2), `c<i>rz` and `c<i>pool` (r3; `c<i>pot` is stored only on a decided dispute). Every other key and its meaning is as
in v3 (the v3 notes below).

Conservation (checked after every settle by `at4Conserve`): the SC holds `treasury + burned + owed + free stakes +`
the bonds and juror escrows of the claims still open or unsettled (since r3 no juror pool is held: it is burned at Finalize).

## Stated limits (v4)

- **Watcher capital (ACCEPTED AUD-ATT4-R5-01, the aggregate).** One challenge needs exactly `cb = k * bond` from one
  key (Challenge line 70), locked from the Challenge until Finalize (at least `window + commitw + revealw + 1` blocks,
  401 with the defaults, from a Challenge at the claim height, until the watcher itself calls Finalize, which is
  permissionless; Challenge line 60 admits the claim height h, Finalize line 200 refuses `BLOCK_HEIGHT <= h + window +
  commitw + revealw`, so a Challenge at h + d, d <= window, is locked at least 401 - d blocks, 201 at the last
  admitted height; AUD-ATT4-R6-02, pinned by `TestR34EAttestV4R6ChallengeLockStated`) and then pulled (ClaimChallenger). Since r5 `cb <= maxcb` = 3,000,000 atomic (30 DERO) per claim
  (Initialize line 152, Claim line 130, Freeze line 18), so ONE watcher key holding `maxcb` free DERO can challenge any
  single claim, and a larger false mint must be split into several claims, each of which a DIFFERENT key can
  challenge (pooling across claims). What stays: watchers TOGETHER must hold the sum of `cb` over every false claim
  open in one window; a false claimant with more free DERO than every online watcher together can still mint
  unchallenged (its bonds come back after `window` blocks, so the attack locks its capital but costs it only fees).
  Pooling inside ONE claim (partial deposits) is not offered: it would break the 1:1 tie rule (each party forfeits
  `tf(cb)`, GT-B42) and the GT-B43 bound `n * cb` <= the DERO deposited, both stated invariants. Bounded by
  `TestR34DAttestV4R5ChallengeCapitalBounded` (two cap-size false claims rejected by two watchers holding `maxcb`
  each); `gt_watch.py --free-atomic` reports `challenge-capital` when the challenges due exceed the watcher's free DERO.
- **Sybil dilution of the challenger reward (GT-B43 + AUD-ATT4-R1-03, bounded).** Slots are unlimited, so an honest
  challenger is never locked out, but the claimant's Sybils can still challenge their own false claim to take a
  pro-rata part of `floor(b/2) - fb0`. Bounds (`TestR34CAttestV4UncappedChallengers`,
  `TestR34CAttestV4R1FirstChallengerFloor`, `TestR34CAttestV4R2SameBlockFrontRun`, `TestR34DAttestV4R3SelfJuryBound`): on
  a rejection the claimant group loses at least `b - floor(b/2) - Cout` (burned since r3, so neither its challengers nor
  its own coherent jurors can take it; `Cout` = escrow forfeited by outside jurors, 0 when they all reveal the truth;
  AUD-ATT4-R3-01) whatever the number of Sybils and the roles it owns; a
  challenger ALONE in the first challenge block gets `cb + fb0 + each >= cb + floor(b/4)` whatever the Sybils that
  follow in later blocks. "First" is the first EXECUTED block, not the first submitted tx: inside one block the
  template orders txs by fee per byte, so the `n0` challengers of the first block share `fb0` equally
  (`floor(fb0 / n0)` each, AUD-ATT4-R2-01). A claimant that front-runs a watcher with m Sybils in the watcher's block
  takes m/(m+1) of `fb0`, never all of it, and pays a deposit per Sybil. The residual, net of fees: a challenger in a
  later block gets `cb + floor((floor(b/2) - fb0) / n)`, which falls toward 0 as n grows, and pays two tx fees
  (Challenge, ClaimChallenger), so with many Sybils it can be a small net loss (fees not measured on mainnet; an
  estimate). A claimant can take the whole `fb0` only by challenging its own claim in a block BEFORE any watcher; that
  forces the dispute (no unchallenged mint) and still burns `b - floor(b/2)` on a rejection. A Sybil cannot be told
  apart from an honest challenger on chain, so no contract rule removes the dilution; `gt_watch.py` reports
  `many-challengers` (`nx > 8`) and `shared-first-block` (`n0 > 1`).
- **Cross-deployment attestation (AUD-ATT4-R1-01, residual ACCEPTED).** `minfrom` stops v4 from minting a range an
  older version attested before the cutover. The live v3 is frozen and cannot be closed (its source is the on-chain
  code), so a miner can still claim a NEW range (at or above the cutover) on v3 AND on v4; the DVM cannot read another
  SC's storage, so v4 cannot refuse it. Both claims may be true; each mints its own asset (per SCID). `gt_watch.py
  --cross-run` reports such a pair (`cross-deployment`); no tool adds MAT across SCIDs.
- **Forced ties (AUD-ATT4-R1-06, ACCEPTED).** A false claimant whose juror Sybil matches the honest revealed weight
  (weights are public) can force a tie every cycle at `tf(cb)` plus fees; the watcher pays the same `tf(cb)`, and
  nothing is minted while it keeps challenging. More honest juror stake breaks the tie; `gt_watch.py` reports
  `repeated-ties`. Bounded by `TestR34CAttestV4R1TieWarBounded`.
- **Burned DERO and the owner's treasury (AUD-ATT4-R1-07, ACCEPTED, inherited from v3; narrowed in r3).** `burned` stays
  in the SC for ever (no SEND path reads it); since r3 it also takes the loser part of every decided dispute and the
  challenger-split rounding. The treasury, which the owner may withdraw, collects `cuts - paid` of each dispute: on a
  decided one only the ceil/floor rounding between the forfeited escrow and the pot (at most one atomic unit per juror
  plus one; since r4 every coherent share is exactly `floor(pot * w / cwin)` for every pot, AUD-ATT4-R4-01), on an undecided one the cuts of the unrevealed jurors, so the owner gains from juror non-participation on
  ties only; it can never withdraw `burned`, `owed`, stakes or open bonds (`TestR34CAttestV4R1BurnedAndTreasuryBounded`).
- **Freshness (AUD-ATT4-R3-04).** A watcher must be able to check any range whose `upto` is at most `maxage` = 50,000
  blocks old, and a tied claim can be re-opened only up to `c<i>h + window + commitw + 11 * revealw`; a chain of
  ReClaims keeps one range open as long as each link is re-opened in time (the GT-B42 tie war). A miner that has not
  claimed a range within 50,000 blocks of its end cannot claim it on this deployment (stated cost).
- **Uint64 range of `n * cb` (GT-B43).** With no cap, `n * cb` (upheld) and `n * (cb + each)` (rejected) are bounded
  by the DERO actually deposited: every challenger deposits `cb` (Challenge line 70), so `n * cb` <= the DERO the SC
  holds <= the total DERO supply, far below 2^64 atomic. The simulator credits deposits without debiting senders, so
  this bound holds on chain, not in an unbounded simulator loop.
- **A tie burns the same from both sides (GT-B42).** A tie cannot tell the honest side from the griefer, so the rule
  is 1:1: each party forfeits `tf(cb)`; with n challengers the challenging side pays `n * tf(cb)`. A false claimant
  who forces ties with its own juror also pays only `tf(cb)` per tie (not the escalated `tf(b)` of v3); what it
  cannot escape is the escalated `b` on a rejection, and ReClaim still escalates `b` by `cb` per generation up to
  `maxrc = 7`, then restarts the range (D-GT-41).
- Carried from v3 (unchanged; AUD-ATT4-R1-08 ACCEPTED, `TestR34CAttestV4R1CarriedResiduals`): a party whose stake
  exceeds the honest weight decides a dispute (GT-B4, `TestR34AttestJurorBriberyPE`); DVM storage is public, so weights cannot be hidden and the last juror to reveal sees
  the tally (RR2-04 part 2); an unchallenged claim mints after `window` blocks, so MAT integrity needs a watcher online
  in every window (GT-A09; `playbooks/gt_watch.py`); the DVM cannot read headers, so a claim is bound to real mining
  only by the challenge game (GT-A17).

## v3 design notes (inherited; the v3 source keeps its own header)

The rest of the v3 header applies to v4 unchanged, except where the table above changes it: the claim and challenge
windows, `window >= 200`, `commitw >= 50`, `revealw >= 50` (R34-AT-03/AT-06); the juror escrow `min(free stake,
maxstake)` per dispute (R33 A02, R34-AT-04); coherent jurors split `pot = (loser bonds not paid to the winning parties)
+ floor(incoherent escrow * slash / 100)` pro rata, incoherent or unrevealed jurors lose `ceil(slash %)` of their
escrow, the last juror's ClaimJuror sweeps the rest to the treasury (R33 A13; v4 r3: the loser bonds are BURNED at Finalize and
`pot = floor(forfeited escrow * slash / 100)` only, AUD-ATT4-R3-01), and after the reveal window plus 10
reveal windows anyone may settle a juror (`ClaimJurorFor`); the outcomes (yes > no upheld: the claimant gets b back,
half of `n * cb` and `k * reward` MAT; no > yes rejected: each challenger is owed `cb + each`, `each = floor((floor(b/2) - fb0) / n)`, and
each of the `n0` first-block challengers also `floor(fb0 / n0)`, `fb0 = floor(floor(b/2) / 2)` (v4 audit r1 + r2; v3
paid `cb + floor(b/2 / n)`), nothing is minted; yes == no undecided); ReClaim(i) re-opens the same [from, upto, k] once per undecided claim with
`b' = b + cb` up to `maxrc = 7`, then restarts with `b = cb`, `g = 0` (D-GT-41; v3 also stored `rz = 1`, dropped in v4 r3; v4 r3: only
until `c<i>h + window + commitw + 11 * revealw`); `SweepAsset` returns a
foreign asset sent by mistake, never DERO and never MAT (R34-AT-05); rules are frozen by `Freeze()` before the first
claim; `Initialize` runs once and never for an anonymous signer (R33 A01, A12); an entrypoint that expects no DERO
refuses a deposit (R33 A13); parameters are bounded so no product of parameters can wrap Uint64 (R33 A15).

Function comments moved from the v3 source (verbatim, v3 line numbers):

    131 // r34 v3: store claim nc for SIGNER(): claimant bond b, challenge bond cb, ReClaim generation g; returns 0
    151 // R34-AT-01 + RA1: the claimant of an undecided claim i (status 4) re-opens exactly the same [from, upto, k] once,
    152 // posting the escalated bond b + cb (cb unchanged), while generation g < maxrc; the new claim gets the next index
    153 // and a fresh window. D-GT-41: at g >= maxrc the range restarts (deposit cb, b = cb, g = 0, rz = 1 on claim i).
    154 // lc is not touched.
    349 // r33 verify (liveness): settle juror `who` of dispute i (the body of ClaimJuror); returns 0, or 1 to revert
    392 // r33 verify (liveness): a juror who never claims must not lock the dispute's treasury share; after the reveal window
    393 // plus 10 reveal windows anyone may settle juror k (its pot share goes to the juror, its stake stays the juror's)
    416 // R34-AT-05: a foreign asset sent with any call is credited to the SC and no other path sends it; the owner may
    417 // return it. Never DERO (the zero hash) and never this SC's own token (MAT). An over-send fails the run
    418 // (SanityCheckExternalTransfers underflow), so only what the SC holds can leave.

New in v4:

    ClaimChallenger(i): the challenger of a settled claim i (status >= 2) pulls its due c<i>xr once (c<i>xp<signer>);
    no deposit; owed falls by the due; a due of 0 (upheld) only marks the pull. Each challenger of the first
    challenge block (slot < c<i>n0) also gets c<i>xf (a rejection only; r2).
    cclaim(i, who): the body of ClaimChallenger for challenger `who`; returns 0, or 1 to revert.
    ClaimChallengerFor(i, n): after the reveal window plus 10 reveal windows anyone may settle challenger n of claim i
    (its due goes to the challenger, never to the caller).
    SetMinFrom(h): owner only, before Freeze, h <= BLOCK_HEIGHT() (r2): the lowest `from` a Claim may name (the
    cutover above every range an older gt_attest attested). Freeze refuses minfrom == 0 (r2).
    Challenge(i): the first challenge stores c<i>h0 = BLOCK_HEIGHT(); a challenge at that height sets c<i>n0 = n + 1 (r2).
    Every public entrypoint: IF ASSETVALUE(SCID()) != 0 THEN GOTO 900 (the SC's own MAT would be destroyed).

## Before any mainnet install

v4 is implemented and tested in the DVM and on the tools; it is NOT installed. An install is a main-session step:
an independent re-audit loop to 0 open medium+ (D-GT-37 bar), the sim pre-flight of the main flow
(`playbooks/gt_playbook.py all --network sim --attest-version 4`), then the user's start.
