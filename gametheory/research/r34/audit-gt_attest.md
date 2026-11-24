<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 independent security audit: gametheory/contracts/gt_attest.bas

- Source audited: `gametheory/contracts/gt_attest.bas` (340 lines) at repo HEAD `758b9097`. The clone's copy is byte-identical (`diff -q` → same).
- Last code commits on the file: `49029b67` (R33 A01..A17 fixes) and `2d433432` (ClaimJurorFor liveness) (`git log -- gametheory/contracts/gt_attest.bas`).
- Deployment status: the fixed gt_attest has **not** been installed on mainnet. The mainnet attest calls on record are in `harness/runtime/gt_cycle_mainnet_20261115T102653.json`, `..._20261116T011609.json`, `..._20261116T050315.json` and `..._20261116T090416.json`. All four predate the fix. The 2026-11-18 cycle made 0 attest calls. The rft states that the R32 SCIDs are retired (rft lines 301, 472, 722). So every finding below is pre-deployment, and every fix is a source change followed by a fresh install. No live SCID needs patching.
- Clone: `<scratch>/r34/clones/audit-gt_attest`
- Branch: `r34-audit-gt_attest`
- Commit: `b11a0614`
- PoC file: `dvm/r34_audit_gt_attest_test.go`. It adds tests only, with no DVM, gas or chain change, so it is NON-CONSENSUS under D-21.
- Run: `nice -n 15 go test ./dvm -run 'R34Audit|R32GTAttest|R33Audit|R33VerifyAttest' -count=1 -v` → 42 PASS, `ok github.com/deroproject/derohe/dvm 3.9s`.

## 1. DVM semantics used (checked in code, not taken from the R33 audit)

| topic | behaviour | where |
|---|---|---|
| entrypoints | Only names that start with an upper-case ASCII letter can be called. So `jclaim(i, who)` is internal, and a caller cannot pick `who`. | dvm/dvm.go:354-371 |
| SIGNER() | Returns `Chain_inputs.Signer`, the raw 33-byte key (zero bytes for ring > 2). | dvm/dvm_functions.go:307-310; dvm/sc.go:189 |
| IS_ADDRESS_VALID | `DecodeCompressed` of the argument. Zero bytes give 0 (see the PoC anon check). | dvm/dvm_functions.go:324-340 |
| SEND_DERO / SEND_ASSET | An amount of 0 is a no-op and an invalid address panics. Sends are only queued. | dvm/dvm_functions.go:377-432; dvm/dvm_store.go:138-144 |
| own token | "an SCID can generate it's token infinitely": SEND_ASSET of `SCID()` skips the overflow and underflow checks, so MAT minting can never revert. DERO over-sends make the call fail. | dvm/simulator.go:203-232 |
| commit / revert | Writes and transfers are applied only when the result is Uint64 0; otherwise they are discarded. | dvm/sc.go:281-291 |
| gas | 10,000,000 compute per call; storage limit = min(fee, MAX_STORAGE_GAS). | dvm/sc.go:241-254 |
| RANDOM | gt_attest never calls RANDOM, BLID, TXID or BLOCK_TIMESTAMP (grep of the .bas), so grinding does not apply. | gt_attest.bas |

## 2. Re-check of the R33 claimed fixes (code read + test run in this clone)

| R33 id | claim | status in the current code | evidence |
|---|---|---|---|
| A01 | Initialize runs once | HOLDS | line 27 `EXISTS("owner")`; TestR33AuditA01ReinitByAnyone PASS; an anonymous Initialize is refused (TestR34AuditAttestReplayAndAnon) |
| A02 | juror stake is escrowed per dispute | HOLDS | lines 171-180 (w = st, st := 0), release at 299/310; TestR33AuditA02StakeReuse PASS |
| A07 | several challengers; undecided refunds and mints nothing | HOLDS AS CODED, but with two side effects: R34-AT-01 (free veto) and R34-AT-02 (8 Sybils fill all slots) | lines 86-88, 124, 245-295 |
| A08 | commit bound to the juror and to i | HOLDS | line 200; TestR33AuditA08CommitCopy PASS; replaying a commit on another claim is refused (TestR34AuditAttestReplayAndAnon) |
| A09 | long window on deployments | NOT ENFORCED (R34-AT-03) | SetParams 57-58 checks only > 0; playbooks/gt_cycle.py:159-160 |
| A11 | minstake > 0 and weight > 0 | HOLDS | lines 57, 90; TestR33AuditA11ZeroWeightDivZero PASS |
| A12 | no anonymous owner | HOLDS | line 28; TestR33AuditA12AnonymousSigner PASS |
| A13 | refuse DERO where none is expected; remainders go to the treasury | HOLDS for DERO; foreign assets are not covered (R34-AT-05) | lines 29, 53, 74, 153, 165, 190, 213, 312, 322, 334; treasury 259, 306 |
| A15 | bounded parameters | HOLDS: b ≤ 1000·100·10^12 = 10^17, n·b ≤ 8·10^17, k·reward ≤ 10^11, x·w guarded at line 293 | TestR33AuditA15Bounds, TestR33VerifyAttestBounds (scaled pay ≤ exact) PASS |
| A17 | claims not bound to mining | design residual, unchanged | TestR33AuditA17ClaimsUnbound PASS |
| verify | ClaimJurorFor liveness | HOLDS | lines 320-330; TestR33VerifyAttestLivenessSilentJuror PASS |

Accounting, worked by hand for each Finalize path with deposits of (n+1)·b:
- **Undecided:** returns (n+1)·b (lines 260-285).
- **Upheld:** the claimant gets b + ⌊n·b/2⌋ (lines 325, 500); the pool n·b − ⌊n·b/2⌋ goes to jurors or the treasury.
- **Rejected:** the challengers get n·(b + each); the treasury gets ⌊b/2⌋ − each·n; the pool is b − ⌊b/2⌋. The sum is (n+1)·b.
- **Juror pot:** the pot is pool + ⌊inc·slash/100⌋, and it is ≤ pool + Σ⌈w·slash/100⌉ = pool + cuts. So `pool + cuts − paid` (line 306) cannot underflow.

TestR33AuditConservationAttest, TestR33VerifyAttestOutcomes and TestR33VerifyAttestRandom pass. Line numbers and GOTO targets were checked by a static scan: every function's line numbers rise strictly and are unique, every target exists, every IF has the form `IF … THEN GOTO n`, no ELSE is used, and every function ends in `900 RETURN 1`.

Measured gas, taken from the TestR33VerifyAttestBounds/vote1 log at maxima of 8 challengers, 4 jurors and the parameter bounds:

| entrypoint | compute | share of 10M limit | storage gas |
|---|---|---|---|
| Finalize | 633,400 | 6.3 % | 155 |
| ClaimJuror | 397,400 | 4.0 % | 125 |
| CommitVote | 352,400 | 3.5 % | 281 |

Every entrypoint is O(1) except Finalize, which is O(maxch). Storage per call stays far below 20,000.

## 3. Findings

### R34-AT-01 (medium, CONFIRMED): free veto of honest claims through the "undecided" refund, made permanent by `lc`
- **Where:** Finalize lines 235-245 (when yes == no, every bond is refunded and nothing is minted). Claim lines 100-110 and 230 (`lc` blocks the same range forever). CommitVote line 60 (see AT-06).
- **PoC:** `TestR34AuditAttestFreeVeto`.
  - **Part A:** an honest 10-miniblock claim is challenged at h + window and no juror shows up. Finalize gives status 4 and `minted` 0. The griefer gets its bond of 1,000,000 back. The miner's re-Claim of the same range reverts.
  - **Part B:** the claimant defends with its own juror (weight Y = 300,000, voting yes). The griefer reads `c1w<addr>`, which is public, stakes exactly Y and votes no. The 1:1 tie refunds everything, neither juror is slashed (jclaim line 125 → 250), and nothing is minted.
  - Result: the griefer's net DERO is 0 over both claims, and the honest miner lost 2,000 MAT.
- **Impact:** the only cost of vetoing an honest claim is tx fees and locked capital. Before A07, a 0:0 tie went to the claimant. The A07 fix moved the free option from the false claimant to the griefer. Because a vetoed range can never be re-claimed, honest miners lose that MAT for good. A juror quorum is rare on mainnet: a disputed claim needs a third wallet (rft line 99, lesson at line 612).
- **Fix (contract, pre-deployment):**
  - On status 4, restore the claimant's `lc` (store `lc` as the previous value before line 230 and put it back at line 290), so the claim can be retried.
  - Make an undecided challenge cost something: a challenger forfeits `slash`% of b to the claimant on yes == no, while the claimant's bond is still refunded.
  - Optionally, require a minimum revealed weight (a quorum) before any refund-tie, and let a tie with revealed weight favour the status quo (refund) only above that quorum.
  - Regression test: the PoC must then show the griefer paying at least slash% of b and the claimant able to re-claim.

### R34-AT-02 (low, CONFIRMED): 8 Sybil challengers fill every slot
- **Where:** Challenge lines 86-88 (`maxch` = 8, first come first served) and Finalize lines 400-450.
- **PoC:** `TestR34AuditAttestSlotFill`. The claimant's 8 Sybils take all the slots and the honest challenger reverts. An honest juror rejects the false claim. Each Sybil receives b + b/16, so the claimant group put in 900,000 and got back 850,000: its penalty is b/2 instead of b, and the honest challenger earns 0.
- **Impact:** R33 A07 states that "one Sybil challenge cannot shut out an honest challenger". That holds for 1 to 7 Sybils, not 8. The outcome is still decided by the jurors, so the severity is low.
- **Fix:**
  - Raise maxch. Finalize uses 633,400 compute at 8, so 32 is well inside 10M at roughly 75k per extra SEND plus line costs; UNVERIFIED until measured.
  - Or pay challengers by pull (a `ClaimChallenger` call) so Finalize becomes O(1) and maxch can be large.
  - Or pay the challenger bonus only to challengers that are not linked to the claimant. That cannot be checked on chain, so the slot count is the lever.

### R34-AT-03 (medium, CONFIRMED; deployment config): the A09 mitigation (a long window) is not enforced
- **Where:** SetParams lines 57-58 accept window, commitw and revealw ≥ 1. playbooks/gt_cycle.py:159-160 forces `window=20, commitw=10, revealw=10` on `--fast`/`--plan`. The mainnet attest records (the four 2026-11-15/16 files above) all show window 20. Meanwhile mechanisms.json M1 and params_r32.json say mainnet uses 200/100/100.
- **PoC:** `TestR34AuditAttestNoWindowFloor`. With window = 1, a claim of 100,000 miniblocks at a bond of 1 atomic each mints 100,000,000,000 MAT two blocks after the claim. It is refused one block after.
- **Fix:**
  - Add a floor in SetParams, e.g. `IF window < 200 || commitw < 50 || revealw < 50 THEN GOTO 900`. Mainnet only; the floor values are a proposal.
  - Make gt_cycle.py refuse the fast windows for `attest` when `--network mainnet` and the fixed contract is used.
  - Add a regression test with window 1 → revert.

### R34-AT-04 (info, CONFIRMED): maxstake caps only the free stake
- **Where:** Stake line 70 checks `s + DEROVALUE()`, but the escrow (`c<i>w<addr>`) is not counted, and jclaim lines 299/310 credit `st + w`.
- **PoC:** `TestR34AuditAttestMaxstakeBypass`. One address ends with st = 2·10^9 and votes with weight 2·10^9, twice maxstake.
- **Impact:** small. Sybils make a per-address cap meaningless anyway. The scaled-pay product `w*1000000` at line 296 needs w > 1.8·10^13 atomic to wrap, which is unreachable in practice; UNVERIFIED against the live supply.
- **Fix:** cap at commit, `w = min(st, maxstake)`, leaving the rest free. Or document maxstake as per-deposit.

### R34-AT-05 (low, CONFIRMED): foreign assets sent with any call are stuck
- **Where:** no entrypoint reads ASSETVALUE. A13 covers DERO only.
- **PoC:** `TestR34AuditAttestForeignAssetStuck`. 1,782 units of a foreign token sent with Stake, Claim and Finalize are held by the SC, and no code path sends them out.
- **Impact:** user error only.
- **Fix:** DVM-BASIC cannot enumerate incoming assets. Add `SweepAsset(asset String, amount Uint64)`, owner-only, refusing `asset == SCID()` and the zero hash. The post-run underflow check (simulator.go:223) stops an over-send. Or document it.

### R34-AT-06 (low, CONFIRMED): the juror commit deadline is anchored on the claim height, not the challenge height
- **Where:** CommitVote line 60 (`h + window + commitw`). `c<i>vh` is stored at Challenge line 110 and never read (grep: line 127 is its only occurrence).
- **PoC:** inside `TestR34AuditAttestFreeVeto`. After a challenge at h + window (c0vh = 220), a juror arriving at 231 is refused, so jurors had only commitw = 10 blocks.
- **Impact:** a late challenge leaves jurors a short commit window, which feeds AT-01.
- **Fix:** commit deadline = max(h + window, vh) + commitw, with the reveal and Finalize windows shifted the same way. Or remove the dead `vh` store, which saves 10,000 compute and a few storage gas.

### Checked and found safe (REFUTED or N/A)
- **Access control:** SetParams, Freeze and WithdrawTreasury compare against `LOAD("owner")`. Params are frozen one-way (line 17). The owner can withdraw only `treasury`, which is credited only from forfeits, remainders and cuts (259, 306).
- **Double claim:** the `z` flag is set before any SEND (line 100), and the state changes 0→1→2/3/4. The `nz == nj` sweep runs exactly once. ClaimJurorFor of an already-claimed juror reverts on the `z` check.
- **Re-entrancy:** there are no cross-SC calls, and transfers are applied after return (sc.go:281-284).
- **Division by zero:**
  - `/n` at line 405 only when s == 1, which implies n ≥ 1.
  - `/cwin` only when r == win ≠ 2, which implies cwin ≥ w ≥ minstake ≥ 1.
  - `/w` at line 293 only for committed jurors with w ≥ 1.
- **Underflows:**
  - `upto - from` comes after `upto < from` (line 50).
  - `cw - yes` and `cw - no`: cwin is a subset of cw.
  - Unstake and WithdrawTreasury are bounded by the stored balance.
- **Commit-reveal:**
  - The hash binds i, vote, salt and ADDRESS_STRING(SIGNER()), so copying or replaying fails (PoC).
  - The salt sits between fixed-format fields, so the string is unambiguous.
  - A non-hex 64-character commit only hurts its own sender.
- **Storage-key collisions:**
  - Every suffix is a letter, letters+digits or letter+33-byte key.
  - `c<i>` followed by a letter cannot alias `c<i'>`, because a digit cannot be a suffix start.
  - `c<i>x<n>` cannot alias `c<i>xi<addr>`, because ITOA has no 'i'.
- **Anonymous (ring > 2) callers:** Stake, Claim, Challenge, CommitVote, Unstake, WithdrawTreasury and Initialize all revert with an unchanged balance (PoC). Finalize and ClaimJurorFor are open to anyone by design.
- **DoS:** there are no unbounded loops (Finalize ≤ maxch), and the measured maxima are listed in §2.
- **RANDOM grinding:** not used.
- **Replay across rounds:** `nc` only ever increases, and no reset is possible after A01.
- **Selective or last reveal:** tallies and weights are public, so a party with a majority of the weight can choose its outcome. That is the stated A07/A17 residual (a bribed or Sybil juror majority), not a new finding. AT-01 shows that the tie variant of it costs 0.
- **Block-proof parsing:** N/A for gt_attest (no proofs; that is gt_pool).

## 4. Existing tests per area (`go test ./dvm -run 'R33'` names plus R32)
- **Access / Initialize / anonymous:** TestR33AuditA01ReinitByAnyone, TestR33AuditA12AnonymousSigner, TestR33VerifyAttestAccess, TestR32GTAttestGuards.
- **Juror escrow / stake reuse:** TestR33AuditA02StakeReuse.
- **Challenge slots / tie:** TestR33AuditA07SelfChallenge, TestR32GTAttestNoJurorsUpholds.
- **Commit binding:** TestR33AuditA08CommitCopy.
- **Windows:** TestR33AuditA09UnchallengedWindow (upper bound only), TestR33VerifyAttestBounds.
- **Div-by-zero / minstake:** TestR33AuditA11ZeroWeightDivZero.
- **Deposits / treasury:** TestR33AuditA13Deposits.
- **Overflow bounds / scaled pay:** TestR33AuditA15Bounds, TestR33VerifyAttestBounds.
- **Unbound claims:** TestR33AuditA17ClaimsUnbound.
- **Conservation:** TestR33AuditConservationAttest, TestR33VerifyAttestOutcomes, TestR33VerifyAttestRandom.
- **Liveness:** TestR33VerifyAttestLivenessSilentJuror.
- **Outcomes:** TestR32GTAttestHonestUnchallenged, TestR32GTAttestFalseClaimRejected, TestR32GTAttestHonestChallengedUpheld.
- **Not covered before R34:**
  - the free veto through an undecided outcome, and `lc` after a veto (AT-01);
  - a full Sybil slot fill followed by a rejection (AT-02);
  - a window floor (AT-03);
  - stake above maxstake (AT-04);
  - foreign assets (AT-05);
  - `vh` and the late-challenge commit squeeze (AT-06).

## 5. Classification (D-21)
- Every proposed change is in contract source (`gametheory/contracts/gt_attest.bas`), to be installed as a NEW SCID. None changes DVM or blockchain semantics.
- They are **NON-CONSENSUS**: every node executes any contract identically. The DVM interpreter, gas tables and chain code are untouched.
- Because no fixed gt_attest is deployed yet, the fixes can land before the first mainnet install of v2.
- The PoC commit adds only `dvm/r34_audit_gt_attest_test.go`.
