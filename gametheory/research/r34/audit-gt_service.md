<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 independent security audit: gametheory/contracts/gt_service.bas

- Scope: `gametheory/contracts/gt_service.bas` (231 lines) at repo HEAD `758b9097`. Last change to the file: `2d433432`
  (the R33 verify fixes: no-wrap share, claim deadline, Sweep). The clone's copy is byte-identical (`cmp`).
- DVM semantics read: dvm/dvm.go (entrypoint rule 360-370, GOTO/IF 710-770), dvm/dvm_functions.go (SIGNER 307,
  IS_ADDRESS_VALID 324, SEND_DERO 377-396, SEND_ASSET 398-432, DEROVALUE/ASSETVALUE 434-456), dvm/sc.go (deposits
  credited before run 209-215, compute limit 10M 241, storage cap 247-254, commit/discard 281-291),
  dvm/dvm_store.go:88-135 (LOAD costs max(1, len/10); STORE costs len(value) only, **key bytes are not charged**),
  blockchain/transaction_execute.go:411-422 (revert refunds to the extracted signer).
- PoC file (clone): `dvm/r34_audit_gt_service_test.go`, branch `r34-audit-gt_service`, commit
  `894d24b2`.
- Run: `cd <clone> && nice -n 15 go test ./dvm -run 'R34AuditSvc' -count=1 -v` → 8/8 PASS (0.273 s).
- D-21: every change proposed below is a **contract** change (a new .bas, redeployed). None touches DVM or chain
  code. The PoC file is tests only (NON-CONSENSUS).

## 0. What is deployed (read-only RPC, height 7,922,801)

`DERO.GetSC` (code + variables, current topoheight) on the two gt_service SCIDs recorded in the private run
state files (`r32-mainnet-cycle`, `r32a-mainnet-ladder`):

| instance | code == current .bas | code sha256 (prefix) | has R33 markers | balance | frozen | ndocs |
|---|---|---|---|---|---|---|
| r32 cycle | no | 242f6607… (5,226 B) | no | 0 | 1 | 0 |
| r32a ladder | no | 242f6607… (5,226 B) | no | 0 | 1 | 0 |

The current file hashes to 3bdce779… (8,467 B). Both on-chain instances run the **R32** code (the code that
had GT-A01) and hold **0 DERO**, so nothing is at risk there today. I found no R33-code gt_service SCID in the run
state files. Whether one exists elsewhere is UNVERIFIED. The audit below is therefore of the code that R34 would
deploy. Downloaded JSON: `scratchpad/r34/dl/audit-gt_service/sc_*.json`.

## 1. Re-check of the earlier audit's service findings (code, not conclusions)

| id | claim | holds? | evidence |
|---|---|---|---|
| GT-A01 | Initialize runs once | YES | .bas:19 `EXISTS("owner")`; TestR33AuditA01ReinitByAnyone, TestR33AuditA01ServiceReinitEpochDrain PASS |
| GT-A12 | no anonymous owner | YES | .bas:20; TestR33AuditA12AnonymousSigner PASS (anonymous install refused, anonymous SetParams/Freeze/Initialize refused) |
| GT-A10 | W=0 pool rolls forward | YES | .bas:89-102; TestR33AuditA10ServiceSponsorStuck, TestR33VerifyServiceRollLiveness PASS. Consequence: SV-06 |
| GT-A13 | no stray DEROVALUE; remainder → treasury | YES for DERO | every non-deposit entrypoint has `DEROVALUE() != 0 → 900` (.bas:7,15,25,15,150,165,178,207,218); remainder .bas:98-99. Not for other assets: SV-04 |
| GT-A15 | bounds, no wrap | YES | .bas:35 (fee ≤ 1e12, epoch ≤ 1e7, boost ≤ 1000); share .bas:84-93 (the r33-verify fix); TestR33VerifyServiceBounds, TestR33AuditA15Bounds PASS. The scaled path is ≤ the exact share (proof in §3) |
| GT-A16 | submitter recorded | YES, but it creates SV-01 | .bas:95; TestR33AuditA16Submitter PASS |
| r33-verify liveness | claim deadline + Sweep | YES | .bas:35, 217-231; TestR33VerifyServiceLivenessSilentPayer, TestR33VerifyServiceSweepGuards PASS |
| Freeze one-time | YES | .bas:66 |

Command (clone): `go test ./dvm -run 'TestR32GTServiceRebate|TestR33AuditA01…|TestR33VerifyService' -count=1 -v` → all
17 tests (+3 Random subtests) PASS, 1.606 s.

## 2. Findings

No critical or high findings. Severity = impact × who can trigger it. Every CONFIRMED finding has a PASSING PoC
that shows the behaviour on the current code.

### SV-01 (medium, CONFIRMED): a front-runner becomes the recorded author of someone else's document
- Location: .bas:111-114 (first writer wins, `by`+doc = SIGNER()).
- Mechanism: SC_CALL arguments travel in plaintext SCDATA (dvm/sc.go:221-232 reads them by name). A copier who sees
  the pending `Notarize(doc)` and is mined first is stored as `by`+doc. The victim's tx reverts at .bas:112 and its
  deposit is refunded (transaction_execute.go:416), but the tx fee is lost. Before R33 the front-run only denied
  service (GT-A16, info). Since A16 records the signer, the copier now also holds **on-chain proof of authorship**,
  which is the service's whole product. The copier also gets ordinary rebate weight for the document.
- PoC: `TestR34AuditSvcFrontRunAttribution`. by<doc> equals the copier's raw key, the victim's call reverts, and the
  copier's claim pays out. Conservation holds (drain ends at 0). The mempool-visibility step is a chain property
  that the simulator does not model; the PoC shows the on-chain outcome.
- Fix (new contract, CONSENSUS-free): commit-reveal. `Commit(h)` stores `c`+h = (SIGNER, height) where
  h = SHA256(doc + ":" + ADDRESS_STRING(SIGNER()) + ":" + salt). `Reveal(doc, salt)` at least 1 block later checks
  the commit belongs to SIGNER, and records `by`+doc only if no earlier **commit height** exists. Binding the address
  into h stops commit copying (the same lesson as GT-A08). Charge the fee at Commit.

### SV-02 (low, CONFIRMED): before Freeze the owner can take staked MAT by swapping `mat`
- Location: .bas:53-61 (SetMAT is repeatable before Freeze), 148-162 (StakeMAT has no `frozen` check), 164-173
  (`ms`+signer counts units of **whatever** `mat` is when it is read).
- PoC: `TestR34AuditSvcSetMATSwapTheft`.
  1. Before Freeze: mat = X, and u1 stakes 100 X.
  2. The owner calls SetMAT(Y), stakes 100 Y, then SetMAT(X).
  3. In the next epoch the owner calls UnstakeMAT(100) and receives u1's 100 X, then calls Freeze.
  4. u1's UnstakeMAT now reverts (the SC holds 0 X), and 100 Y is stranded.
- Impact: only users who stake before Freeze are exposed, and staking then gives no benefit (Notarize needs
  frozen). Freeze, the advertised anti-rug, hides the swap afterwards.
- Fix: in StakeMAT, `IF LOAD("frozen") == 0 THEN GOTO 900`. Alternatively make SetMAT one-time
  (`IF STRLEN(LOAD("mat")) != 0 THEN GOTO 900`).

### SV-03 (low, CONFIRMED): minmat = 0 makes the boost permanent with zero stake
- Location: .bas:36-48 (minmat is not bounded below), 72-77 (`boosted` = EXISTS(ms) && ms ≥ minmat).
- PoC: `TestR34AuditSvcMinmatZeroPermanentBoost`. With minmat = 0, u1 stakes 1 MAT, unstakes it, and notarizes
  with weight 2000 against u2's 1000 while holding ms = 0. The same token can then pass a lifetime boost to any
  number of addresses, one per epoch. This defeats the `ml` lock (§3).
- Fix: in SetParams require `minmat >= 1`, or in `boosted` require `LOAD("ms"+a) > 0` as well.

### SV-04 (low, CONFIRMED): non-DERO assets sent to any entrypoint are stuck for ever
- Location: only .bas:153 reads ASSETVALUE, and only for `mat`. dvm/sc.go:209-215 credits every incoming asset to the
  SC before the run.
- PoC: `TestR34AuditSvcStrayAssets`. MAT sent with Notarize (40), Sponsor (30), ClaimRebate (20) and
  WithdrawTreasury (10) all succeed. The SC then holds 100 MAT with Σms = 0, and no path sends it out, while the
  DERO side drains to 0. (The same applies to any other asset.)
- Impact: user error only. This is GT-A13's DERO fix not extended to assets.
- Fix: in every entrypoint except StakeMAT, `IF ASSETVALUE(LOAD("mat")) != 0 THEN GOTO 900` (when mat is set).
  Other assets cannot be enumerated in DVM-BASIC, so state in the page that they are unrecoverable.

### SV-05 (low, CONFIRMED, owner parameter): epoch = 1 gives a 10-block claim window, and unclaimed rebates go to the owner
- Location: .bas:40-41 (epoch ≥ 1), 179-180 (claims in [(e+1)·epoch, (e+11)·epoch)), 217-229 (Sweep → treasury),
  205-212 (owner withdraws).
- PoC: `TestR34AuditSvcShortClaimWindow`. With epoch = 1, u1's 500 rebate is swept 11 blocks after the fee (about
  3.3 min at 18 s/block) and withdrawn by the owner. The mainnet cycle used epoch = 40, a 400-block (about 2 h) window
  (record harness/runtime/gt_cycle_mainnet_20261118T050346.json `params.service.epoch`). The owner sets the window
  before Freeze, and it is visible on chain.
- Fix: in SetParams require `epoch >= 100`, or make the claim window a fixed number of blocks (for example ≥ 4,800,
  about 1 day) instead of 10 epochs.

### SV-06 (low, design, CONFIRMED): a rolled sponsor pool goes to whoever notarizes first in the next active epoch
- Location: .bas:89-102, 137-146.
- PoC: `TestR34AuditSvcRollSnipe`. Sponsor 1,000,000 lands in epoch 2, which has no payer. In epoch 5 a single
  1,000-unit Notarize rolls the pool in and collects 1,000,500. TestR33AuditA10ServiceSponsorStuck already shows the
  same 48 epochs later (u1 gets 100,500). The child-rft text says sponsor money is "competed for", but in a quiet
  service there is no competition: one minimum fee wins it all. A sponsor who funds a quiet epoch is subsidising
  whoever acts first, not the miners it meant to reward.
- Fix options (contract, non-consensus):
  1. A sponsor-chosen refund: store `sp`+e = SIGNER (when not anonymous); a W = 0 pool is reclaimable by its sponsor
     after the epoch.
  2. Split the rolled pool over the next K epochs (P/K each).
  3. Cap the rebate per payer at k × own fees.

### SV-07 (info, CONFIRMED by formula): rounding on the scaled share path
- .bas:90-93 (scaled path): every claimant is rounded down by up to about pp/1e5, and the remainder goes to the
  treasury with the last claim (.bas:99). A claimant below 1e-5 of W gets **0** on that path. The PoC
  (`TestR34AuditSvcScaledPathRounding`, formula mirror `svPay`) pays 0 where the exact share is 92,233,720. That
  needs a pool of 1.8e16 atomic units; r33_verify.md:188 records that the scaled path needs weight above the total
  supply. On mainnet it is unreachable. Proof that pay ≤ the exact share: pay = ⌊pp/1e5⌋·sh + ⌊(pp mod 1e5)·sh/1e5⌋
  ≤ pp·sh/1e5, and sh ≤ wt·1e5/ww in both branches (line 92: wt/(⌊ww/1e5⌋+1) < 1e5·wt/ww). So Σpay ≤ P and line 99
  cannot underflow.

### SV-08 (info, PLAUSIBLE): an anonymous Sponsor that reverts loses its deposit
- Sponsor accepts ring > 2 callers by design. If it reverts (before Freeze, or with deposit 0 plus assets), the
  refund goes to the extracted signer. With no signer, the funds go to the zero key and are burned
  (transaction_execute.go:416-420; GT-A12 notes that "the burn is destroyed"). Not testable in the simulator.
  Suggestion: the wallet/playbook should refuse an anonymous Sponsor to an unfrozen SC.

## 3. Checked and found safe (with the reason)

| area | result |
|---|---|
| Access control | SetParams/SetMAT/Freeze/WithdrawTreasury: `LOAD("owner") != SIGNER()` (.bas:37,54,64,206), with owner = raw 33-byte SIGNER (.bas:22). Raw compared to raw, so no SIGNER/ADDRESS_RAW mismatch. The contract takes no address argument. `boosted`/`epopen`/`roll` are lower case and so not callable (dvm.go:369). |
| Initialize | once (.bas:19), not anonymous (.bas:20), no deposit (.bas:7). There is no InitializePrivate and no UPDATE_SC_CODE. |
| Overflow/underflow | r = f·rho/100 ≤ 1e14. w ≤ 1e12·1100/100 = 1.1e13 per call. W can only wrap after more than 1.6e6 maximum-fee calls, so it is economically impossible. treasury − amount is bounded (.bas:208). ms − amount is bounded (.bas:168). P − Q ≥ 0 (§SV-07). No division by zero: epoch ≥ 1 (.bas:40), ww ≠ 0 (.bas:75), wt ≥ fee ≥ 1, ww/1e5 + 1 ≥ 1. |
| Wrapped arguments | `(e+1)·epoch` and `(e+11)·epoch` wrap for huge e and pass the timing guards, but `w`/`C` keys for such an e cannot exist (e = H/epoch). TestR34AuditSvcCheckWrapArgsAndGas: ClaimRebate and Sweep are refused for e ∈ {2^64−1, 2^64−11, 2^64−6, 2^64/100+1}. |
| Deposit accounting (DERO) | P + treasury = fees + sponsor. Liability = treasury + Σ(W=0: P; Z<C: P−Q). Checked after every call in TestR33VerifyServiceRandom (3 × 700 calls) and in my 5 svRun PoCs, all ending in drain() = 0. |
| Double claim | `z`+k is set before SEND (.bas:94-100). SENDs are applied after return (dvm/sc.go:281-286), and there are no cross-SC calls, so there is no reentrancy. After the deadline, Sweep sets Q = P and `sw` (one-time). Claims stop at (e+11)·epoch, which is exactly where Sweep becomes callable, so they never overlap. |
| Claim before epoch end | `(e+1)·epoch > H → refuse` (.bas:179), so W and P are final when the first claim runs. The only later writer of P(l) is roll, and only when W(l) = 0, when nobody can claim. |
| State machine | Notarize and Sponsor only when frozen. Params, mat and epoch are immutable once frozen, so the epoch index is stable. |
| Anonymous callers | Notarize (.bas:108) and StakeMAT (.bas:152) refuse. ClaimRebate/UnstakeMAT have no record for the zero key. WithdrawTreasury needs the owner. Sponsor is open by design (SV-08). |
| MAT boost lock | `ml` = the epoch of the last stake or notarize (.bas:159, 280). UnstakeMAT needs a later epoch (.bas:167), so one stake boosts one address per epoch. Broken only by SV-03 (minmat = 0). |
| No-wash | rebate/fee ≤ rho·(100+boost)/10000 · F/W ≤ 1 (.bas:43). The sole payer gets exactly P = f·rho/100 < f. |
| Key collisions | Keys: owner, fee, rho, boost, epoch, minmat, mat, frozen, treasury, ndocs, le, W/P/C/Z/Q/R/sw+e, ms/ml+S, w/z+e+":"+S, d+doc, by+doc. `by…` vs `boost`: the second byte differs. No other key starts with `d`. Signer keys end in a fixed 33-byte suffix. No collision. |
| GOTO/IF | Every IF has the form `IF … THEN GOTO n` (dvm.go:738-770). Every target exists in its function (Initialize 900; boosted 40; epopen 80; roll 80, 90; Notarize 160, 190, 290, 900; ClaimRebate 90, 93, 94, 100, 900; Sweep 70, 100, 900). `&&`/`||` are not short-circuit, but every operand is total (no LOAD of a missing key). The literal 18446744073709551615 parses with ParseUint (dvm.go:948). |
| Gas | All entrypoints are O(1). Notarize with a 64-byte doc at fee cap 20,000: compute 694,800, storage 231 (TestR34AuditSvcCheckWrapArgsAndGas). Keys are not charged storage gas (dvm_store.go:126-132), so each Notarize writes about 130 key bytes for free. That is a DVM-wide property (CONSENSUS, not changeable); the fee is the only brake on state growth. |
| RANDOM / timestamp / block proof | Not used (grep of the .bas: no RANDOM, BLOCK_TIMESTAMP, BLID, TXID). The block-proof checks do not apply (they are gt_pool's). |
| Replay across epochs | Rebate keys include e. Doc keys are global (a doc is recorded once, for ever). |
| Height ordering | Side blocks' txs are ignored (blockchain.go:984-986, 1369-1398). That executed BLOCK_HEIGHT never decreases in topo order is UNVERIFIED. roll returns without change when le ≥ e (.bas:94), but a lower-height Notarize into an already-ended epoch would change W after claims started. |

## 4. Existing tests per area (`go test ./dvm -run 'R3[23]'`)

| area | tests |
|---|---|
| Initialize / owner / anonymous | TestR33AuditA01ReinitByAnyone, TestR33AuditA01ServiceReinitEpochDrain, TestR33AuditA12AnonymousSigner, TestR33VerifyServiceAccess |
| params bounds / no-wash | TestR32GTServiceRebate, TestR33VerifyServiceAccess, TestR33AuditA15Bounds, TestR33VerifyServiceBounds |
| deposits (DERO) / remainder | TestR33AuditA13Deposits, TestR33AuditConservationService |
| conservation / double claim / random sequences | TestR33VerifyServiceRandom (seeds 33, 3301, 3302) |
| roll / liveness / sweep | TestR33AuditA10ServiceSponsorStuck, TestR33VerifyServiceRollLiveness, TestR33VerifyServiceLivenessSilentPayer, TestR33VerifyServiceSweepGuards |
| submitter | TestR33AuditA16Submitter |
| **not covered before R34** | front-run attribution (SV-01), SetMAT swap (SV-02), minmat = 0 (SV-03), stray assets (SV-04), claim window vs epoch (SV-05), snipe (SV-06), wrapped e args |

## 5. Recommended gt_service v3 (contract-only, redeploy; the R32 SCIDs hold 0)
1. Commit-reveal notarization bound to ADDRESS_STRING(SIGNER()) (SV-01).
2. StakeMAT only when frozen, or a one-time SetMAT (SV-02).
3. minmat ≥ 1 (SV-03).
4. Refuse a MAT deposit outside StakeMAT (SV-04).
5. Claim window ≥ 4,800 blocks, independent of epoch (SV-05).
6. Sponsor reclaim, or a K-epoch spread of rolled pools (SV-06).

Each needs a regression test that flips the matching R34 PoC assertion.
