<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 independent security audit: gametheory/contracts/gt_audit.bas (as deployed after R33)

Clone: `<scratch>/r34/clones/audit-gt_audit`, branch `r34-audit-gt_audit`, commit `dc0dad69`
(based on main `758b9097`). PoC file: `dvm/r34_audit_gt_audit_test.go` (7 tests). Tests only, no contract or DVM edit (D-21: NON-CONSENSUS).

## 0. What was audited (identity of the deployed code)

- Mainnet instance: the R33 step-3c install, txid prefix `dea5d6bea280` (record `harness/runtime/gt_cycle_mainnet_20261118T050346.json`, calls[0], code_bytes 11,755).
- Full SCID found read-only via `DERO.GetBlock` height 7,919,886 (one tx, the install). `DERO.GetSC {code:true, variables:true}` at the live tip (well above 7,498,540).
- Result: the deployed code is 11,755 bytes with sha256 `74193f50e51a…`. `diff` against `gametheory/contracts/gt_audit.bas` reports IDENTICAL, and the file's own `shasum` gives the same hash. git history of the file: f460a222 → 49029b67 → 2d433432.
- Live state: balance 0; params bond 600, commitw 20, revealw 20, maxn 8 (record params), frozen 1; one round `a0`, settled path 1 (nw 4, share 1,500, every `x` = 1). Nothing is held, so **no live funds are at risk today**.

## 1. DVM semantics relied on (checked, not trusted from the R33 audit)

| item | evidence |
|---|---|
| `IF c THEN GOTO x [ELSE GOTO y]` only | dvm/dvm.go `interpret_IF` (lines ~730-760 read) |
| GOTO targets: every target in gt_audit exists; DIMs are all at the top of each function (lesson 36 respected); several jumps sharing one target is legal | read of gt_audit.bas: Settle 140/185→200, 165→175, 175→190, 210→230, 240→300, 255/272→280, 265→275, 290→240, 305→320, 310/317→330; Reclaim 110/140→160; Withdraw 95→150, 130→170; Reveal 155→165 |
| ADDRESS_STRING(SIGNER()) is always the mainnet form | dvm/r32a_audit_test.go header + `gt_audit_commit.md`; the tests hash `gtAuditAddr` and pass |
| revert → STOREs/SENDs discarded, deposit back | `TestR33AuditA13Deposits` and the gtWorld `call` check that the SC balance is unchanged on a revert |
| anonymous SIGNER() = 33 zero bytes, IS_ADDRESS_VALID = 0 | `TestR33AuditA12AnonymousSigner`; my `TestR34AuditGtAuditRevealForOther` (callAnon Reveal refused) |

## 2. Re-check of the R33 fixes that touch gt_audit (code, then tests, then guard mutations)

I ran a mutation sweep: each guard listed below was replaced by `IF 0 == 1 THEN GOTO 900`, the gt_audit test set was run, and the file was restored (sha re-checked).

| R33 claim | where now | still holds? | mutant killed by |
|---|---|---|---|
| A01 Initialize runs once | :44 | yes | TestR33AuditA01ReinitByAnyone, TestR33VerifyAuditAccess, TestR33VerifyAuditRandom |
| A12 no anonymous install | :45 | yes | TestR33AuditA12AnonymousSigner |
| A13 install deposit refused | :46 | yes, but **untested before R34**: the mutant survived every R32a/R33 test | now killed by TestR34AuditGtAuditInstallDepositRefused |
| A13 other no-deposit entrypoints | :63 :77 :143 :161 :188 :253 :276 | yes | TestR33AuditA13Deposits |
| A15 parameter bounds | :64-66 | yes | TestR33AuditA15Bounds, TestR33VerifyAuditBounds |
| Freeze one-time / Post only when frozen / SetParams only before | :78 :88 :62 | yes | TestR33VerifyAuditAccess, TestR32aAuditGuards |
| A03 O(n) tally, 256-byte answer cap | :175-179 :151 :171 :202-212 | yes. Settle at n = 32 uses 3,111,800 compute (31.1 %) and 698 storage (cap 20,000); Reveal uses 457,600 / 708 | TestR33AuditA03SettleLineLimit, TestR33AuditA03SettleStorageGas, TestR33VerifyAuditBounds |
| A03 timeout refunds | :192 :261-262 :283-284 | yes | TestR33AuditA03Timeout, TestR33VerifyAuditLiveness, TestR34AuditGtAuditTimeoutPreempt |
| A04 no majority over the sponsor | :207 | yes | TestR33AuditA04SybilMajority, TestR33WBAuditBriberyW4 (mutant :175 also killed) |
| single entry per signer | :126 | yes | TestR32aAuditGuards, TestR33VerifyAuditRandom |
| owner cannot Enter | :120 | yes | TestR32aAuditGuards, TestR33VerifyAuditAccess |
| double reveal / withdraw / reclaim | Reveal :167, Withdraw :259, Reclaim :280 | yes | TestR32aAuditGuards, TestR33AuditA03Timeout, TestR33VerifyAuditRandom |
| Withdraw / Reclaim zero-amount guards | :266 :288 | yes | TestR33AuditConservationAudit, TestR34AuditGtAuditTimeoutPreempt |
| Reclaim timing: disputed at once, otherwise after the deadline | :289-290 | yes | TestR32aAuditSponsorNoReveal, TestR34AuditGtAuditSponsorFreeOption |
| entrant identity in Reveal | :166 | **equivalent mutant** (survives): :172 hashes ADDRESS_STRING(SIGNER()) into the commit, so another signer can never open entrant j's commit | TestR34AuditGtAuditRevealForOther pins the behaviour (eve and anonymous refused) |

Baseline before my tests: `go test ./dvm -run 'R32aAudit|R33Audit(A0[134]|A1[2-5]|ConservationAudit)|R33VerifyAudit|R33WBAudit'` → ok 2.449 s.
After my tests: `-run 'R32aAudit|R33Audit|R33VerifyAudit|R33WBAudit|R34AuditGtAudit'` → ok 2.652 s, 45 tests PASS (names listed in §5).

## 3. Sweep results

| area | verdict | evidence |
|---|---|---|
| Access control / Initialize / owner | safe | §2; owner-only checks at :61 :76 :87 :144 :277 |
| Uint64 overflow, underflow, div-by-zero | safe | the only division is `b / nw`, guarded by `nw == 0` at :210. `rem = b - share*nw` ≥ 0. Heights + commitw/revealw (≤ 1e6) + tmo 2000 are far below 2^64. `DEROVALUE + carry` is bounded by supply. `forf` ≤ 32 × 1e12 |
| Deposit accounting (in = out + held) | safe per round; holds after every call in the random model | per round: Σcr + Δcarry = bounty + n·bond in path 1. Paths 2/3: n·bond + sb. Timeout: n·bond + bounty. TestR33VerifyAuditRandom checks the liability after every call. carry is recoverable only by a later Post (see GA34-06) |
| Stray DEROVALUE | safe | every no-deposit entrypoint refuses one (§2) |
| Stray assets | **GA34-05 (low, CONFIRMED)** | below |
| Double withdraw/claim, re-entrancy | safe | flags set before SEND (:267, :291). There are no cross-SC calls, and SENDs are applied after the function returns |
| Commit-reveal binding | **GA34-04 (low, CONFIRMED)** | the ':' delimiter is ambiguous. Commits are not bound to the round (harmless: an entry is stored per round and bound to its address; a repeat (task, from, upto) round leaks the answer, which is a sponsor operating error) |
| Front-running | no gain | copying a commit fails (TestR33WBAuditCommitCopyW6d). Reveals happen after the commit window closes |
| Sponsor strategy | **GA34-01 (medium, CONFIRMED)** | below |
| Sybil / collusion / DoS | **GA34-02 (medium, CONFIRMED)** | below. Bribery is griefing only (TestR33WBAuditBriberyW4). Collusion where everyone repeats a wrong sponsor answer is NOT prevented (header :27-28) |
| RANDOM grinding | n/a | no RANDOM, BLID, TXID or BLOCK_TIMESTAMP in the contract (grep) |
| Gas / storage | safe | §2 A03 row. Salt length is not capped, but salt is never stored and is bounded by tx size |
| State machine and timeouts | **GA34-03 (low, CONFIRMED)** | below. The windows are disjoint: Enter ≤ t; t < reveal ≤ t + rw; Settle > t + rw |
| Anonymous (ring > 2) callers | safe | Enter :119. Reveal/Withdraw fail on the who check, owner calls fail on the owner check. Settle by anyone has no payout |
| Replay across rounds | safe | every key is prefixed with "a" + ITOA(a) + "_". The entrant prefix is a digit after p, round fields start with a letter. No collision found |
| String limits | ok | commit is exactly 64 bytes (:92, :127; not hex-checked: a bad commit only hurts its poster). Answers are 1..256 bytes and the format is not checked (GA34-04) |
| SIGNER raw vs ADDRESS_RAW | safe | `who`, `in` and SEND all use the raw 33-byte SIGNER(). ADDRESS_STRING appears only inside the commit preimage |
| block-proof parsing | n/a | gt_audit parses no block proofs (that applies to gt_pool only) |

## 4. Findings (no critical, no high)

### GA34-01 (medium, CONFIRMED): the sponsor keeps the bounty after reading every auditor's answer
- **Location:** gt_audit.bas:148-150 and :168-170. The sponsor and the auditors share one reveal window. Paths 2/3 are at :202-209, :255 and :320; Reclaim is at :289-290.
- **Scenario (`TestR34AuditGtAuditSponsorFreeOption`):** 4 auditors commit and reveal the correct "good". Their answers are now public in `a0_j_ans`.
  - (a) withhold: the sponsor does not reveal. Settle takes path 3, each auditor gets back only its 10,000 bond, and after the deadline the sponsor Reclaims all 100,000.
  - (b) sybil-dispute: the sponsor reveals honestly, then a second sponsor address that entered reveals "junk" in the last block. disp is 1, every bond is refunded (the Sybil's too), and the sponsor Reclaims 100,000 at once.
  - In both, the correct auditors earn 0 and the sponsor pays 0 for the detection it bought.
- **Impact:** paying for correct work depends on the sponsor's good will, so the M4 claim "pay for independent detection" fails against a strategic sponsor. No funds are lost: bonds come back.
- **Fix proposal (contract-level, non-consensus, needs a v3 and a new SCID):**
  1. Split the reveal window: the sponsor reveals in (t, t + rw1], the auditors in (t + rw1, t + rw1 + rw2]. Answers are then not public before the sponsor commits to revealing.
  2. If the sponsor does not reveal, the bounty is split among the auditors who revealed (minus a protocol cut), not returned. A sponsor bond also works.
  3. Variant (b) needs GA34-02's fix: a disputer must post a dispute stake that is forfeited unless a later check proves it right, or the bounty is paid to the sponsor-matching revealers even when a minority dissents (the dissent stays a public flag).
- **Note:** the header (:27, "Sponsor withholding: path (3), refunds") treats withholding as safe. It is safe for funds, not for the incentive.

### GA34-02 (medium, CONFIRMED): slot squatting plus a free dispute shuts the round at zero cost
- **Location:** :125 (first come up to maxn), :175-185 (any differing answer disputes), :250-255 (md 2 refunds every entrant, silent ones included).
- **Scenario (`TestR34AuditGtAuditSlotSquat`, maxn 8 as on mainnet):**
  - 8 Sybils enter in the block after Post, and the honest Enter is refused ("round full").
  - One Sybil reveals junk and the other 7 stay silent.
  - Settle gives disp 1, forf 0, and every Sybil withdraws its full bond. The sponsor Reclaims the bounty.
  - Net for the squatter: fees only. This can be repeated every round.
- **Also shown:** a lazy entrant that never computed anything is never penalised as long as anyone disputes. The bond deters only non-reveal, not a wrong answer.
- **Relation to R33:** this extends the stated residual "A04 any entrant can force a dispute (no gain)". The new part is the total exclusion of honest auditors, which the R33 residual list does not state.
- **Fix proposal:**
  - Make a dispute cost something: forfeit the bond of an answer that differs from the sponsor's when the round is disputed. Then only a correct sponsor-dissenter, as judged later by gt_pool-style proofs or the GT-B24 check-don't-vote, gets refunded. A cheaper alternative is to refund dissenters only half.
  - Do not refund silent entrants on path 2.
  - Bond ≥ bounty / maxn.
  - Raise maxn toward 32 (Settle at 32 = 3.1M gas, measured) and/or add a per-round entry fee that goes to carry.

### GA34-03 (low, CONFIRMED): timeout actions pre-empt an unsettled round and change its outcome
- **Location:** :261-262, :283-285, :192.
- **Scenario (`TestR34AuditGtAuditTimeoutPreempt`):** 2 correct revealers and 1 silent entrant, and nobody settles within tmo = 2,000 blocks. At dl + 1 the sponsor Reclaims the whole 100,000 (path 1 would have paid 50,000 + bond to each revealer), and the silent entrant takes its bond back (path 1 would forfeit it). Settle is then refused.
- **Control:** when Settle comes first at the same height, path 1 holds.
- **Impact:** needs 2,000 blocks of winner inactivity, and Settle is permissionless. A same-block race is decided by tx order.
- **Fix:** let the timeout path settle by the stored tally when `sa` exists (compute path 1/2 inside Withdraw/Reclaim), or make Reclaim's timeout path require `EXISTS(p+"sa") == 0`.

### GA34-04 (low, CONFIRMED): commit preimages are ambiguous (':' join, no length prefix, answer may contain ':')
- **Location:** :152, :172, :151/:171 (only the length is checked).
- **Scenario (`TestR34AuditGtAuditCommitAmbiguity`):** the sponsor commit sha256("good:x:pepper") opens as answer "good" (salt "x:pepper"), which pays the auditor 110,000, or as "good:x" (salt "pepper"), which disputes and refunds 10,000. One auditor commit likewise opens as "good:x".
- **Impact:** a hidden second choice for the sponsor, which speeds up GA34-01. It is not a fund loss, and with 64-hex answers only one opening is a real digest.
- **Fix:** require `STRLEN(answer) == 64` (the R33 audit's GT-03 fix said so, but 1..256 was implemented) or hash `ITOA(STRLEN(answer)) + ":" + answer + ...`. Also bind the round: include `ITOA(a)`.

### GA34-05 (low, CONFIRMED in the simulator): foreign assets sent with a call are stuck forever
- **Location:** no ASSETVALUE check anywhere, and no SEND_ASSET_TO_ADDRESS (grep).
- **Scenario (`TestR34AuditGtAuditStrayAsset`):** an Enter that carries 777 units of a token succeeds. The SC holds them after the round is fully paid out in DERO.
- **Impact:** user error only. Same class as R33 GT-13.
- **Fix:** `IF ASSETVALUE(x) != 0` is impossible without knowing x, so document it, or add an owner `SweepAsset(asset)` that sends the whole balance of a non-DERO asset.

### GA34-06 (info, code-read): carry has no exit except a future Post
- **Location:** :232, :315, :150-170.
- forfeits, remainders and unwon bounties are recovered only through a new Post, plus a non-reveal and the 2,000-block timeout. There is no fund loss.
- A forfeited auditor bond ends up with the owner, so a sponsor who is also a block producer gains from censoring reveals (R33 GT-14 class, PLAUSIBLE, not testable in the simulator).

### GA34-07 (info): test gaps found by the mutation sweep
- The Initialize :46 deposit guard had no test. It is now covered by `TestR34AuditGtAuditInstallDepositRefused`.
- Reveal :166 is an equivalent mutant (redundant with :172). It is pinned by `TestR34AuditGtAuditRevealForOther`.

## 5. Existing tests per area (`go test ./dvm -run '<name>'`)

- Initialize/owner/access: TestR33AuditA01ReinitByAnyone, TestR33AuditA12AnonymousSigner, TestR33VerifyAuditAccess, TestR32aAuditGuards.
- Deposits/accounting: TestR33AuditA13Deposits, TestR33AuditConservationAudit, TestR33VerifyAuditRandom (liability after every call), TestR32aAuditHonestRound, TestR32aAuditWrongAnswerCarry.
- Gas/DoS: TestR33AuditA03SettleLineLimit, TestR33AuditA03SettleGriefSweep, TestR33AuditA03SettleStorageGas, TestR33VerifyAuditBounds, TestR33AuditA15Bounds.
- Timeouts/liveness: TestR33AuditA03Timeout, TestR33VerifyAuditLiveness, TestR32aAuditSponsorNoReveal.
- Sybil/majority/bribery: TestR33AuditA04SybilMajority, TestR32aAuditMajorityDispute, TestR33WBAuditBriberyW4.
- Copy/front-run: TestR32aAuditCopyAttack, TestR33WBAuditCommitCopyW6d.
- New in R34 (this branch): TestR34AuditGtAuditSponsorFreeOption, TestR34AuditGtAuditSlotSquat, TestR34AuditGtAuditTimeoutPreempt, TestR34AuditGtAuditCommitAmbiguity, TestR34AuditGtAuditStrayAsset, TestR34AuditGtAuditInstallDepositRefused, TestR34AuditGtAuditRevealForOther.

## 6. Classification and next step
- Every proposal above changes only a contract. That is non-consensus, but a deployed SCID cannot be patched (there is no UPDATE_SC_CODE path), so the fixes need a gt_audit v3 install. The live instance holds 0 DERO.
- No DVM or blockchain change is proposed.
- Recommended for R34, in this order:
  1. GA34-01 and GA34-02 together: split the reveal window, make a dispute cost something, give the bounty to revealers when the sponsor withholds, and keep silent entrants out of path-2 refunds.
  2. Then GA34-04 (64-hex answers plus the round in the preimage) and GA34-03.
  3. Each fix comes with its PoC test flipped to assert the fixed behaviour.
