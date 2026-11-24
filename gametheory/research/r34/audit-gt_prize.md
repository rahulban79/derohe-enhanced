<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 independent security audit: gametheory/contracts/gt_prize.bas

- Contract: `gametheory/contracts/gt_prize.bas` (251 lines), identical to repo HEAD 758b9097 (`cmp` clean); last contract change 2d433432 (R33 invariant verification).
- **Erratum (W34-1, critic CRIT-09):** these are the PLANNED parameters of step 3c, not deployed ones. That record's 18 calls all go to the `audit` contract and its plan has no prize round; gt_prize v2 was never installed on mainnet. P1 and P2 below are findings on the planned configuration.
- Planned parameters (record `harness/runtime/gt_cycle_mainnet_20261118T050346.json` params.prize): rbond 10000, fee 1000, minp 1000, maxn 32, boost 100, minmat 100, commitw 20, revealw 20.
- Clone: `<scratch>/r34/clones/audit-gt_prize`, branch `r34-audit-gt_prize`, commit `c72cae0d` (only file added: `dvm/r34_audit_gt_prize_test.go`; tests only, D-21 NON-CONSENSUS: no DVM, gas or chain code touched).
- Run: `cd <clone>/dvm && nice -n 15 go test ./ -run 'R32GTPrize|R33Audit|R33PrizeDraw64|R33VerifyPrize|R34AuditPrize' -count=1 -v` -> 38 tests PASS, `ok ... 5.585s`.
- Rule: a PoC "passes" when it DEMONSTRATES the finding.

## DVM semantics relied on (read in this audit)
| topic | behaviour | where |
|---|---|---|
| Uint64 `+ - *` | wrap silently; `/ %` by 0 panic -> revert | dvm/dvm.go:1057-1066 |
| `&&`/`||` | both sides evaluated | dvm/dvm.go:1011-1024 |
| SIGNER() | `Chain_inputs.Signer` (zero bytes unless ring 2) | dvm/dvm_functions.go:307-310 |
| SEND_DERO / SEND_ASSET | amount 0 = no-op; invalid address panics; queued then balance-checked | dvm/dvm_functions.go:377-432 |
| DEROVALUE / ASSETVALUE | per-asset deposit of this call | dvm/dvm_functions.go:434-456 |
| HEX() | lower-case `hex.EncodeToString` | dvm/dvm_functions.go:566-573 |

## Findings (most severe first)

### P1 (medium, CONFIRMED) Withhold-to-reroll is profitable again once prize > rbond, and the contract never enforces prize <= rbond
- Location: gt_prize.bas:121-126 (Fund: permissionless, unbounded, any phase), :199 + :440 (an empty round carries its whole prize forward), :172-175 (last revealer sees all other nums before choosing), :194/:197 (withholding costs exactly rbond).
- The R33 A05 fix moved forfeits to the treasury; the residual "keep rbond >= prize" (rft §8.2 GT-B21) is a deployment rule only. Nothing on chain stops a third-party Fund or a carry from pushing the prize past rbond.
- PoC `TestR34AuditPrizeWithholdAboveBond`: Monte Carlo of Draw (200,000 trials, 2 Sybils vs 1 honest, equal weights, 56-bit nums as playbooks/gt_cycle.py:534):
  - prize 7,000 / 10,000: option gain 0.0 (fix holds);
  - prize 20,000: win rate 0.6670 -> 0.9175, EV +2,505.8 atomic per round;
  - prize 50,000: EV +10,023.4.
  - On chain: round 0 empty with Fund 30,000 -> carry; Fund 20,000 -> prize1 = 50,000 with rbond 10,000. nums 500/600/2000: all-reveal picks h; a2 withholds; a1 wins. Attacker in 24,000, out 62,000, **net +38,000**; honest h (the rightful winner) gets 0 prize.
- Side note: `harness/gametheory/sizing.py:250` check (f) `rb * max(n-1,1) >= S` would PASS S = 20,000 at rb 10,000, n = 3, where the Monte Carlo shows +2,505.8 per round. The safe bound for a single withhold is prize <= rbond. (`plan_n_wallet` sets rbond = max(1000, S), so the plans built so far satisfy it: :261-270.)
- Fix (contract v3, redeploy; no DVM change): in Draw pay `paid = min(prize, rbond)` (also see P2) and carry the remainder to the next round. Then gain per round <= rbond <= the cost of one withheld bond. Alternatively Fund refuses `prize + DEROVALUE() > cap`. Change check (f) to `S <= rb`.

### P2 (medium, CONFIRMED) A Sybil fill wins the whole prize with certainty and locks honest players out once prize > maxn * fee
- Location: :134-137 (first-come slots, no admission rule), :420 (Draw sets rs = BLOCK_HEIGHT, so whoever calls Draw can Enter in the same block, first in the window), :155 (fee is the only cost).
- PoC `TestR34AuditPrizeSybilFillAboveFees`: prize 50,000 (carry); 32 Sybils at minp enter in the Draw block; the honest Enter with 50,000 principal reverts "round full"; a Sybil wins. In 384,000, out 402,000: **net +18,000**. At the deployed fee the break-even is 32 x 1000 = 32,000.
- The R33 A06 residual "keep maxn x fee >= prize" is, like P1, not enforced.
- Fix: the same payout cap, `paid = min(prize, rbond, n * fee)` (n = entries of the round), remainder carried. Then a full fill nets <= 0. Optionally open the commit window `d` blocks after Draw (rs = BLOCK_HEIGHT + d) so a Draw caller has no first-in advantage.

### P3 (low, CONFIRMED) The commit is not bound to the entrant (R33 GT-05 fix item 3 was not applied)
- Location: :172 `HEX(SHA256(ITOA(num) + ":" + salt))`. gt_attest and gt_audit bind `ADDRESS_STRING(SIGNER())`. The R33 audit (r33_contract_audit.md GT-05 fix list) asked for the same here.
- PoC `TestR34AuditPrizeCommitCopy`: c enters with v's 64-hex commit and cannot reveal before v. After v reveals, c reveals v's (num, salt) and it is accepted: sd0 = 2*nv + 7. c gets its bond back and holds a free reveal-or-withhold option on a value it never chose. In this run revealing gave c the win (winner 1 vs 0 if withheld).
- Impact: no more than one extra Sybil entry (cost fee + minp locked), so low. It also breaks the "one honest uniform n" premise (:6), because the copier decides whether the honest n counts once or twice.
- Fix: `HEX(SHA256(ITOA(num)+":"+salt+":"+ADDRESS_STRING(SIGNER())))` plus the matching client change (gtlib.commit_num).

### P4 (low, CONFIRMED) Foreign assets (and MAT not sent via StakeMAT) are stuck forever
- Location: only `DEROVALUE()` is checked in Fund/Enter (:122, :137), and no entrypoint checks ASSETVALUE of other assets. The only SEND_ASSET is UnstakeMAT (:116), bounded by the caller's own `ms`.
- PoC `TestR34AuditPrizeStrayAsset`: Fund carrying 777 of an arbitrary asset, and Enter carrying 500 MAT. SC holds both. No `ms` is recorded and UnstakeMAT reverts. This happens only by user error.
- Fix: an owner `SweepAsset(scidhex)` that refuses `mat` (or refuses `mat` up to the sum of the `ms` stakes), or document it in the client.

### P5 (low, PLAUSIBLE, not testable in the simulator) The owner is paid for censored reveals
- :194-197 sends every forfeited bond to `treasury`, and only the owner can withdraw it (:243-250). An owner who is also an integrator (a miner) can leave a competitor's Reveal out of the last blocks of the window. That earns rbond and also swings the draw (GT-A14 plus the A05 fix). Before R33 the forfeit went to the prize; now the beneficiary is fixed and known.
- Fix: send forfeits to the next round's prize (capped as in P1), or burn them. Size the windows over many producers (research rule 4).

### P6 (info, CONFIRMED in TestR34AuditPrizeR33FixesHold) An upper-case or non-hex commit is accepted but can never be revealed
- :139 only checks STRLEN 64, while :172 compares with lower-case HEX (dvm_functions.go:572). The entrant forfeits rbond. This is a client footgun. Fix: compare `HEX(HEXDECODE(commit)) == commit` at Enter (HEXDECODE of invalid hex panics, so Enter reverts).

## Checked and refuted / holds (independent re-check; evidence)
| area | result | evidence |
|---|---|---|
| A01 Initialize once | HOLDS: :22 `EXISTS("owner")`; re-Initialize by owner and stranger refused | TestR34AuditPrizeR33FixesHold; TestR33AuditA01ReinitByAnyone, A01PrizeReinitDrain |
| A12 anonymous | HOLDS: :23 install refuses the zero signer; :40/:98 participants; owner checks compare with a real key; anonymous Withdraw/WithdrawTreasury refused | R34 FixesHold (zero-deposit anon calls only: simulator.go:278 panics refunding a nil signer); TestR33AuditA12AnonymousSigner |
| A13 stray DERO | HOLDS on every no-deposit entrypoint (:24,50,66,77,86,96,111,163,183,228,245); noDep pattern on Reveal/Draw/Withdraw/WithdrawTreasury | R34 FixesHold; TestR33AuditA13Deposits |
| A15 bounds | HOLDS: rbond, fee, minp <= 1e12, boost <= 1000, windows <= 1e6, 1 <= maxn <= 64, minp > 0 (:35, :67) | TestR33AuditA15Bounds, TestR33VerifyPrizeBounds |
| Freeze once / params immutable after Freeze | HOLDS (:17, :20 on all setters) | R34 FixesHold; TestR33VerifyPrizeRefreeze |
| Overflow | REFUTED as reachable: Enter sum <= 3e12 (:137); `a*(100+boost)` wraps only for a > 1.8e19/1100 ~ 1.68e16 atomic in one deposit; `sd` wraps mod 2^64 harmlessly (64 x 56-bit nums < 2^62); `rs+commitw+revealw` <= ~1e6 above a height | dvm.go:1057-1061; params bounds |
| Underflow | none: `a = DEROVALUE - rbond - fee` after :137 guarantees >= minp; UnstakeMAT :114; WithdrawTreasury :246 | source |
| Division by zero | `% tw` guarded by :199; `/100` constant | source |
| Deposit accounting | in = out + held after every phase; SC ends at 0 after WithdrawTreasury; forfeit -> treasury (forf0 = rbond) | R34 FixesHold `liab()`; TestR33AuditConservationPrize; TestR33VerifyPrizeRandom (3 seeds) |
| Double withdraw / Draw twice | refused (:233 `x` set before SEND :237; `rd` advances :415) | R34 FixesHold; TestR32GTPrizeRound |
| Re-entrancy | impossible: no cross-SC call; sends applied after return | dvm/simulator.go ProcessExternal; r33 audit §1 |
| State machine / windows | consistent: Enter h <= rs+cw; Reveal rs+cw < h <= rs+cw+rw; Draw h > rs+cw+rw; Withdraw only after drawn | :60,:134,:166-167,:186,:229; R34 FixesHold |
| Replay across rounds | entries keyed `r_j`, Reveal only in current `rd`, `in`+r+signer per round | :146-153, :164-170 |
| Storage-key collisions | none: every numeric part is followed by `_` or a fixed 33-byte signer; distinct prefixes | source |
| RANDOM / BLID / TXID / TIMESTAMP | not used ("RANDOM" appears only in the comment at :6) | grep |
| GOTO / line numbers | every function's line numbers are ascending and unique, every GOTO target exists, IF only THEN GOTO | script over the .bas (13 functions, 0 missing targets) |
| Gas | max measured Draw 662,200 compute (6.6 %) for 3 entries, 64 entries <= 7M (TestR33PrizeDraw64); max storage 277 (Enter) < 20,000 | R34 FixesHold vGas; TestR33PrizeDraw64 |
| MAT boost lock | `ml` set at StakeMAT (:105) and boosted Enter (:170); Unstake needs rd > ml (:113); one MAT boosts one address per round | source; TestR32GTPrizeFairnessAndBoost |
| Reveal binding to num | unique: ITOA(num) is canonical digits and the first ':' splits (:172) | source |
| Block-proof parsing | N/A (gt_prize parses no block data) | source |

## Existing tests per area (`go test ./dvm -run ...`)
- Access/Initialize: TestR33AuditA01ReinitByAnyone, TestR33AuditA01PrizeReinitDrain, TestR33VerifyPrizeAccess, TestR33AuditA12AnonymousSigner.
- Bounds/params: TestR33AuditA15Bounds, TestR33VerifyPrizeBounds, TestR33AuditA14RevealWindows, TestR33VerifyPrizeRefreeze.
- Deposits: TestR33AuditA13Deposits.
- Accounting/conservation: TestR33AuditConservationPrize, TestR33VerifyPrizeRandom, TestR32GTPrizeRound.
- Withholding/Sybil: TestR33AuditA05PrizeWithhold (prize 7,000 < rbond only), TestR33AuditA06PrizeSybilFill (prize 7,000 < 32 x fee only). Neither covers prize above the bond. That is P1/P2.
- Fairness/boost: TestR32GTPrizeFairnessAndBoost. Gas: TestR33PrizeDraw64.
- New: TestR34AuditPrizeWithholdAboveBond (P1), TestR34AuditPrizeSybilFillAboveFees (P2), TestR34AuditPrizeCommitCopy (P3), TestR34AuditPrizeStrayAsset (P4), TestR34AuditPrizeR33FixesHold (re-check + P6).

## Classification
All proposed fixes are contract (DVM-BASIC) changes that need a v3 redeploy. The contract has no UPDATE_SC_CODE (grep), so the live SCID cannot be patched. They are not DVM/blockchain changes, so D-21 consensus rules do not apply. The audit commit itself is tests only (NON-CONSENSUS: no file outside `dvm/*_test.go` changed). Until v3: keep every round's prize <= rbond and < maxn x fee off-chain, and do not run rounds when a third party has funded above that.
