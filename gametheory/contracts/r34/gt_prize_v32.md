# gt_prize v3.2: design notes and comments

Source: `gametheory/contracts/r34/gt_prize_v32.bas` (R34 closure GT-B48). v3.2 is a NEW contract (a new SCID): the
installed v3.1 has no code update, and its source `gametheory/contracts/gt_prize.bas` stays byte-identical (on-chain
code = repo file). As for gt_pool v4 (D-GT-44, `gametheory/contracts/gt_pool.md`), the v3.2 source carries no comment
beyond its first line; every note is here. Selected by an explicit version flag: `playbooks/gt_cycle.py --prize-version
v3.2` (default `v3.1` = the live source); `harness/gametheory/econsim.py m3_withholding(..., version='3.2')` mirrors
the v3.2 cap. `Initialize` stores `ver` = 32.

Tests: `dvm/r34c_prize_v32_test.go` (PoC on the live source, regression on v3.2, a random model, gas, the sim
pre-flight); install cap `dvm/r34_install_cap_test.go` (`r34/gt_prize_v32.bas`, target 18,500; measured 9,861 storage
gas for 9,759 bytes before the audit round 1 fixes; 10,003 for 9,901 bytes after them; 9,965 for 9,863 bytes after
the audit round 2 fix; 9,974 for 9,872 bytes after the audit round 3 fix; 10,002 for 9,900 bytes after the audit
round 4 fixes, measured by TestR34InstallCapEveryContract);
static KATs `harness/kat/test_gt_prizesvc_v3x_r34.py` (Q14 = audit round 1, Q15 = audit round 2, Q16 = audit round
3, Q17 = audit round 4, Q18 = audit round 5); audit regressions `dvm/r34c_audit_prizesvc_r1_test.go` (round 1),
`dvm/r34c_audit_prizesvc_r2_test.go` (round 2), `dvm/r34d_audit_prizesvc_r3_test.go` (round 3) and
`dvm/r34d_audit_prizesvc_r4_test.go` (round 4) and `dvm/r34d_audit_prizesvc_r5_test.go` (round 5, no prize code change,
KAT Q18).

## v3.1 header (verbatim from gametheory/contracts/gt_prize.bas; every rule still holds unless changed below)

```text
/* gt_prize.bas v3.1 -- R32 mechanism M3 "no-loss prize pool with commit-reveal draw + miner boost", DVM-BASIC. R33: audit fixes.
   Round r: Enter(commit) during the commit phase with a deposit = principal + reveal bond + entry fee; commit =
   HEX(SHA256(ITOA(n) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))) (v3 P3). Reveal(j, n, salt) in the reveal
   phase adds n to the round seed.
   Draw() after the reveal phase picks one revealed entry with probability weight / total weight, where
   weight = principal, or principal * (100 + boost) / 100 while the entrant keeps >= minmat MAT staked.
   pick = seed % tw: one honest uniform n makes the seed uniform. v2 (R32 closed loop, D-GT-10): RANDOM is NOT
   used: it is keyed by the block id, so the integrator of the Draw block could withhold that block to re-roll
   the draw (cost: one integrator share, 3,075 atomic on mainnet today); the only bias left is the
   last revealer's reveal-or-forfeit option.
   R33 A05: the prize = sponsor funds (Fund) only. A reveal bond forfeited by a non-revealer never goes into the
   prize the withholder could win, so withholding costs the full bond and the withholder's own chance
   (v3.1: it is burned, see BURN below).
   R33 A06: every entry pays a non-refundable entry fee (fee, owner-set by SetFees before Freeze, 1..10^12), and
   the principal must be >= minp; filling maxn slots with Sybils costs maxn * fee (v3.1: the fee is burned).
   Principal is always returned (Withdraw after the draw), plus the reveal bond if revealed: no participant
   loses principal, and no payout comes from a later participant's deposit.
   R33 A01/A12: Initialize runs once and never for an anonymous signer. R33 A13: an entrypoint that expects no
   DERO refuses a deposit. R33 A15: rbond, fee, minp <= 10^12, boost <= 1000, windows <= 10^6.
   Gas bound: at most maxn (<= 64) entries per round (the draw loop is O(n)).
   v3 (R34 W34-3; the R33 source is frozen in gametheory/contracts/r33/), fixes P1..P6 of the R34 audit:
   P1/P2 PAYOUT CAP. Draw pays paid = MIN(prize, rbond, maxn * fee) and carries prize - paid into the next round.
     A withheld reveal costs rbond >= paid, so no reveal-or-withhold choice can gain (P1, whatever Fund or a
     carry made the prize); filling every slot costs maxn * fee >= paid, so a Sybil fill cannot gain (P2). rbond
     and fee must be >= 1, so the cap is >= 1 and a funded prize always drains to winners.
   P3 the commit is bound to the entrant: HEX(SHA256(ITOA(n) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))),
     so a copied commit cannot be revealed by another address.
   P4 MAT sent with any call other than StakeMAT is refused (nomat), and the owner may send itself any other
     non-DERO, non-MAT asset sent by mistake (SweepAsset). DERO and MAT can never be swept: StakeMAT and
     SweepAsset run only after Freeze, and SetMAT only before it, so "mat" is fixed for every stake and every
     sweep (a pre-freeze SetMAT re-point could otherwise let the owner sweep staked MAT; R34 verifier V1).
   P6 a commit must be lower-case hex (HEX(HEXDECODE(commit)) == commit), else Enter reverts.
   v3.1 (R34 re-audit loop 1) BURN, fixes RA-1 and RA-2: v3 paid every entry fee and every forfeited bond into an
     owner-withdrawable treasury, so for the owner (or anyone the owner paid back) a withheld reveal and a Sybil
     fill were free and the P1/P2 bounds did not hold. v3.1 has no treasury and no WithdrawTreasury: fees and
     forfeited bonds are added to "burned", a counter of DERO the SC keeps for ever; no entrypoint spends it
     (Draw pays only from the prize, Withdraw only principal and bond). So a withheld reveal costs rbond >= paid
     and a fill costs maxn * fee >= paid for EVERY party, the owner included, and the cap above holds for all.
     RA-3 (v3.1): SetMAT refuses the zero SCID (DERO as "mat" made nomat() refuse every Fund and Enter for ever).
   Residuals (stated): a block producer that censors other entrants' reveals can bias the draw (gain <= paid per
     round; the censored bonds are burned, nobody receives them): size the reveal window over many block
     producers. A Sybil fill can still exclude honest entrants from one round (no gain; cost maxn * fee, burned);
     the caller of Draw can send the first Enters of the next round (rs = the Draw block).
   STORED KEYS (global): owner, rbond, commitw, revealw, maxn, boost, minmat, mat, frozen, rd, rs, fee, minp,
     burned. Per round r: n<r>, prize<r>, tw<r>, sd<r>, forf<r>, win<r>, paid<r>, drawn<r>; entry q = r_j:
     p<q>, a<q>, t<q>, h<q>, v<q>, x<q>, in<r><signer>; stake: ms<signer>, ml<signer>.
*/
```

## v3.2 changes (each: finding, line, PoC on the live source, regression on v3.2)

| finding | v3.2 rule (gt_prize_v32.bas) | PoC (live, CONFIRMED) | regression |
|---|---|---|---|
| RA2-L1 / RA-4 (low): SetParams leaves minmat unbounded (live :86); with minmat 0 an address that staked and fully unstaked keeps the boost, because `ms`+signer EXISTS with 0 >= 0 | SetParams 37: `minmat` in 1..10^12. A boost needs `ms >= minmat >= 1` | TestR34cPrizeV31MinmatZeroStaleBoostPoC: weight 2,000 for principal 1,000 with 0 MAT staked | TestR34cPrizeV32MinmatBounded: minmat 0 and 10^12+1 refused; 0 MAT weighs 1,000; 1 MAT (= minmat 1) weighs 2,000 |
| RA2-L2 / P1 strictness (low): `paid = MIN(prize, rbond, maxn * fee)` (live :249) makes a withhold, and a full fill, net exactly 0: redirecting an honest winner's prize is free | Draw 300: `paid = MIN(prize, MIN(rbond, maxn * fee) - 1)`; Freeze 18 refuses `MIN(rbond, maxn * fee) < 2` so the cap is >= 1 and a funded prize still drains | TestR34cPrizeV31CapNetZeroPoC: withhold deviation gain +0 (paid 10,000 = rbond); full fill (fee 100) net +0 (paid 3,200) | TestR34cPrizeV32CapStrict: withhold gain -1 (paid 9,999), fill net -1 (paid 3,199); Freeze refused for (rbond 1) and (maxn 1, fee 1); cap 2 pays 1 per round and drains |
| RA-2 (info, no gain): the commit phase starts AT the Draw block (live Draw 420 `rs = BLOCK_HEIGHT()`, Enter 60 has no lower bound), so the Draw (and Freeze) caller can Enter in that same block, before anyone else saw the round open | Freeze 30 and Draw 420: `rs = BLOCK_HEIGHT() + dly`; Enter 65: `BLOCK_HEIGHT() >= rs`. `dly` default 1, `SetDelay(dly)` 0..1000 before Freeze (0 = the v3.1 timing). The commit phase is [rs, rs + commitw], reveal (rs + commitw, rs + commitw + revealw], Draw after | TestR34cPrizeV31DrawCallerFirstPoC: Enter accepted in the Freeze block and in the Draw block | TestR34cPrizeV32EnterDelay: opening-block Enters refused (dly 3 and 1); windows shift with rs; dly 0 restores v3.1 |
| RA2-I2 (b) (info): sponsor funds are unrecoverable: a round with no revealed entry carries the whole prize (live Draw 170); no entrypoint pays a sponsor back | Fund 22-28 records each KNOWN funder per round (`f<r>:<signer>`, total `fk<r>`). Draw 170-176: when `tw = 0` the known funds of THAT round become refundable (`rf<r>` = `fk<r>`) and only the rest (carry-in, anonymous funds) carries. `RefundFund(r)` pays a funder its own part, once. A round with a revealed entry refunds nothing (as gt_service SV-06) | TestR34cPrizeV31SponsorFundStrandedPoC: 5,000 carried, no refund path | TestR34cPrizeV32RefundFund: 8,000 known funds refundable, 700 anonymous carried; once; not for a round with a reveal |
| RA2-I2 (c) (info): MAT sent before SetMAT is accepted (nomat() is 0 while mat is unset) and then unsweepable (live SweepAsset 37 needs Freeze, 65 refuses mat) | SweepAsset: no Freeze requirement; 65-67 refuse the mat asset only AFTER Freeze. StakeMAT needs Freeze, so before Freeze the SC holds no stake and any non-DERO asset is a stray | TestR34cPrizeV31MatBeforeSetMATPoC: 40 MAT stranded | TestR34cPrizeV32MatBeforeSetMATSweep: 40 returned before Freeze; the R34 verifier V1 sequence replayed: after Freeze 30 staked MAT survive every owner path |

## Independent audit round 1 (AUD1-P1..P3; fixed in the same new source, before any deployment)

| finding | v3.2 rule after the fix | regression / bound |
|---|---|---|
| AUD1-P1 (low): Fund was accepted before Freeze; that DERO had no exit while the owner did not freeze (and SetParams rbond 1 made Freeze revert) | Fund 12: refused while `frozen` = 0 (a known funder's revert returns its DERO; never Fund anonymously before Freeze, SV-08 rule) | TestR34cAud1PrizeFundNeedsFreeze: refused, the SC holds 0; after Freeze Fund works |
| AUD1-P2 (low, ACCEPTED): an entrant that reuses (num, salt) in another round or deployment lets a later entrant steer that draw | no contract change: Reveal publishes num and salt as call arguments, so any preimage made of public values (round, SCID, num, salt, address) is recomputable by anyone after the first Reveal, and binding the round or the SCID would not hide the reuse. The defence is the client rule: a fresh `os.urandom` num and `gtlib.new_password()` salt per wallet per Enter (`playbooks/gt_cycle.py m3_round`, KAT Q14) | TestR34cAud1PrizeReuseSteerBounded: with a reused pair the steer wins paid 9,999 = MIN(rbond, maxn * fee) - 1 < rbond; the victim gets principal and bond back; a fresh salt gives an unrelated commit |
| AUD1-P3 (info): a known funder that also censors every reveal gets its fund back, and could time a Fund against the known reveal state | Fund 14: refused after the commit phase (`BLOCK_HEIGHT() > rs + commitw`); `playbooks/gt_cycle.py m3_round` funds right after the Enters, before the previous round's Withdraws, and skips (event `fund_skip`) past the window. Residual ACCEPTED: the censorship itself is the stated RA2-I1 class | TestR34cAud1PrizeFundTimingBounded: Fund refused in and after the reveal phase; the censoring funder gets back exactly its 8,000 (gain 0), entrants their principal; TestR34cPrizeV32Invariants: reveal-phase Funds refused |

## Independent audit round 2 (AUD2-P1, AUD2-P2)

| finding | v3.2 rule after the fix | regression / bound |
|---|---|---|
| AUD2-P2 (info): principal, bond and stake were locked up to commitw + revealw + dly <= 2,001,000 blocks (windows <= 10^6, the inherited R33 A15 bound) | SetParams 35: commitw and revealw <= 10^5 each (v3.2 changes the R33 A15 window bound). A deposit is withdrawable at most dly + commitw + revealw + 1 <= 201,001 blocks after Freeze or the previous Draw (about 42 days at 18 s per block); the parameters are public and fixed at Freeze, and any address may call Draw once the reveal phase ended | TestR34cAud2PrizeLockBounded: commitw / revealw 10^5 + 1 and dly 1,001 refused; at the maxima an Enter in block rs is withdrawable at rs + 200,001 = Freeze + 201,001, Draw called by a stranger; Draw and Withdraw refused one block earlier |
| AUD2-P1 (info, ACCEPTED): an anonymous (ring > 2) Enter reverts (line 40, zero signer) and an anonymous Fund outside its window reverts (12/14); the chain destroys the deposit of a reverted zero-signer call, principal included | no contract fix is possible: a reverted call cannot pay back, and a zero signer cannot be paid. Stated below; client rule: every gt_cycle SC call is sent with ringsize 2 | KAT Q15 (static and a driven Cycle.call with a stub wallet: ringsize 2 with a 12,000 deposit and without one). Not replayable in the DVM simulator (it panics on an anonymous revert that carries a deposit, dvm/simulator.go) |

## Independent audit round 3 (AUD3-S2, AUD3-C1; fixed before any deployment)

| finding | v3.2 rule after the fix | regression / bound |
|---|---|---|
| AUD3-S2 (info): StakeMAT stored `ml` = rd, so a fresh stake was locked until the next Draw (at most the AUD2-P2 201,001 blocks) even when its owner never entered; the lock is needed only after a boosted Enter | StakeMAT no longer stores `ml` (old line 100 removed). UnstakeMAT 15: when `ml<signer>` does not exist the stake is not locked; otherwise 20 refuses while rd <= ml. Enter 170 still STOREs `ml` = r for a boosted Enter, so a boosted entrant's stake stays locked until that round's Draw (the boost cannot be unstaked mid-round) | TestR34dAud3PrizeStakeNoLockWithoutEnter: StakeMAT leaves no `ml`; unstake in round 0 with no Enter succeeds (on the round-2 source: StakeMAT stored ml = 0, refused until the Draw); after a boosted Enter (weight 2,000) unstake is refused in the commit and reveal phases and accepted after the Draw; DERO conserved |
| AUD3-C1 (low, PLAUSIBLE): a reorg that re-mines the commit deadline block after the Reveals are public could add an Enter that chooses its number | client rule, see the stated limit below: `playbooks/gt_cycle.py` m3_round reveals at `reveal_after(rs + commitw, revealw)` = deadline + 9 and refuses revealw < 11 before any Enter is paid; since AUD4-P2 the contract also refuses revealw < 11 (SetParams 30) | KAT IG5 of `harness/kat/test_gt_integrate_r34c.py` (mutation: a reveal right after the deadline is CAUGHT); KAT Q16 checks the call order. The DVM simulator cannot reorg |

## Independent audit round 4 (AUD4-P1, AUD4-P2; fixed before any deployment)

| finding | v3.2 rule after the fix | regression / bound |
|---|---|---|
| AUD4-P2 (low, PLAUSIBLE): the AUD3-C1 reorg defence existed only in the client; the contract default revealw 10 is one the client refuses, SetParams accepted revealw 1, and m3_round checked the PLAN revealw, not the stored key | Initialize 40: default revealw 20 (was 10). SetParams 30: `revealw < 11` refused (STABLE_LIMIT 8 + 1 + margin 2, the `gt_cycle.reveal_after` rule; was `revealw == 0`), so every frozen v3.2 instance leaves at least 2 blocks after a reveal sent at deadline + 9. Client: `playbooks/gt_cycle.py prize_windows(plan, stringkeys)` gives m3_round the STORED commitw / revealw (as audit_windows_ok does for gt_audit) and raises before any Enter when a stored window is missing or revealw < 11 | TestR34dAud4PrizeRevealwFloor: default 20; SetParams revealw 1 / 9 / 10 refused (stored value unchanged), 11 accepted; Enter at rs, Reveal at deadline + 9 counted, Draw refused at deadline + 11 and accepted at deadline + 12. KAT Q17 (driven prize_windows: stored 10 refused, stored windows override the plan; source order in m3_round) |
| AUD4-P1 (info): Enter stored `ml` = r for every staker with ms >= minmat, also when the boost added no weight (boost 0, or a * (100 + boost) / 100 == a); the stake was locked until the Draw for nothing | Enter 165: `IF w == a THEN GOTO 180`, so `ml` is stored only when the boost raised the weight (mirrors the service Commit 255, AUD2-S3) | TestR34dAud4PrizeUnboostedEnterNoLock: boost 0 / principal 1,000 (weight 1,000) and boost 1 / principal 50 (weight 50) store no `ml` and unstake in the commit phase; boost 1 / principal 100 (weight 101) and boost 100 / principal 1,000 (weight 2,000) lock until the Draw; DERO conserved (pzcConserve) |

## Independent audit round 5 (AUD5-P1; no contract change)

| finding | v3.2 rule after the fix | regression / bound |
|---|---|---|
| AUD5-P1 (info): the stated Draw gas (3,325,800, 33.3 %) was a near-best case: TestR34cPrizeV32Gas revealed nums 0..63, so sd = 2,016 picked winner j = 2 and the second Draw loop stopped after 3 of 64 entries | no code change (the worst case fits the limit, no DoS): TestR34cPrizeV32Gas now reveals all 64 with nums[63] = 63,500 (the others 0), so sd = 63,500 < tw = 64,000 picks the LAST entry j = 63, asserts win0 == 63 and 7,000,000 <= Draw compute < 10,000,000; the gas line below is restated. Margin to the limit: 28.8 %, not 66.7 % | TestR34cPrizeV32Gas: 'gas r34/gt_prize_v32.bas:Draw compute 7120000 (71.2 %) storage 314'. TestR34dAud5PrizeDrawWorstGas: all revealed 7,120,000 (pinned) / storage 314; 63 forfeits + j = 63 wins 6,704,200 (67.0 %) / storage 316; both under the limits. KAT Q18 |

Invariants (TestR34cPrizeV32Invariants, 3 seeds): after every call the SC holds exactly burned + the current prize +
every `rf<r>` + every unwithdrawn entry; winner and paid follow the model with the strict cap; a no-reveal round makes
exactly its known funds refundable; at the end only the burn remains. Gas (TestR34cPrizeV32Gas): Draw worst case (64 revealed, winner j = 63) 7,120,000 compute (71.2 %)
of the 10,000,000 limit, storage 314 (AUD5-P1), every entrypoint within the limits.

## Stated limits (no contract change; damage bounded by a test)

- RA2-I1 censoring producer: a producer that censors other entrants' reveals redirects the draw; the gain is at most
  the paid prize, which v3.2 caps strictly below rbond (`MIN(rbond, maxn * fee) - 1`); the censored entrant loses its
  bond (burned, nobody receives it) and the fee, never its principal. Size the reveal window over many producers.
  Bounded by TestR34cPrizeV32StatedCensorWhaleBound.
- RA2-I1 same-block Enter: closed by `dly` (above); a producer may still order the Enters of block rs (all entrants
  can reach that block, so it is a mempool race, not a privilege of the Draw caller).
- RA2-I1 whale dominance: the win chance is the weight share (principal-weighted by design); every entrant, winner or
  not, gets principal + bond back, so a whale costs the others at most their fee. Bounded by the same test.
- RA2-I2 (a) long salt: the commit hides the salt, so no contract rule can refuse it at Enter. A call's arguments are
  charged as storage gas: a 1,024-byte salt reveals at 1,147 storage gas, a 20,000-byte salt cannot be revealed
  within the 20,000 a call can buy (both versions). Damage: that entrant's own bond and fee; principal back by
  Withdraw; the round is unaffected (TestR34cPrizeLongSaltBounded). Client rule: the helpers use
  `gtlib.new_password()` salts (32 hex characters, `secrets.token_hex(16)`; playbooks/gtlib.py).
- Fund is accepted only after Freeze and only in [Freeze or Draw block, rs + commitw] (AUD1-P1, AUD1-P3).
- Sponsor funds in a round WITH a revealed entry are a gift: the cap pays at most `cap - 1` per round and the rest
  carries to later winners; they are not refundable (RefundFund covers only a round that ended without a reveal).
- Anonymous funds cannot be refunded (no signer to pay) and carry forward.
- AUD1-P2 secret reuse: a (num, salt) pair reused across rounds or deployments is public after its first Reveal; a
  later entrant can then pick its own number to win that draw. Gain <= the paid prize < MIN(rbond, maxn * fee); the
  victim loses its chance, never principal or bond. Client rule: fresh num and salt per Enter (gt_cycle m3_round).
- AUD1-P3 censoring funder: a known funder that is the block producer for the whole reveal window can censor every
  reveal and get its fund back (a no-reveal round refunds known funds); it gains nothing, the censored entrants lose
  bond and fee (burned). Same class as RA2-I1: size revealw over many producers. Fund is refused after the commit
  phase, so a fund cannot be placed once the reveal state is known.
- AUD2-P1 anonymous call: the header's "no participant loses principal" holds for signed calls only. Any call from
  an anonymous signer (ring size > 2) that reverts loses its whole deposit (principal, bond and fee); Enter always
  reverts for the zero signer and Fund reverts before Freeze and after rs + commitw (SV-08 rule, widened). Client
  rule: ring size 2 for every SC call (`playbooks/gt_cycle.py` Cycle.call, KAT Q15).
- AUD2-P2 maximum lock: principal, bond and (since AUD3-S2 / AUD4-P1 only after an Enter the boost raised) MAT stake are locked at most dly + commitw + revealw + 1 <= 1,000 +
  100,000 + 100,000 + 1 = 201,001 blocks from Freeze or the previous Draw, set and visible before Freeze; Draw is
  permissionless after the reveal phase.
- MAT strays that reach the SC are swept only before Freeze; after Freeze every entrypoint but StakeMAT refuses MAT
  (nomat), so no stray can arrive.
- Reorg across the commit deadline (audit round 3 AUD3-C1, PLAUSIBLE; the DVM simulator cannot reorg): a producer that
  re-mines the deadline block after the Reveals are public could add its own Enter. Client rule, no contract change:
  playbooks/gt_cycle.py m3_round sends Reveal only at rs + commitw + 9 (the deadline block STABLE_LIMIT = 8 deep,
  config/config.go:79; gt_cycle.reveal_after) and refuses a revealw below 11 before any Enter is paid. Since AUD4-P2
  the contract refuses revealw < 11 (SetParams 30, default 20), and m3_round reads the stored windows
  (gt_cycle.prize_windows), so neither the owner nor a stale plan can make the client's reveal height miss the window.

## STORED KEYS (v3.2)

global: owner, rbond, commitw, revealw, maxn, boost, minmat, mat, frozen, rd, rs, fee, minp, burned, dly, ver.
Per round r: n<r>, prize<r>, tw<r>, sd<r>, forf<r>, win<r>, paid<r>, drawn<r>, fk<r>, rf<r> (only after a no-reveal
Draw); funder: f<r>:<signer>; entry q = r_j: p<q>, a<q>, t<q>, h<q>, v<q>, x<q>, in<r><signer>; stake: ms<signer>,
ml<signer> (only after a boosted Enter, one whose boost raised the weight: AUD3-S2, AUD4-P1).
