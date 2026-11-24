<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify audit-gt_prize P2: Sybil fill once prize > maxn*fee

Verdict: NOT REFUTED. The mechanism holds. The +18,000 figure is overstated. Severity adjusted: medium -> low.

## Reproduced
- Clone audit-gt_prize @ c72cae0d: `nice -n 15 go test ./dvm -run TestR34AuditPrizeSybilFillAboveFees -count=1 -v`
  printed "CONFIRMED P2: 32 Sybils put in 384000, took out 402000: net +18000; the honest entrant was refused" and the test PASSED.
- Contract logic (gt_prize.bas): Enter has no cap other than maxn (:136). The fee is flat (:137, :155). Fund is permissionless and unbounded (:121-126). An empty round carries its prize forward (:199, :440). Draw pays the whole prize to one revealed entry (:312-320). Draw sets rs = BLOCK_HEIGHT (:420). If all 32 slots belong to one party, that party wins with certainty and the honest Enter reverts at :136.

## Where the PoC falls short of the real chain
1. Tx fees are left out. The mainnet record harness/runtime/gt_cycle_mainnet_20261118T050346.json shows these fees for gt_audit calls: Enter 600, Reveal 600, Withdraw 244. No gt_prize calls are in that record, so this is a proxy and UNVERIFIED for gt_prize.
   - Per Sybil: about 1,444 atomic. For 32 Sybils: about 46,208, plus one Draw.
   - At prize 50,000: cost is 32,000 in entry fees + about 46,208 in tx fees = about 78,208. The attacker nets about -28,000, not +18,000.
   - Real break-even is roughly prize > maxn*(fee + ~1,444), about 78k atomic, not 32k.
2. The deployed commitw is 20 (record params.prize). The PoC uses the default 10. This does not change the logic.
3. The simulator runs the 32 Enters in the same block as Draw and after it. On chain the miner picks the order of txs inside a block, so filling in the Draw block is not guaranteed. The honest party also has a 20-block window. The lockout is a race the attacker can win easily, because it can call Draw itself and broadcast all 32 Enters at once. It is not a certainty.
4. Profit needs a sponsor to fund past about 78k atomic (about 0.78 DERO). The attacker cannot profit by funding the prize itself.

## Context: the profit is not specific to Sybils
Weight is the principal (:130-144), so one whale with a large principal already takes almost all of the weight while paying a single fee. The no-loss lottery is principal-weighted by design. What only a Sybil fill adds is (a) certainty instead of a very high probability and (b) locking honest entrants out (DoS on participation).

## The proposed fix
- Capping the payout at min(prize, rbond, n*fee) does make a fill unprofitable. But it also caps every payout at the fees the entrants paid, so the sponsor-funded prize the mechanism exists for is gone. It is a correct fix for this bug that breaks the design.
- Starting the commit window d blocks after Draw does not stop a fill: the race just starts later. It only removes the Draw caller's same-block edge.
- Better options:
  - Enforce an invariant at Fund and at carry so that the prize stays at or below maxn*fee. Or scale the per-entry fee so that fee >= prize/maxn when Enter runs.
  - Optionally close the lockout with a larger maxn, or split the prize when one party holds most slots. A contract cannot detect Sybils, so this half can only be mitigated.
  - All of these are contract-level: NON-CONSENSUS (no DVM or chain change). Per D-21, any upgrade is a new contract deployment.
