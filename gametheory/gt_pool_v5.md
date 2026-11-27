# gt_pool v5 — design spec (R35 GT-B140 / GT-B141 / GT-B146; child rft D-GT-86)

**Status: DESIGN, NOT INSTALLED.** The contract `gametheory/contracts/r35/gt_pool_v5.bas` has run on the DVM simulator
only (`dvm/r35_pool_v5_test.go`) and in the econsim model (`harness/gametheory/econsim.py` `r35_pool_v5`). Nothing here
was sent to mainnet or testnet. A mainnet install is a user decision. It needs the steps in §7 first.

All figures are atomic units (1 DERO = 100,000). Every number below is re-derived by `python3 -I
harness/gametheory/pool_econ.py` (record `harness/runtime/gt_poolecon_mainnet.json`). It reads the committed records
named in each line.

## 1. What the v4 records show

### K6: proof cost per credit against payout per credit

Source: the 9 pool v4 mainnet records `gt_pool_mainnet_20261121T140153` … `20261123T091540`. Member net = claims +
prover-fee refunds (Fp) − (proof + anchor + claim fees).

| epoch | proof + anchor fees | credits | claims | refunds Fp | member net | cost / credit | claim / credit | refund / credit |
|---|---|---|---|---|---|---|---|---|
| 19,834 | 73,746 | 9 | 1,950 | 4,000 | −68,033 | 8,194 | 217 | 444 |
| 19,836 | 74,812 | 9 | 4,316 | 10,000 | −60,970 | 8,312 | 480 | 1,111 |
| 19,842 | 55,105 | 8 | 5,924 | 10,000 | −39,655 | 6,888 | 740 | 1,250 |
| 19,844 | 44,458 | 5 | 8,890 | 10,000 | −26,042 | 8,892 | 1,778 | 2,000 |
| 19,846 | 73,463 | 10 | 13,742 | 20,000 | −40,195 | 7,346 | 1,374 | 2,000 |
| 19,851 | 40,477 | 6 | 17,690 | 12,000 | −11,261 | 6,746 | 2,948 | 2,000 |
| 19,853 | 19,746 | 4 | 12,689 | 8,000 | +706 | 4,936 | 3,172 | 2,000 |
| 19,854 | 229 | 0 | 0 | 0 | −229 | — | — | — |
| 19,855 | 39,508 | 7 | 16,338 | 14,000 | −9,407 | 5,644 | 2,334 | 2,000 |
| **total** | **421,544** | **58** | **81,539** | **88,000** | **−255,086** | **7,268** | **1,406** | **1,517** |

- All fees together are 451,124. Claims are 81,539, which equals gt_status `provenance_totals.outC`. Refunds are 88,000,
  which equals `outP`.
- The ledger finding (GT35-01) left out the refunds. With them the loss per credit is 4,398, not 5.6–7.7k.
- In 3 of the 9 epochs one member was credited and the claim was exactly 30 % of P0 (19,834, 19,853, 19,855). The cap
  was binding there.
- The provers rotate over all five operator wallets. No epoch was self-proved by its claimant, so this is an operator
  subsidy, not a loss measured on an outside member.
- The median proof fee is 1,784 over all 239 proofs and 1,425 over the 65 chunked proofs (ProveBlockC /
  ProveParentC). Every Anchor cost 229 and every Claim cost 237.

### K7: where the sponsor inflow went

Source: `gt_status_mainnet.json` (height 7,952,175).

- Live pool v4: inflow 905,000 (inF 5,000 + inS 900,000) = burned 181,000 + unclaimed pots 554,461 + refunds outP 88,000
  + claims outC 81,539. The identity holds.
  - Delivered to members as claims: 9.0 %. As claims plus refunds: 18.7 %.
  - Unclaimed: 61.3 %.
  - The pool has been idle since epoch 19,855: 25 epochs at current epoch 19,880.
- Pool pots over three generations (`gt_supply_lock_mainnet.json`, height 7,952,175): 834,141 in total.
  - v4: 554,461
  - v3: 224,900
  - retired r33 v2: 54,780
- Parked in all game contracts: 1,660,148, which equals supply_lock `totals.temporary`. Split by how it can leave:

| class | atomic | what |
|---|---|---|
| conditional | 805,366 | pool v4 + v3 pots (Claim after future credited proofs; Rollover only moves them) and prize v3 / v4 carried pots (a later round's winner) |
| stranded | 54,780 | the retired r33 pool's pots (no prover runs for a retired generation) |
| unverified | 800,002 | attest v3 200,000 + attest v4 600,002: the records do not show which keys hold it (juror stakes would leave by Unstake). This is not classified further here. |

### K8: expected net of a self-prover

Model: econsim `r35_pool_v5`, seed 35, 120 epochs.
- Member share 0.007979: K 2,293 normal miniblocks over 287,363 slots, measured at mean 22,341 H/s. The exact 95 %
  interval is 0.7657 %–0.8312 %.
- Walk lengths are drawn from `gt_proof_walks_mainnet.json`.
- Chunk proof fee 1,425, Anchor fee 229.
- Two inflows: 10,000 per epoch (a 1 DERO Fund every epoch in steady state) and 54,460 (the measured P0 of epoch 19,855).

Mean net per epoch of the solo outsider (scenario S1):

| inflow | rule set | prove every member block | payout rule (claim + refund ≥ fees) | safe rule (refund ≥ fees) | stranded pot |
|---|---|---|---|---|---|
| 10,000 | v4 | −249,433 | +376 | +2,156 | 70 % |
| 10,000 | v5 | −245,233 | +3,475 | +6,356 | 0–7 % |
| 54,460 | v4 | −220,707 | +8,875 | +14,333 | 70 % |
| 54,460 | v5 | −200,773 | +28,722 | +30,549 | 0 % |

What this shows:
- Proving every member block loses heavily under both versions. About 27 member blocks per epoch × (6.4 proofs × 1,425
  + 229) is far above any pot. No payout rule in the contract can fix that, because refunds come out of the same pot.
- A positive EV needs the playbook rule (§3) as well as v5.
- The full table (S1 to S4, both inflows, v4 / v5, three policies) is in the record under `k8.rows`.
- `econsim.r35_pool_v5_check` asserts four facts (F1–F4). They hold for seeds 1, 2, 3, 7, 32 and 35 at 40 epochs, and
  for seed 35 at 120 epochs.

## 2. The four contract changes (v4 → v5)

`diff gametheory/contracts/r34/gt_pool_v4.bas gametheory/contracts/r35/gt_pool_v5.bas` shows only these changes:

1. **Prover fee per walk step** (pproc 290–312).
   - Every successful proof by a registered prover adds one step to `ws_<tag>`. The counter saturates at `wmax` = 8.
   - A proof that credits pays `pfee × steps`, counting itself. The payment is cut to what `pcap` % of the epoch inflow
     and the pot still hold, and the steps then reset.
   - v4 paid one `pfee` per crediting proof. A walk of L proofs was therefore refunded 2,000 against L × 1,425 + 229.
   - `pfee` = PF is an install argument (500–20,000). The design value is 1,700, at least one chunk step plus one
     Anchor (1,654). With it, a refunded walk of any length covers its fees.
2. **Cap = max(cap, 100 / n_credited)** (credit 155 counts `nc<e>`; Claim 155–160).
   - One credited member takes its whole pot. Two members take up to half each.
   - From 4 credited tags the 30 % whale cap applies unchanged.
   - Credits can be added only before `(e + 1) L + grace` (pproc 150, Late 90) and claims only from that height (Claim
     40), so `nc<e>` is final when it is read.
3. **10,000 weight base** (credit 50, 90–105).
   - v4's base of 100 floors `100 s / S × tierf / 100` to 0 for any lock below 4 % of S on the 2,000 tier (§5).
   - The ratios W / TW are unchanged.
4. **Sunset(e)**: the owner's exit for a dormant pot.
   - Conditions: owner only, no deposit, e's claim window closed (`(e + 5) L + grace`), and no tag credited for `dorm` =
     32 epochs (`lastc` is the last credited epoch, starting at the install epoch).
   - It pays `P<e>` to the owner and records `Fz<e>` and `outZ`.
   - v4 has no owner path to DERO (gt_pool.md I14). v5 gives one, only after 32 epochs (12,800 blocks, about 2.75 days at
     4,653.2 blocks/day) with no credited work. A credit resets the clock.

The conservation identity becomes: inF + inS + inM = burned + Σ P + outP + outC + outM + outZ + stk. It is checked after
the tests' calls (`v5Run.conserve`).

## 3. The proof payout rule (playbook, both versions)

`playbooks/gtlib.proof_payout_ok` is called from `gt_pool_cycle.payout_gate` after the existing cost cap
`proof_budget_ok`. A walk is made only while:

    claim_weight × marginal_claim + refund ≥ walk fees

- `marginal_claim` = `gtlib.marginal_claim(P, W, add, ours, cap, version)`: what our tags gain from the walk's credits
  under the contract's own Claim rule. With one credited member on v4, every credit after the first gains 0.
- `refund` = `gtlib.prover_refund` under the contract's pproc rule (v4: one pfee per crediting proof; v5: pfee × steps ≤
  wmax).
- `claim_weight` = 1 (the default `rule`) counts the claim as it stands when the walk is made. Later credits of other
  members can dilute it. With 4 members at a 10,000 inflow the v5 means were −179 … +95 (econsim S4).
- `claim_weight` = 0 (`safe`) makes a walk only when its refund alone covers its fees. Such a walk never loses, and on v5
  `safe` was non-negative for every member in every scenario (fact F3). **Recommended for v5 with more than two members.**
- `--operator-subsidy` makes a refused walk anyway and labels it `operator-subsidised` in the `walk_payout` event. The
  operator's money is then never reported as a member's EV.
- `gtlib.epoch_payout_ok` judges a whole epoch: fee per credit must be ≤ (claim + refund) per credit.
- `gt_announce` now prints fee, claim and refund per credit next to the cost of one proof.

## 4. Stated limits of the design

| id | limit | bound / test |
|---|---|---|
| L17 | With an unequal pair the cap still leaves the weight above 1 / n unclaimed (3:1 → 25 % of P0 to Rollover) | v4 leaves 45 % of P0 in the same case. dvm `TestR35PoolV5TwoMembersCap` (record `two_unequal`) |
| L18 | Walk steps are counted per prover, not per walk. A registered prover can prove up to wmax uncredited blocks and cash them at its next crediting proof | It gains at most wmax × (PF − step fee) = 8 × (1,700 − 1,425) = 2,200 per crediting proof. That proof needs real member work. All refunds stay ≤ pcap % of the epoch inflow (dvm `TestR35PoolV5WmaxAndPcap`) |
| L19 | Sunset trusts the owner with dormant pots | Only after 32 epochs without any credit, and only for epochs whose claim window closed. It is refused while any later credit is younger than dorm (dvm `TestR35PoolV5Sunset`) |
| L20 | A walk longer than pcap room / PF is only partly refunded | The payout rule counts the cut refund (`prover_refund` mirrors pproc 305–311) |
| L21 | The 10,000 base changes every W / TW key the tooling reads | `pool_audit` / `pool_v4` must learn v5 before an install (§7) |

## 5. GT-B146: the O9 lock plan (plan only; the mainnet step is the user's)

Source: `pool_econ.lock_plan` over `gt_sizing_last.json` r8.surplus_atomic 17,146 (the R34 plan) and gt_status `S`
500,000.

- Lock 17,146 on the shortest tier T = 2,000 for one tier period (5 epochs), then Unlock. This is at or below the surplus.
- Committed lock-DERO-blocks: 34,292,000.
- R4: operator locks only with 0 external tags (supply_lock pool_members external 0 at 7,952,175) and on the shortest
  tier. This is within the plan.
- **Parameter defect, recorded:** on v4 such a lock credits weight 100 + floor(100 × 17,146 / 500,000) × 25 / 100 = 100,
  a boost of exactly 0.
  - A v4 lock moves any pot share only from 20,000 (4 % of S) upward.
  - So the exercise would show K2 > 0 (lock-DERO-blocks) with a realized transfer of 0. That exercises Lock and Unlock
    but not the boost.
  - On the v5 base the same lock weighs 10,085 (+0.85 %), measured in dvm `TestR35PoolV5FineWeights`.
- Real-money gate: the 17,146 deposit is a `lock` debit of the declared round budget (§6). Without a user-declared R35
  budget, `gt_pool_cycle` refuses it.

## 6. R8: one declared round budget (GT-B142, D-GT-54)

`gtlib.budget_check` / `budget_reserve` read `harness/runtime/gt_round_budget_<round>.json`. The budget counts only with
status `declared`, `declared.by` `user`, a positive integer `budget_atomic`, and an optional `split` per kind.

The debit ledger is private run state, `GT_HOME/budget/<round>.jsonl`. A reserve is written before the send and never
released automatically.

`PoolCycle.call` reserves every pool deposit before it is sent: Fund, the rollover make-whole Fund (kind
`rollover_fund`), Register, Lock and MakeWhole.

- Mainnet with no declared budget refuses (`gtlib.BudgetRefused`), so the default is refuse.
- A sim run without a budget file is allowed and labelled.
- `fund_scheduled` refuses a Fund for an epoch nobody proves: `--max-proofs 0`, or `--anchors 0` in fixed-depth mode.
  Epoch 19,854 was funded 100,000 with 0 proofs.
- Every epoch record carries `budget` {round, declared, spent, by_kind}.

## 7. Before any install (user decision)

1. Teach the tooling v5: `pool_audit` (the 10,000 base, nc, ws, Fz / outZ in the conservation),
   `pool_v4.deposit_precheck` (PF, Sunset), `gt_pool_cycle --pool-version 5` (install args S, PF), and the
   `payout_gate` v5 path (already in place: steps = walk length).
2. A D-GT-37 independent re-audit of the diff in §2.
3. A testnet or sim pre-flight with tagged miners (`gt_pool_cycle --network sim --pool-version 5`).
4. A user-declared R35 budget (§6).
5. A retirement playbook for v4: Rollover the due pots into proven epochs, or leave them as stated limit L16, before the
   new generation is funded.
