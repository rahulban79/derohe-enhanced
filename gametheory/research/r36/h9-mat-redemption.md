# H9: MAT redemption grant, the spec and its gate (R36, GT-B82)

Status: **spec written, gate evaluated: NO-GO.** No H9 contract is written or installed. D-GT-55 deferred H9 until the
watcher coverage `c` is measured. This page says what would have to be measured first.

## What H9 would be

gt_attest (M1) mints its own token, MAT. A claim on `k` normal miniblocks that is never challenged, or that is challenged
and upheld, mints `k * reward` MAT to the claimant. `reward` is 100 in the gt_attest v4 Initialize, line 30. MAT has no
DERO value today. H9 is a grant contract that would redeem MAT for DERO at a rate `rho`, in atomic DERO per MAT unit,
out of a sponsor-funded pool. This would turn MAT into a value to miners.

The risk is that a DERO value on MAT makes over-claiming pay. An over-claim inflates `k` above the key's normal
miniblocks. The bond (`bond` = 100,000 atomic per claimed miniblock, line 20) deters it only when an over-claim is
likely to be caught. So `rho` may be offered only while the catch probability is measured and high enough.

## Definitions

| Symbol | Definition | Source |
|---|---|---|
| `rho` | DERO paid per MAT unit redeemed (atomic) | the proposed H9 parameter. None is proposed while the gate refuses. |
| `c_hat` | decided coverage: outside claims whose watcher decision can be decided under the stated M1 rule (`ok` or `over-claim`), divided by all outside claims | `playbooks/gt_watch.py` record, `harness/gametheory/gt_external.py` `b60_rule` |
| `c_lo` | the one-sided Clopper-Pearson lower bound of `c_hat` at 95 % | `harness/gametheory/h9_gate.py` `cp_lower` |
| `q` | the probability that the jury upholds a correct challenge, at the assumed honest stake share | `harness/runtime/gt_juror_mix_dvm.json` (DVM juror mix, GT-B158) |
| `caught` | `c_lo * q` | |
| `v*(c)` | `caught * bond / ((1 - caught) * reward)`: the MAT value below which an over-claim has negative expected value | inverse of `econsim.m1_critical_bond` |

Why `v*` has this form: an over-claim of `k + d` miniblocks earns `(1 - caught)(k + d) r v` in MAT value and loses
`caught (k + d) B` in bond. This is negative exactly when `v < caught B / ((1 - caught) r)`, whatever `k` and `d` are.
At `caught = 0`, `v* = 0`, so any positive rate pays an over-claimer. At `caught = 1`, `v*` is unbounded.

Only claims the watcher can decide count as covered. The following are counted as not covered:

- `unresolved`: an unresolved header slot may belong to the key.
- `final-band`: a v3 claim made before the rule was stated. It is grandfathered and never challenged.
- An off-vocabulary decision such as the pre-R34c `ambiguous`.
- An unchecked claim (no decision).

None of these can be challenged, so none of them is deterred.

## The gate (all conditions must hold; a missing input is NO-GO)

| Id | Condition |
|---|---|
| H9-1 | at least 5 distinct outside claimants. This is the OR-8 k-anonymity floor: a population, not one account. |
| H9-2 | at least 20 outside claims. With 20 of 20 decided, `c_lo` = 0.861. |
| H9-3 | at least 2 watcher polls. |
| H9-4 | every decision is in the `b60_rule` vocabulary, and the record has its two-node read point (`nodes`). |
| H9-q | a juror-mix record gives `q` at the assumed honest share (default 0.6). |
| H9-5 | `rho < 0.5 * v*(caught)`. This is a 2x margin, the same margin the enhancement stage uses when it sizes the bond. |

## Verdict (R36)

The input is the committed watch record of 2026-11-20, which has one poll. The result is
`harness/runtime/gt_h9_gate_mainnet.json`: **NO-GO**.

| Condition | Value | Result |
|---|---|---|
| H9-1 | 1 claimant | fails |
| H9-2 | 2 claims | fails |
| H9-3 | 1 poll | fails |
| H9-4 | both claims are `ambiguous`, and there is no `nodes` field | fails |
| H9-5 | `c_hat` 0, `c_lo` 0, `v*` 0 | fails |

The juror input exists: `q` = 1.0 at an honest share of 0.6.

A fresh `gt_watch --once` cannot change the verdict while there is one outside claimant. Conditions H9-1 and H9-2 need
outside claims, and outside claims depend on outside participation (GT-B19, a user decision).

To re-evaluate:

    python3 -I harness/gametheory/h9_gate.py --write

KAT: `harness/kat/test_h9_gate_r36.py`.

## What would change the verdict

1. Outside claims accumulate on the live gt_attest v4. On v4 every claim is decidable, because v4 states the rule.
2. The watcher polls each round under the D-GT-50 cadence.
3. `c_lo` rises toward 1.

Even at 25 of 25 decided claims (`c_lo` 0.887, `q` 1), `v*` is about 7,855 atomic per MAT unit, so `rho` must stay
below about 3,927 atomic per MAT unit. A spec review of the grant contract may start only after the gate says GO. The
contract would also need its own audit and the D-GT-37 re-audit rule before any install.
