#!/usr/bin/env python3
"""lock_sizing.py — R36 GT-B86: the sizing check of the R4 surplus for an operator lock with a non-zero v4 boost.

Evidence (gt_pool v4, harness/gametheory/pool_v4.py weight): a credited miniblock weighs 100 + min(100 s // S, 100) *
tier_f // 100 once the lock is one epoch old; the operator tier is the shortest (T 2,000), whose factor is 25 while
fewer than 2,000 blocks remain. At S 500,000 the R36 O9 lock of 17,146 gave 3 * 25 // 100 = 0 (record
gt_pool_lockex_mainnet_20261128T024814: operator_boost_weight 0), so no rollover make-whole could fall due. The
boost-1 floor is the smallest s with min(100 s // S, 100) * tier_f // 100 >= 1: 20,000 at S 500,000.

The R4 cap is the WS2 sizing surplus (pool_v4.sizing_surplus: surplus_atomic). R36 re-sizes it from the R36 budget
the user raised (harness/runtime/gt_round_budget_r36.json, 400,000): surplus = declared - mainnet deposits already
reserved (the private budget ledger, GT_HOME/budget/r36.jsonl; a returned lock still counts: an over-count) - the
reserved cost of every OTHER approved R36 mainnet step (harness/runtime/r36_close_plan.json cost_atomic, lane
L8-mainnet-gt). The lock is a deposit that comes back, so it may take only what nothing else of the round needs.

  python3 -I harness/gametheory/lock_sizing.py                      # print the check (offline: files only)
  python3 -I harness/gametheory/lock_sizing.py --write              # + harness/runtime/gt_lock_sizing_r36.json
  # the record is a --sizing-record for gt_pool_cycle --lock-plan / --lock-exercise (its surplus_atomic is the R4 cap)
Exit 0 the boost-1 lock fits the surplus · 3 it does not (Option B of the plan: close the residual) · 2 input missing.
"""
import argparse, datetime, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))

ROW = 'GT-B86'
LANE = 'L8-mainnet-gt'
OUT = 'harness/runtime/gt_lock_sizing_r36.json'


def boost(s, S, tf=25):
    """the v4 boost (weight - 100) of a lock s at contract S and tier factor tf, once one epoch old. Pure."""
    return min(100 * int(s) // int(S), 100) * int(tf) // 100 if int(s) > 0 and int(S) > 0 else 0


def boost_floor(S, tf=25, want=1):
    """the smallest lock s with boost(s, S, tf) >= want (want <= tf). Pure."""
    need = -(-100 * int(want) // int(tf))            # min(100 s // S, 100) must reach ceil(100 want / tf)
    if need > 100:
        return None
    return -(-need * int(S) // 100)                  # 100 s // S >= need  <=>  s >= need * S / 100


def other_costs(plan_rows, lane=LANE, row=ROW):
    """{row id: cost_atomic} of the lane's other approved mainnet steps (the close plan's cost_atomic; a row without
    one counts the fee-only B361 step at 1,000). Pure."""
    out = {}
    for r in plan_rows or []:
        if r.get('lane') != lane or r.get('id') == row:
            continue
        out[r['id']] = int(r.get('cost_atomic') or 1000)
    return out


def check(declared, spent, others, S, amount=None, own_fees=1500, tf=25):
    """the sizing decision. declared = the round budget; spent = mainnet deposits reserved so far; others = {row: cost};
    S = the installed pool's S; amount = the lock asked (default: the boost-1 floor). Pure."""
    floor = boost_floor(S, tf)
    amt = int(amount if amount is not None else floor)
    surplus = int(declared) - int(spent) - sum(int(v) for v in others.values()) - int(own_fees)
    reasons = []
    if boost(amt, S, tf) < 1:
        reasons.append(f'lock {amt} has boost {boost(amt, S, tf)} at S {S} (the boost-1 floor is {floor})')
    if amt > surplus:
        reasons.append(f'lock {amt} above the R36 surplus {surplus}')
    return {'S': int(S), 'tier_factor': int(tf), 'boost_floor': floor, 'amount': amt, 'boost_at_amount': boost(amt, S, tf),
            'declared': int(declared), 'spent_mainnet': int(spent), 'other_steps': others, 'own_fees': int(own_fees),
            'surplus_atomic': surplus, 'ok': not reasons, 'reasons': reasons}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--S', type=int, default=500000, help='the installed v4 pool S (gt_pool_v4_S_20261120.json)')
    ap.add_argument('--amount', type=int, default=None, help='the lock asked (default: the boost-1 floor)')
    ap.add_argument('--budget', default=str(ROOT / 'harness/runtime/gt_round_budget_r36.json'))
    ap.add_argument('--plan', default=str(ROOT / 'harness/runtime/r36_close_plan.json'))
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args(argv)
    import gtlib
    try:
        b = json.loads(Path(a.budget).read_text())
        rows = json.loads(Path(a.plan).read_text()).get('rows') or []
    except (OSError, ValueError) as e:
        print(f'lock_sizing: input unreadable ({type(e).__name__}: {e})')
        return 2
    if b.get('status') != 'declared' or not int(b.get('budget_atomic') or 0):
        print('lock_sizing: the R36 budget is not declared')
        return 2
    sp = gtlib.budget_spent(b.get('round', 'r36'), network='mainnet')
    d = check(int(b['budget_atomic']), sp['total'], other_costs(rows), a.S, a.amount)
    d.update({'row': ROW, 'round': b.get('round', 'r36'), 'decided_at': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
              'source': {'budget': 'harness/runtime/gt_round_budget_r36.json', 'ledger': 'GT_HOME/budget/r36.jsonl (mainnet lines)',
                         'costs': 'harness/runtime/r36_close_plan.json cost_atomic', 'weight': 'harness/gametheory/pool_v4.py weight'},
              'r8': {'ok': d['ok'], 'surplus_atomic': d['surplus_atomic']}})
    print(json.dumps(d, indent=1))
    if a.write:
        out = gtlib.write_record(OUT, json.dumps(d, indent=1) + '\n')
        print(f'written {out}')
    return 0 if d['ok'] else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
