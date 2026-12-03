#!/usr/bin/env python3
"""test_b112_verdict_r36.py — KAT: GT-B112 the 2-sigma verdict of the payoff spread (harness/gametheory/payoff_spread.py
verdict) and the campaign driver's pure parts (harness/gametheory/b112_campaign.py).

  V1  below the required full cycles the verdict is NOT-DECIDABLE (the R34 record, pinned as the fixture
      harness/kat/fixtures/gt_payoff_spread_mainnet_r34.json: 2 cycles, z -1.72)
  V1b the live mainnet record (R36: 4 cycles): the verdict recomputed from its summary equals the stored verdict
  V2  at >= required cycles: |mean| > 2 se -> DIFFERENT, |mean| <= 2 se -> CONSISTENT; the band is mean +- 2 se with
      se = sd / sqrt(n)
  V3  n_needed = ceil((2 sd / |mean|)^2) and cycles_needed from the measured participants per cycle
  V4  campaign: the mainnet cycle command reuses the installed generation (run r34e-mainnet-v4, no install flag), and
      --mainnet-confirm is added only on mainnet when confirmed; the audit is pinned (single-source) on mainnet only
  V5  new_records: only the records that appeared during the cycle
  V6  first_mined: the first wallet's normal miniblocks (the final integrator slot excluded, gtlib.m1_slots)
Planted defects: one per condition (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_b112_verdict_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, math, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'ps': ROOT / 'harness/gametheory/payoff_spread.py', 'camp': ROOT / 'harness/gametheory/b112_campaign.py'}


def load(key, text=None):
    f = SRC[key]
    if text is not None:
        f = SRC[key].parent / f'_kat_{key}_{uuid.uuid4().hex}.py'
        f.write_text(text)
    try:
        sp = importlib.util.spec_from_file_location(f'{key}_{uuid.uuid4().hex}', f)
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        return m
    finally:
        if text is not None:
            f.unlink()


def kats(P, C):
    out = []
    r34 = json.loads((ROOT / 'harness/kat/fixtures/gt_payoff_spread_mainnet_r34.json').read_text())
    v = P.verdict(r34['summary'], len(r34['cycles']))
    out.append(('V1 R34 record (fixture) not decidable', v['verdict'] == 'NOT-DECIDABLE' and v['cycles'] == 2, v))
    live = json.loads((ROOT / 'harness/runtime/gt_payoff_spread_mainnet.json').read_text())
    v = P.verdict(live['summary'], len(live['cycles']))
    out.append(('V1b the live record: recomputed verdict equals the stored one, decidable at >= 4 cycles',
                v == live['verdict'] and v['cycles'] >= 4 and v['verdict'] != 'NOT-DECIDABLE', v))
    s = {'participant_cycles': 16, 'mean_diff': -4000.0, 'sd_diff': 6000.0}
    v = P.verdict(s, 4)
    se = 6000 / math.sqrt(16)
    out.append(('V2 different', v['verdict'] == 'DIFFERENT' and v['band'] == [round(-4000 - 2 * se, 1), round(-4000 + 2 * se, 1)], v))
    v = P.verdict(dict(s, mean_diff=-2900.0), 4)
    out.append(('V2 consistent', v['verdict'] == 'CONSISTENT', v))
    v = P.verdict(s, 3)
    out.append(('V2 3 cycles still not decidable', v['verdict'] == 'NOT-DECIDABLE', v))
    v = P.verdict(s, 4)
    out.append(('V3 n_needed', v['n_needed'] == math.ceil((2 * 6000 / 4000) ** 2) and v['cycles_needed'] == math.ceil(9 / 4), v))
    c = C.cycle_cmd('mainnet', 'r34e-mainnet-v4', 'm1', 'p.json', C.MAINNET['args'], True)
    c0 = C.cycle_cmd('mainnet', 'r34e-mainnet-v4', 'm1', 'p.json', C.MAINNET['args'], False)
    cs = C.cycle_cmd('sim', 'r', 'm1', 'p.json', [], True)
    out.append(('V4 mainnet reuse, confirm', C.MAINNET['run'] == 'r34e-mainnet-v4' and '--mainnet-confirm' in c
                and '--mainnet-confirm' not in c0 and '--mainnet-confirm' not in cs and '--rebuild' not in c, ''))
    out.append(('V4 pinned audit on mainnet', '--pin' in C.audit_cmd('mainnet', 'x') and '--pin' not in C.audit_cmd('sim', 'x')
                and '--write' in C.audit_cmd('sim', 'x'), ''))
    out.append(('V5 new records', C.new_records({'a': 1}, {'a': 1, 'b': 2}) == ['b'], ''))
    ms = {10: ['A'] * 9 + ['A'], 11: ['B'] * 9 + ['A']}
    out.append(('V6 first_mined counts normal miniblocks only', C.first_mined(ms, 'A') == 9 and C.first_mined(ms, 'B') == 9
                and C.first_mined(ms, 'Z') == 0, (C.first_mined(ms, 'A'), C.first_mined(ms, 'B'))))
    return out


MUTANTS = [
    ('ps', "    if int(cycles) < int(required):\n", "    if False:\n", 'V1: verdict below the required cycles'),
    ('ps', "    if abs(mean) > sigma * se:\n", "    if abs(mean) > se:\n", 'V2: 1 sigma'),
    ('ps', "float(summ['sd_diff'])\n    se = sd / math.sqrt(n)\n", "float(summ['sd_diff'])\n    se = sd\n", 'V2: se without sqrt(n)'),
    ('ps', "    out['n_needed'] = math.ceil((sigma * sd / abs(mean)) ** 2) if mean else None\n",
     "    out['n_needed'] = math.ceil(sigma * sd / abs(mean)) if mean else None\n", 'V3: n_needed not squared'),
    ('camp', "    return c + (['--mainnet-confirm'] if network == 'mainnet' and confirm else [])\n",
     "    return c + (['--mainnet-confirm'] if confirm else [])\n", 'V4: confirm off mainnet'),
    ('camp', "            '--write', '--no-metrics'] + (['--pin'] if network == 'mainnet' else [])\n",
     "            '--write', '--no-metrics']\n", 'V4: mainnet audit not pinned'),
    ('camp', "    return sorted(set(after) - set(before))\n", "    return sorted(set(after))\n", 'V5: old records re-audited'),
    ('camp', "    return sum(sum(1 for x in gtlib.m1_slots(ms) if x == address) for ms in miners_by_h.values())\n",
     "    return sum(sum(1 for x in ms if x == address) for ms in miners_by_h.values())\n", 'V6: the integrator slot counted'),
]


def main():
    res = kats(load('ps'), load('camp'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        src = SRC[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            mods = {'ps': load('ps'), 'camp': load('camp')}
            mods[key] = load(key, src.replace(a, b))
            dead = not all(ok for _, ok, _ in kats(mods['ps'], mods['camp']))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 B112 verdict KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
