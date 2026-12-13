#!/usr/bin/env python3
"""test_emission_schedule_r36g.py — KAT: reward_intel.py --emission computes the emission still to come and a rate of
k x the miners' emission from the anchored Go formulas (R36g GT-B199).

  T1  at height 8,033,504: reward 0.3075, CalcSupply 16,906,773.876 DERO (GetInfo total_supply 16,906,773 there),
      formula maximum 20,893,411.396, remaining 3,986,637.52, remaining before the halving at 14,000,000
      1,834,697.52; k = 10: 1,230 DERO per 400-block epoch, 103,320 per 84-epoch period, 206,640 per two
  T2  the halving boundary: 13,999,999 is one block before it; at 14,000,000 the reward and the rate halve and the
      next halving is 21,000,000
  T3  the end: at 112,000,000 nothing remains and the reward is 0; at height 0 the remaining is everything after the
      premine and the registration grants
  T4  identities at many heights: supply + remaining = maximum; per period = per epoch x P; two periods = 2 x per
      period; the rate is linear in k; k x remaining exceeds today's supply exactly when it is larger
  T5  bad inputs (k 0, height -1, period 0) raise ValueError
  T6  CLI: --emission without --height is refused (exit 2); with it prints the JSON (1,230.0 DERO per epoch at k 10);
      --amount 1,000,000 lasts 813 epochs; no file is written
  T7  the anchors the formulas come from are all OK (no DRIFT)
  T8  the static record (--json-only) carries the emission at the last live sample's height (none without a sample),
      and the GT pipeline refreshes that record after a passing anchor check, so the GT intelligence (gt_coherence's
      reward input, the game-theory page) never runs on a stale schedule
Offline: no node; T8 writes only inside a temporary directory.  python3 -I harness/kat/test_emission_schedule_r36g.py
exit 0 all pass and every planted defect caught · 1 otherwise
"""
import contextlib, io, json, os, sys, tempfile, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RI = ROOT / 'harness/gametheory/reward_intel.py'
GP = ROOT / 'harness/gametheory/gt_pipeline.py'
JSON_REFRESH = "        sh([sys.executable, '-I', 'harness/gametheory/reward_intel.py', '--json-only'], timeout=300)\n"
CHECK_THEN = "'harness/gametheory/reward_intel.py', '--check'], timeout=300)\n    if rc == 0:"


def load(src):
    m = types.ModuleType('reward_intel_kat')
    m.__file__ = str(RI)
    exec(compile(src, str(RI), 'exec'), m.__dict__)
    return m


def kats(ri, gp_src):
    res = []

    def t(name, fn):
        try:
            ok, info = fn()
        except Exception as e:                              # a crash is a failure, never a pass
            ok, info = False, f'{type(e).__name__}: {e}'
        res.append((name, ok, info))

    c, _ = ri.constants(ROOT)
    es = ri.emission_schedule

    def t1():
        d = es(8033504, c, 10, 84)
        want = {'reward': 30750, 'supply': 1690677387600, 'max_supply': 2089341139600, 'remaining': 398663752000,
                'next_halving_height': 14000000, 'blocks_to_halving': 5966496,
                'remaining_before_halving': 183469752000, 'end_height': 112000000, 'per_epoch': 123000000,
                'per_period': 10332000000, 'two_periods': 20664000000, 'k_x_remaining': 3986637520000,
                'k_x_remaining_exceeds_supply': True}
        bad = {x: (d.get(x), v) for x, v in want.items() if d.get(x) != v}
        return (not bad and d['supply'] // 100000 == 16906773), bad
    t('T1 the schedule at 8,033,504', t1)

    def t2():
        a, b = es(13999999, c, 10), es(14000000, c, 10)
        ok = (a['blocks_to_halving'] == 1 and a['reward'] == 30750 and b['reward'] == 15375
              and b['per_epoch'] == a['per_epoch'] // 2 and b['next_halving_height'] == 21000000
              and b['blocks_to_halving'] == 7000000)
        return ok, (a, b)
    t('T2 the halving boundary', t2)

    def t3():
        e, z = es(112000000, c), es(0, c)
        ok = (e['remaining'] == 0 and e['reward'] == 0 and e['per_epoch'] == 0
              and z['remaining'] == z['max_supply'] - c['PREMINE'] - c['REG_GRANTS'])
        return ok, (e['remaining'], z['remaining'])
    t('T3 the end of emission and height 0', t3)

    def t4():
        bad = []
        for h in (0, 1, 6999999, 7000000, 7504640, 8033504, 13999999, 14000000, 20999999, 50000000, 111999999):
            for k in (1, 3, 10):
                d, one = es(h, c, k, 84), es(h, c, 1, 84)
                if not (d['supply'] + d['remaining'] == d['max_supply'] and d['per_period'] == d['per_epoch'] * 84
                        and d['two_periods'] == 2 * d['per_period'] and d['per_epoch'] == k * one['per_epoch']
                        and d['k_x_remaining_exceeds_supply'] == (k * d['remaining'] > d['supply'])):
                    bad.append((h, k))
        five = es(8033504, c, 5)['k_x_remaining_exceeds_supply']        # 19.9 M > 16.9 M (and < the maximum)
        one = es(8033504, c, 1)['k_x_remaining_exceeds_supply']
        return (not bad and five is True and one is False), (bad, five, one)
    t('T4 identities over heights and k', t4)

    def t5():
        bad = []
        for args in ((8033504, c, 0), (-1, c, 1), (8033504, c, 1, 0)):
            try:
                es(*args)
                bad.append(args[0:1] + args[2:])
            except ValueError:
                pass
        return not bad, bad
    t('T5 bad inputs refused', t5)

    def t6():
        def run(argv):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = ri.main(argv)
            return rc, out.getvalue()
        before = sorted(os.listdir(ROOT / 'harness/runtime')) if (ROOT / 'harness/runtime').is_dir() else []
        rc0, o0 = run(['--emission'])
        rc1, o1 = run(['--emission', '--height', '8033504', '--k', '10', '--amount', '1000000'])
        import json
        d = json.loads(o1)
        after = sorted(os.listdir(ROOT / 'harness/runtime')) if (ROOT / 'harness/runtime').is_dir() else []
        ok = (rc0 == 2 and 'refused' in o0 and rc1 == 0 and d['dero']['per_epoch'] == 1230.0
              and d['dero']['per_period'] == 103320.0 and d['atomic']['amount_epochs'] == 813 and before == after)
        return ok, (rc0, rc1, d.get('atomic', {}).get('amount_epochs'))
    t('T6 the CLI', t6)

    def t7():
        r, code = ri.check(ROOT)
        drift = [a for a, s, _ in r if s == 'DRIFT']
        return (not drift and code == 0), drift
    t('T7 anchors OK', t7)

    def t8():
        with tempfile.TemporaryDirectory() as td:
            live = Path(td) / 'live.json'
            saved = ri.OUT
            try:
                ri.OUT = str(live)                      # Path(root) / an absolute path -> the temporary file
                _, none = ri.json_only(ROOT)
                live.write_text(json.dumps({'topoheight': 8033504, 'measured_at_utc': 'kat'}))
                _, d = ri.json_only(ROOT)
            finally:
                ri.OUT = saved
        e = d.get('emission_at_last_live') or {}
        src_ok = CHECK_THEN in gp_src and JSON_REFRESH in gp_src
        ok = (none.get('emission_at_last_live', 'absent') is None and e.get('remaining') == 398663752000
              and e.get('height') == 8033504 and e.get('k') == 1 and src_ok)
        return ok, (none.get('emission_at_last_live', 'absent'), e.get('remaining'), src_ok)
    t('T8 the static record and its refresh', t8)
    return res


MUTANTS = [
    ("    nxt = (h // rri + 1) * rri", "    nxt = (h // rri) * rri + rri - 1", 'T2: the next halving one block early'),
    ("    per_epoch = k * epoch_blocks * r", "    per_epoch = epoch_blocks * r", 'T1/T4: k ignored'),
    ("'per_period': per_epoch * period_epochs,", "'per_period': per_epoch * (period_epochs - 1),",
     'T1/T4: one epoch short per period'),
    ("    while calc_block_reward(end, c):", "    while calc_block_reward(end, c) > 1:",
     'T1/T3: the last reward era dropped from the maximum'),
    ("'k_x_remaining_exceeds_supply': k * (mx - now) > now}", "'k_x_remaining_exceeds_supply': k * (mx - now) > mx}",
     'T4: compared with the maximum instead of today\'s supply'),
    ("(int(round(a.amount * 100000)) // d['per_epoch'])", "(int(round(a.amount * 100000)) // d['per_period'])",
     'T6: the amount counted in periods, not epochs'),
    ("if last and last.get('topoheight') is not None else None)}", "if False else None)}",
     'T8: the static record drops the emission'),
]
GP_MUTANTS = [
    (JSON_REFRESH, '', 'T8: the GT pipeline never refreshes the static record'),
    ("timeout=300)\n    if rc == 0:   # r36g", "timeout=300)\n    if True:   # r36g",
     'T8: the record is refreshed after a FAILED anchor check'),
]


def main():
    base = RI.read_text(encoding='utf-8')
    gp = GP.read_text(encoding='utf-8')
    res = kats(load(base), gp)
    for name, ok, info in res:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ('' if ok else f'  {info}'))
    caught = 0
    plan = [(base, a, b, why, False) for a, b, why in MUTANTS] + [(gp, a, b, why, True) for a, b, why in GP_MUTANTS]
    for src, a, b, why, on_gp in plan:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            r = kats(load(base), gp.replace(a, b)) if on_gp else kats(load(base.replace(a, b)), gp)
            hit = not all(ok for _, ok, _ in r)
        except Exception:
            hit = False                                    # a crash is not a catch
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(plan)
    print(f'r36g emission schedule KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught '
          f'{caught}/{len(plan)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
