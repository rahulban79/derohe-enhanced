#!/usr/bin/env python3
"""test_gt_omv_sponsor_r34f.py — KAT: the OMV measurement reads the sponsor run's records (R34f, 2026-11-22, GT-B69:
the mainnet sponsor record says "measure with miner_value.py (tips are the calls with tip > 0)", but load_calls read
only gt_cycle / gt_pool / gt_pool_close records, so the 10 tips and the escrow calls were never split by miner key).

  O1 load_calls over a directory with a gt_sponsor_mainnet_* record returns its calls (kind sponsor, fee, bh, entry)
  O2 a sim sponsor record (gt_sponsor_sim_*) is not read (mainnet only)
Planted defect: the sponsor pattern is gone.
  python3 -I harness/kat/test_gt_omv_sponsor_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
MV = ROOT / 'harness/gametheory/miner_value.py'


def load(src=None):
    sys.path.insert(0, str(MV.parent))
    spec = importlib.util.spec_from_file_location('mv_sp_kat', MV)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(MV)
    exec(compile(src if src is not None else MV.read_text(), str(MV), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    with tempfile.TemporaryDirectory() as d:
        calls = [{'who': 'm1', 'sc': 'beacon', 'entry': 'Publish', 'tip': 3000, 'fee': 3739, 'fees_set': 3739,
                  'txid_prefix': 'f2caa04c7a05', 'bh': 7939015},
                 {'who': 'm1', 'sc': 'pool', 'entry': 'Fund', 'tip': 0, 'fee': 600, 'txid_prefix': 'b2102506623d', 'bh': 7939003}]
        (Path(d) / 'gt_sponsor_mainnet_20261122T072918.json').write_text(json.dumps({'run': 'r34f-sponsor-mainnet', 'calls': calls}))
        (Path(d) / 'gt_sponsor_sim_20261122T000000.json').write_text(json.dumps({'run': 'sim', 'calls': [dict(calls[0], txid_prefix='aaaaaaaaaaaa')]}))
        got = m.load_calls([Path(d)])
    sp = [c for c in got if c['kind'] == 'sponsor']
    o1 = (len(sp) == 2 and {c['prefix'] for c in sp} == {'f2caa04c7a05', 'b2102506623d'}
          and sum(c['fee'] for c in sp) == 4339 and {c['bh_record'] for c in sp} == {7939015, 7939003})
    out.append(('O1', o1, [(c['kind'], c['prefix'], c['fee']) for c in got]))
    out.append(('O2', not any(c['prefix'] == 'aaaaaaaaaaaa' for c in got), None))
    return out


MUTANTS = [("            ('sponsor', 'gt_sponsor_mainnet_2*.json'))\n", "            )\n", 'the sponsor pattern is gone')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d if d else ''}")
    src = MV.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f OMV sponsor-records KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
