#!/usr/bin/env python3
"""test_gt_gas_census_r34e.py — KAT for harness/gametheory/gas_census.py reading the R34e call-plan and close records
(2026-11-21: the census read only cycle and pool records, so the 50+ mainnet calls of the GT-B3 call plan and the 10 v3
Rollovers of gt_pool_close counted as never called).

  G1 call_plan_calls: only SENT rows become calls; the row's own version wins, else the scenario's version in the plan;
     a row with no version anywhere gets sha12 None
  G2 close_calls: a close call without sc becomes 'pool' with sha12 = sha256(record source)[:12]; a call that names its
     sc / sha12 keeps them
  G3 call_versions attributes a call by its own sha12 before the record's code_versions (one call-plan record mixes v3
     and v4 steps of the same contract)
Planted defects: every row counted; the plan version wins over the row's; close calls keep sc None; call_versions
ignores the per-call sha12.
  python3 -I harness/kat/test_gt_gas_census_r34e.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import hashlib, importlib.util, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gas_census.py'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('gas_census_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src_text if src_text is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    rec = {'steps': [
        {'scenario': 'beacon-owner', 'key': 'beacon', 'entry': 'SetHdr', 'outcome': 'sent', 'fee': 610, 'gas_est': {'gasstorage': 393}},
        {'scenario': 'beacon3-owner', 'key': 'beacon', 'entry': 'SetHdr', 'outcome': 'sent', 'fee': 610,
         'version': 'r34/gt_beacon_v3.bas#c3f2eff85376'},
        {'scenario': 'beacon-owner', 'key': 'beacon', 'entry': 'Accept', 'outcome': 'skipped'},
        {'scenario': 'x', 'key': 'beacon', 'entry': 'Cancel', 'outcome': 'failed'},
        {'scenario': 'nowhere', 'key': 'prize', 'entry': 'Fund', 'outcome': 'sent', 'fee': 226}]}
    sv = {'beacon-owner': 'gt_beacon.bas#a2885bb32555', 'beacon3-owner': 'gt_beacon.bas#a2885bb32555'}
    c = m.call_plan_calls(rec, sv)
    g1 = [(x['sc'], x['entry'], x['sha12']) for x in c] == [('beacon', 'SetHdr', 'a2885bb32555'), ('beacon', 'SetHdr', 'c3f2eff85376'),
                                                           ('prize', 'Fund', None)]
    out.append(('G1', g1, c))
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'p.bas'
        f.write_bytes(b'Function Rollover(e Uint64) Uint64\n')
        real = m.ROOT
        m.ROOT = Path(d)
        try:
            cc = m.close_calls({'source': 'p.bas', 'calls': [{'entry': 'Rollover'}, {'entry': 'X', 'sc': 'beacon', 'sha12': 'abc'}]})
        finally:
            m.ROOT = real
        want = hashlib.sha256(f.read_bytes()).hexdigest()[:12]
    g2 = [(x.get('sc'), x.get('sha12')) for x in cc] == [('pool', want), ('beacon', 'abc')]
    out.append(('G2', g2, cc))
    recs = [('gt_call_plan_mainnet_x.json', {'network': 'mainnet', 'run': 'r', 'code_versions': {'beacon': {'sha12': 'v4v4v4v4v4v4'}},
                                              'calls': [{'sc': 'beacon', 'entry': 'SetHdr', 'sha12': 'v3v3v3v3v3v3'}]})]
    cv = m.call_versions(recs, {}).get('mainnet', {})
    g3 = cv == {('beacon', 'v3v3v3v3v3v3'): {'SetHdr'}}
    out.append(('G3', g3, cv))
    return out


MUTANTS = [
    ("        if not isinstance(r, dict) or r.get('outcome') != 'sent' or not r.get('entry'):",
     "        if not isinstance(r, dict) or not r.get('entry'):", 'every row counted'),
    ("        ver = r.get('version') or scen_ver.get(r.get('scenario')) or ''",
     "        ver = scen_ver.get(r.get('scenario')) or r.get('version') or ''", "the plan version wins over the row's"),
    ("    return [dict(c, sc=c.get('sc') or 'pool', sha12=c.get('sha12') or sha) if isinstance(c, dict) else c",
     "    return [dict(c, sha12=c.get('sha12') or sha) if isinstance(c, dict) else c", 'close calls keep sc None'),
    ("                sha = c.get('sha12') or ((cv.get(sc) or {}).get('sha12') if isinstance(cv.get(sc), dict) else None)",
     "                sha = ((cv.get(sc) or {}).get('sha12') if isinstance(cv.get(sc), dict) else None)",
     'call_versions ignores the per-call sha12'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34e gas census KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
