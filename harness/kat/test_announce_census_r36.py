#!/usr/bin/env python3
"""test_announce_census_r36.py — KAT: the announcement's census figure when the live pool generation has no proven epoch
(R36 regen 23, 2026-11-30: gt_announce.figures raised IndexError on ce[0] after pool_census --generations wrote the live
v5 generation, epochs [], at the record's top level).

  A1  a live generation WITH epochs: its own figures, no label
  A2  the live generation without epochs: the newest generation WITH epochs is stated and named, with the live one
  A3  no generation has epochs: epochs [] (the caller states 'pending'), never a crash or a zero census
  A4  figures() wiring: census_view feeds F['census'], and an empty view gives the 'pending' text (source check)
  A5  pool_census.generations_record keeps keyhashes / top5 / threshold / min_sample per generation (counts only), and
      census_view returns them from the fallback generation
  A6  gen_gametheory.py reads the census only through census_view (3 sites; regen 24 IndexError at mainnet_section)
Offline. Planted defects in copies of harness/gametheory/gt_announce.py, pool_census.py and artifacts/src/gen_gametheory.py.
  python3 -I harness/kat/test_announce_census_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_announce.py'
PC = ROOT / 'harness/gametheory/pool_census.py'
GEN = ROOT / 'artifacts/src/gen_gametheory.py'
sys.path.insert(0, str(SRC.parent))


def load(text=None, tag='real'):
    path = SRC
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-anncen-'))
        path = d / SRC.name
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'gt_announce_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def load_pc(text=None, tag='pc'):
    path = PC
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-anncen-pc-'))
        path = d / PC.name
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'pool_census_{tag}', path)
    mm = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(PC.parent))
    spec.loader.exec_module(mm)
    return mm


def kats(m):
    out = []
    live = {'epochs': [5, 3], 'miniblocks': 10, 'keyhashes': 4, 'top_share': 0.3, 'state': 'no alarm', 'threshold': 0.4}
    v = m.census_view(live)
    out.append(('A1 live with epochs: own figures, no label', v['epochs'] == [3, 5] and v['miniblocks'] == 10
                and v['keyhashes'] == 4 and v['label'] == '', v))
    gens = [{'ver': 2, 'epochs': [1], 'miniblocks': 5, 'top_share': 0.1, 'state': 'no alarm'},
            {'ver': 4, 'epochs': [9, 7], 'miniblocks': 20, 'top_share': 0.2, 'state': 'no alarm'},
            {'ver': 5, 'epochs': [], 'miniblocks': 0, 'top_share': 0.0, 'state': 'sample too small'}]
    v = m.census_view({'epochs': [], 'miniblocks': 0, 'top_share': 0.0, 'state': 'sample too small',
                       'live_generation': 'pool-v5', 'generations': gens})
    out.append(('A2 empty live: the newest generation with epochs, named', v['epochs'] == [7, 9] and v['miniblocks'] == 20
                and 'v4' in v['label'] and 'pool-v5' in v['label'] and v['keyhashes'] is None, v))
    v = m.census_view({'epochs': [], 'generations': [{'ver': 5, 'epochs': []}], 'state': 'sample too small'})
    out.append(('A3 no epochs anywhere: [] (pending)', v['epochs'] == [] and v['miniblocks'] == 0, v))
    pc = load_pc()
    rec = pc.generations_record([('old', 'a' * 64, 1), ('live', 'b' * 64, 2)],
                                lambda sc: ({'ver': 4, 'state': 'no alarm', 'epochs': [7], 'miniblocks': 9, 'top_share': 0.2, 'keyhashes': 3,
                                             'top5': [5, 3, 1], 'threshold': 0.4, 'min_sample': 360} if sc.startswith('a') else
                                            {'ver': 5, 'state': 'sample too small', 'epochs': [], 'miniblocks': 0, 'top_share': 0.0,
                                             'keyhashes': 0, 'top5': [], 'threshold': 0.4, 'min_sample': 360}))
    g0 = rec['generations'][0]
    v = m.census_view(rec)
    out.append(('A5 generations keep the figures; the fallback view returns them', g0.get('keyhashes') == 3 and g0.get('top5') == [5, 3, 1]
                and g0.get('min_sample') == 360 and v['epochs'] == [7] and v['top5'] == [5, 3, 1] and v['keyhashes'] == 3, (g0, v)))
    gsrc = GEN.read_text()
    out.append(('A6 the page reads the census through census_view only', gsrc.count('census_view(load(cen_rel))') == 3
                and 'cv = census_view(load(cen_rel)) if load(cen_rel) else None' in gsrc and 'cv = load(cen_rel)' not in gsrc, None))
    src = Path(m.__file__).read_text()
    out.append(('A4 figures uses census_view and states pending when empty',
                'cv = census_view(cen)' in src and "no pool generation has a proven epoch in the census yet (pending)" in src
                and '                   if ce else' in src, None))
    return out


MUTANTS = [   # (file, find, replace, why)
    (SRC, "    for g in reversed(cen.get('generations') or []):\n", "    for g in (cen.get('generations') or []):\n",
     'the OLDEST generation with epochs is stated'),
    (SRC, "f' of the previous pool generation (v{g.get(\"ver\")}; the live {live or \"generation\"} has no proven epoch yet)')",
     "'')", 'the fallback generation is not named'),
    (SRC, "        if g.get('epochs'):\n", "        if True:\n", 'a generation without epochs is stated'),
    (SRC, "    cv = census_view(cen)                             # R36: the live generation may have no proven epoch yet\n",
     "    cv = {'epochs': sorted(cen['epochs'])}\n", 'figures bypasses census_view'),
    (SRC, "                'top5': src.get('top5') or [], ", "                'top5': [], ", 'the view drops the top-5 counts'),
    (PC, "                     'keyhashes': v.get('keyhashes'), 'top5': v.get('top5'), 'threshold': v.get('threshold'),\n",
     "                     'threshold': v.get('threshold'),\n", 'generations_record drops keyhashes / top5'),
    (GEN, "    cv = census_view(load(cen_rel)) if load(cen_rel) else None\n", "    cv = load(cen_rel)\n", 'the census chart reads the raw record'),
]

def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160]}")
    caught = 0
    for j, (path, a, b, why) in enumerate(MUTANTS):
        s = path.read_text()
        if s.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({s.count(a)}x): {why}')
            continue
        try:
            if path == SRC:
                r = kats(load(s.replace(a, b), tag=f'm{j}'))
            elif path == PC:
                orig = load_pc
                globals()['load_pc'] = lambda text=None, tag='pc', _t=s.replace(a, b): orig(_t, f'm{j}')
                try:
                    r = kats(load())
                finally:
                    globals()['load_pc'] = orig
            else:
                globals()['GEN'] = Path(tempfile.mkdtemp(prefix='kat-anncen-gen-')) / GEN.name
                GEN.write_text(s.replace(a, b))
                try:
                    r = kats(load())
                finally:
                    globals()['GEN'] = ROOT / 'artifacts/src/gen_gametheory.py'
            hit = not all(ok for _, ok, _ in r)
        except Exception as e:               # a raise is NOT a catch (catch by assertion only)
            hit = False
            print(f'  (raised {type(e).__name__}: not counted)')
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 announce-census KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
