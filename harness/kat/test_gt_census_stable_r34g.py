#!/usr/bin/env python3
"""test_gt_census_stable_r34g.py — KAT: the gas census and call plan are a fixed point of their own rebuild (R34 close,
2026-11-22: full pipeline run 4's KAT sweep found test_gt_integrate_r34c IG7 failing; `gas_census.py --plan` alternated
between two outputs run to run, because the R34e call-plan records' sent rows carry no version and were attributed by
the LIVE gt_call_plan_r34.json, which each rebuild rewrites; game-theory rft lesson 58).

  C1 a version-less row of a record listed in the frozen map takes its version from that map, not the live plan
  C2 a record not in the frozen map still reads the live plan (later records carry a per-row version anyway)
  C3 the tree: building the plan, feeding it back and building again gives the same versions report and the same plan
Planted defects: the census reads the live plan for every record; the frozen map lists no record.
  python3 -I harness/kat/test_gt_census_stable_r34g.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GC = ROOT / 'harness/gametheory/gas_census.py'
CP = ROOT / 'harness/gametheory/call_plan.py'
RT = ROOT / 'harness/runtime'


def load(path, name, src=None):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def kats(gc, fz_text=None):
    out = []
    cp = load(CP, 'cp_stable_kat')
    with tempfile.TemporaryDirectory() as d:
        rt = Path(d)
        for f in RT.glob('gt_*.json'):
            shutil.copy(f, rt / f.name)
        if fz_text is not None:
            (rt / gc.FROZEN_VERSIONS).write_text(fz_text)
        fz = json.loads((rt / gc.FROZEN_VERSIONS).read_text())
        name = (fz.get('records') or ['-'])[0]
        (rt / 'gt_call_plan_r34.json').write_text(json.dumps({'steps': [{'scenario': s, 'version': 'live#000000000000'}
                                                                        for s in fz.get('scenarios') or {}]}))
        v = gc.record_versions(name, rt)
        out.append(('C1', bool(v) and v == fz.get('scenarios') and 'live#000000000000' not in v.values(), (name, len(v))))
        w = gc.record_versions('gt_call_plan_mainnet_29991231T000000.json', rt)
        out.append(('C2', bool(w) and set(w.values()) == {'live#000000000000'}, len(w)))
        shutil.copy(RT / 'gt_call_plan_r34.json', rt / 'gt_call_plan_r34.json')
        seq = []
        for _ in range(3):
            recs, _b = gc.records(rt, box=rt / 'no-outbox')
            vers = gc.versions_report(recs, rt)
            plan = cp.build(vers, runtime=rt)
            seq.append((json.dumps(vers, sort_keys=True), json.dumps(plan, sort_keys=True)))
            (rt / 'gt_call_plan_r34.json').write_text(json.dumps(plan))
        out.append(('C3', seq[0] == seq[1] == seq[2], [hash(a) == hash(seq[0][0]) for a, _ in seq]))
    return out


MUTANTS = [
    ("                d = dict(d, calls=call_plan_calls(d, record_versions(Path(f).name, runtime)))",
     "                d = dict(d, calls=call_plan_calls(d, plan_versions(runtime)))", 'the census reads the live plan for every record', None),
    (None, None, 'the frozen map lists no record', 'norec'),
]


def main():
    gc = load(GC, 'gc_stable_kat')
    res = kats(gc)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = GC.read_text()
    caught = 0
    for a, b, why, mode in MUTANTS:
        try:
            if mode == 'norec':
                fz = json.loads((RT / gc.FROZEN_VERSIONS).read_text())
                dead = not all(ok for _, ok, _ in kats(gc, json.dumps(dict(fz, records=[]))))
            else:
                if src.count(a) != 1:
                    print(f'  MUTANT ANCHOR LOST: {why}')
                    continue
                dead = not all(ok for _, ok, _ in kats(load(GC, 'gc_stable_mut', src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34g census fixed-point KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
