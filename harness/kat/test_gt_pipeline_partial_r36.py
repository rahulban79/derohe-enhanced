#!/usr/bin/env python3
"""KAT + planted mutations: R36 — a partial gt_pipeline run never replaces the full record (harness/gametheory/gt_pipeline.py
record_name). Found 2026-11-28: `gt_pipeline.py --stages refresh --refresh-live` (the GT-B144 feeder tail) rewrote
harness/runtime/gt_pipeline_last.json with no stage results, and test_gt_econsim_r34 E13 / test_gt_page_r33 failed.
  P1  a run with any core stage (research..playbook) writes gt_pipeline_last.json; the default stage list does too
  P2  refresh-only and coherence-only runs write gt_pipeline_refresh_last.json
  P3  main() writes through record_name (both the report and the coherence rewrite)
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_pipeline.py'


def load(src=None):
    for p in ('harness/gametheory', 'harness/kit', 'playbooks'):
        sys.path.insert(0, str(ROOT / p))
    spec = importlib.util.spec_from_file_location(f'gtp_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m, src):
    out = []
    full = 'research,discovery,implementation,debug,enhancement,playbook,report,coherence'.split(',')
    p1 = (m.record_name(full) == 'gt_pipeline_last.json' and m.record_name(['debug']) == 'gt_pipeline_last.json'
          and m.record_name(['playbook', 'report']) == 'gt_pipeline_last.json')
    out.append(('P1 a run with a core stage writes the full record', p1, ''))
    p2 = (m.record_name(['refresh']) == 'gt_pipeline_refresh_last.json' and m.record_name(['coherence']) == 'gt_pipeline_refresh_last.json'
          and m.record_name(['refresh', 'report', 'coherence']) == 'gt_pipeline_refresh_last.json')
    out.append(('P2 refresh / coherence only write the refresh record', p2, ''))
    body = src[src.index('def main(argv):'):]
    p3 = body.count('last.write_text(text)') == 2 and "(RUNTIME / 'gt_pipeline_last.json').write_text" not in body and 'record_name(want)' in body
    out.append(('P3 main writes through record_name', p3, ''))
    return out


MUTANTS = [
    ("    return 'gt_pipeline_last.json' if any(s in CORE_STAGES for s in want) else 'gt_pipeline_refresh_last.json'",
     "    return 'gt_pipeline_last.json'", 'P2: a refresh-only run replaces the full record (the 2026-11-28 defect)'),
    ("CORE_STAGES = ('research', 'discovery', 'implementation', 'debug', 'enhancement', 'playbook')",
     "CORE_STAGES = ('research', 'discovery', 'implementation', 'debug', 'enhancement', 'playbook', 'refresh')", 'P2: refresh counted as core'),
    ("    last = RUNTIME / record_name(want)\n", "    last = RUNTIME / 'gt_pipeline_last.json'\n", 'P3: main ignores record_name'),
]


def main():
    src = SRC.read_text()
    res = kats(load(), src)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}'); continue
        ms = src.replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in kats(load(ms), ms))
        except Exception as e:  # noqa: BLE001
            dead = True; print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 gt_pipeline partial-record KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
