#!/usr/bin/env python3
"""KAT + planted mutations: R36 B342 — the detached consensus capture job never writes mid-pipeline
(harness/intel/consensus_intel.py pipeline_busy / deferred / the `every` runner).
  D1  pipeline_busy: a ps line running fix_build_verify.py, regen_round.py or a KAT (R36 B433) is busy; other lines
      are not
  D2  deferred: while busy it waits (no capture), then runs once when free; past max_s it skips (rc None), never runs
  D3  the `every` command wraps its runner in deferred(..., pipeline_busy(ps_lines()))
Fake clock and sleep; no process is started. A crash of a planted defect is not a catch (R36 B433).
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/consensus_intel.py'


def load(src=None):
    sys.path.insert(0, str(ROOT / 'harness/intel'))
    spec = importlib.util.spec_from_file_location(f'ci_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m, src):
    out = []
    busy = m.pipeline_busy(['/usr/bin/python3 -I harness/pipeline/fix_build_verify.py --project-only'])
    busy2 = m.pipeline_busy(['python3 -I harness/pipeline/regen_round.py --apply'])
    busy3 = m.pipeline_busy(['nice -n 15 python3 -I harness/kat/test_src_arch_page_r33.py'])
    free = m.pipeline_busy(['python3 -I harness/intel/area_intel.py --live', 'derod --rpc-bind'])
    out.append(('D1 pipeline / regen / KAT busy, others free', busy and busy2 and busy3 and not free, (busy, busy2, busy3, free)))
    t = [0.0]; runs = []; states = iter([True, True, False])
    rc, w = m.deferred(lambda: runs.append(1) or 0, lambda: next(states), now=lambda: t[0],
                       sleep=lambda s: t.__setitem__(0, t[0] + s), step_s=300, max_s=3600)
    t2 = [0.0]; runs2 = []
    rc2, w2 = m.deferred(lambda: runs2.append(1) or 0, lambda: True, now=lambda: t2[0],
                         sleep=lambda s: t2.__setitem__(0, t2[0] + s), step_s=300, max_s=900)
    out.append(('D2 waits while busy, runs once when free, skips past max', rc == 0 and runs == [1] and w == 600
                and rc2 is None and runs2 == [] and w2 >= 900, (rc, w, rc2, w2)))
    body = src[src.index("    if a.cmd == 'every':"):]
    body = body[:body.index("    if a.cmd == 'trend'")]
    out.append(('D3 every wraps its runner in deferred + pipeline_busy', 'deferred(run1, lambda: pipeline_busy(ps_lines()))' in body, ''))
    return out


MUTANTS = [
    ("    return any(m in str(ln) for ln in ps_lines for m in marks)", "    return False", 'D1: never busy'),
    ("BUSY_MARKS = ('harness/pipeline/fix_build_verify.py', 'harness/pipeline/regen_round.py',",
     "BUSY_MARKS = ('harness/pipeline/fix_build_verify.py',", 'D1: the regen not a busy mark'),
    ("              'harness/kat/test_')", "              )", 'D1: a KAT run not a busy mark'),
    ("    while busy():\n        if now() - t0 >= max_s:\n            return None, now() - t0",
     "    while busy():\n        if now() - t0 >= max_s:\n            return runner(), now() - t0", 'D2: forced into a running pipeline after max'),
    ("        sleep(step_s)\n    return runner(), now() - t0", "        break\n    return runner(), now() - t0", 'D2: runs while busy'),
    ("lambda: deferred(run1, lambda: pipeline_busy(ps_lines()))[0])", "run1)", 'D3: every not deferred'),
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
            dead = False; print(f'  (raised {type(e).__name__}: {str(e)[:80]}: not counted)')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 B342 every-job deferral KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
