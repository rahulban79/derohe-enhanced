#!/usr/bin/env python3
"""KAT + planted mutations for harness/forensics/genesis_r30.py resume_refusal / plan_batches (R36 B340, D-60).
Found 2026-11-28 extending the finished genesis..7,876,000 census on a clone of its stage:
  G1  resume_refusal: a stage with verified batches whose chain resume_state cannot follow from --from (nxt == lo:
      a mid-chain --from, or --from 0 on batches not starting at 0) is refused (else the sidecars are truncated to 0
      records); --from 0 on a chained stage, a chained mid-chain --from and an empty stage are not refused
  G2  plan_batches: batches start at the resume point (the head topo nxt is in the first batch), step B, end at hi;
      the pre-R36 alignment at lo would leave nxt..next multiple of B - 1 in no batch
  G3  run() calls resume_refusal before the sidecars are opened and takes its batches from plan_batches
Pure; no network, no stage.
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/genesis_r30.py'


def load(src=None):
    for p in (ROOT / 'harness/forensics', ROOT / 'harness/intel'):
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))
    spec = importlib.util.spec_from_file_location(f'gen30_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    recs = [{'kind': 'batch', 'lo': 0, 'hi': 99}, {'kind': 'batch', 'lo': 100, 'hi': 100}]
    r_mid = m.resume_refusal(recs, 101, 101)
    r_zero = m.resume_refusal(recs, 0, 101)
    r_chain = m.resume_refusal(recs, 100, 101)
    r_empty = m.resume_refusal([], 500, 500)
    r_unchained = m.resume_refusal([{'kind': 'batch', 'lo': 100, 'hi': 199}], 0, 0)
    g1 = (bool(r_mid) and 'refused' in r_mid and r_zero is None and r_chain is None and r_empty is None
          and bool(r_unchained))
    out.append(('G1 a mid-chain --from on a stage with batches is refused; --from 0 / chained / empty are not', g1,
                (r_mid, r_zero, r_chain, r_empty, r_unchained)))
    b = m.plan_batches(0, 7876099 + 150, 100, 7876001)
    g2 = (b[0] == (7876001, 7876100) and all(x[1] - x[0] == 99 for x in b[:-1]) and b[-1][1] == 7876249
          and all(b[i][1] + 1 == b[i + 1][0] for i in range(len(b) - 1)) and m.plan_batches(0, 250, 100, 0)[0] == (0, 99))
    out.append(('G2 batches aligned at the resume point, contiguous to hi', g2, b[:2] + b[-1:]))
    co = m.run.__code__.co_names
    src = SRC.read_text() if not hasattr(m, '_src') else m._src
    body = src[src.index('def run(cfg'):]
    g3 = ('resume_refusal' in co and 'plan_batches' in co
          and body.index('resume_refusal(') < body.index('Sidecar(stage'))
    out.append(('G3 run() refuses before opening the sidecars and plans from the resume point', g3, co[:0]))
    return out


MUTANTS = [
    ("    if has and nxt == lo:", "    if False:", 'G1: a mid-chain --from accepted (sidecars truncated)'),
    ("    if has and nxt == lo:", "    if has and lo > 0 and nxt == lo:", 'G1: --from 0 on an unchained stage accepted'),
    ("    if has and nxt == lo:", "    if nxt == lo:", 'G1: an empty stage refused'),
    ("    start = max(int(lo), int(nxt))", "    start = int(lo)", 'G2: batches aligned at lo (the pre-R36 deadlock)'),
    ("    batches = plan_batches(lo, hi, B, nxt)\n", "    batches = [(a, min(a + B - 1, hi)) for a in range(lo, hi + 1, B)]\n",
     'G3: run() keeps the lo alignment'),
    ("    why = resume_refusal(ck.records, lo, nxt)\n", "    why = None\n", 'G3: run() never refuses'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        ms = src.replace(a, b)
        try:
            mm = load(ms)
            mm._src = ms
            dead = not all(ok for _, ok, _ in kats(mm))
        except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 B340 genesis resume KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
