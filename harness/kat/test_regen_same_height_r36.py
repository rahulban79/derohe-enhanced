#!/usr/bin/env python3
"""test_regen_same_height_r36.py — KAT: regen_round re-runs the three live gt record steps until they agree on one
height (R36, regen 9 and regen 13: supply_lock --from-records rc 2 "the records are at different heights
[7974800, 7974801]: refresh them together"; gt_status / gt_external / gt_contracts each read the tip on their own).

  H1  heights differ after the first run and agree after the second: the group runs twice, then the next step runs, rc 0
  H2  heights agree after the first run: the group runs once (no extra node reads)
  H3  heights never agree: the group runs SAME_HEIGHT_TRIES (3) times in all, then the next step runs and refuses (rc 3)
  H4  a group step failing on a re-run stops the regen (rc 3, named)
  H5  the real step list holds the group as three consecutive steps, before supply_lock.py --from-records
  H6  group_heights: a missing or unreadable record is a height of its own (None), never read as agreeing
Offline: the runner is a fake that writes the three records into a temp root. Planted defects in a copy of
harness/pipeline/regen_round.py: the re-run loop off, one run too few, the agreement test inverted, a missing record
read as agreeing, a failing re-run ignored.
  python3 -I harness/kat/test_regen_same_height_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/pipeline/regen_round.py'
SUPPLY = ('harness/gametheory/supply_lock.py', '--from-records')


def load(text=None, tag='real'):
    if text is None:
        path = SRC
    else:
        d = Path(tempfile.mkdtemp(prefix='kat-regen-sh-'))
        path = d / 'regen_round.py'
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'regen_round_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def drive(m, heights, fail_on=None):
    """run apply() over [group..., supply] with a fake runner; heights[i] = the height each group step writes on its
    i-th run (a list per run, one value per file). -> (rc, [steps run])."""
    root = Path(tempfile.mkdtemp(prefix='kat-regen-sh-root-'))
    (root / 'harness/runtime').mkdir(parents=True)
    group = [list(g) for g in m.SAME_HEIGHT_GROUP]
    m.pre_steps = lambda r: []
    m.steps = lambda r: group + [list(SUPPLY)]
    ran, runs = [], {'n': 0}

    def run(argv, cwd):
        ran.append(' '.join(argv))
        if tuple(argv) == SUPPLY:
            return 0 if len(m.group_heights(root)) == 1 else 2
        k = [tuple(g) for g in group].index(tuple(argv))
        if k == 0:
            runs['n'] += 1
        n = runs['n']
        if fail_on and fail_on == (n, k):
            return 1
        hs = heights[min(n, len(heights)) - 1]
        (root / m.SAME_HEIGHT_FILES[k]).write_text(json.dumps({'height': hs[k]}))
        return 0
    rc, _ = m.apply(root=root, run=run, log=lambda *_: None, clock=lambda: 0.0)
    return rc, ran


def kats(m):
    out = []
    g = len(m.SAME_HEIGHT_GROUP)
    rc, ran = drive(m, [[10, 11, 11], [12, 12, 12]])
    out.append(('H1 differ then agree: two group runs, then the next step', rc == 0 and len(ran) == 2 * g + 1
                and ran[-1] == ' '.join(SUPPLY), (rc, len(ran))))
    rc, ran = drive(m, [[10, 10, 10]])
    out.append(('H2 agree at once: one group run', rc == 0 and len(ran) == g + 1, (rc, len(ran))))
    rc, ran = drive(m, [[10, 11, 11]])
    out.append(('H3 never agree: SAME_HEIGHT_TRIES runs, then supply_lock refuses', m.SAME_HEIGHT_TRIES == 3 and rc == 3
                and len(ran) == 3 * g + 1 and ran[-1] == ' '.join(SUPPLY), (rc, len(ran))))
    rc, ran = drive(m, [[10, 11, 11], [12, 12, 12]], fail_on=(2, 1))
    out.append(('H4 a failing re-run stops the regen', rc == 3 and ran[-1] == ' '.join(m.SAME_HEIGHT_GROUP[1]), (rc, ran[-2:])))
    real = load(tag='plan')
    st = [tuple(x) for x in real.pre_steps(real.ROOT) + real.steps(real.ROOT)]
    i = st.index(real.SAME_HEIGHT_GROUP[0]) if real.SAME_HEIGHT_GROUP[0] in st else -1
    ok5 = i >= 0 and st[i:i + g] == list(real.SAME_HEIGHT_GROUP) and SUPPLY in st and st.index(SUPPLY) > i + g - 1
    out.append(('H5 the real plan: the group consecutive, before supply_lock --from-records', ok5, i))
    d = Path(tempfile.mkdtemp(prefix='kat-regen-sh-h6-'))
    (d / 'harness/runtime').mkdir(parents=True)
    for f in m.SAME_HEIGHT_FILES[:2]:
        (d / f).write_text(json.dumps({'height': 7}))
    a = m.group_heights(d)
    (d / m.SAME_HEIGHT_FILES[2]).write_text('{not json')
    b = m.group_heights(d)
    out.append(('H6 a missing / unreadable record never agrees', a == [7, None] and b == [7, None], (a, b)))
    return out


MUTANTS = [
    ("            for _try in range(2, SAME_HEIGHT_TRIES + 1):\n", "            for _try in range(0):\n", 'the re-run loop off'),
    ("            for _try in range(2, SAME_HEIGHT_TRIES + 1):\n", "            for _try in range(2, SAME_HEIGHT_TRIES):\n", 'one run too few'),
    ("                if len(hs) == 1:\n                    break\n", "                if len(hs) != 1:\n                    break\n", 'the agreement test inverted'),
    ("            hs.add(None)\n", "            pass\n", 'a missing record read as agreeing'),
    ("                    if rc not in OK_RC.get(g[0], (0,)):\n", "                    if False:\n", 'a failing re-run ignored'),
]


def main():
    src = SRC.read_text()
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for j, (a, b, why) in enumerate(MUTANTS):
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            r = kats(load(src.replace(a, b), tag=f'm{j}'))
            hit = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a mutant that crashes the KAT is caught
            hit = True
            print(f'  (raised {type(e).__name__})')
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 regen same-height KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
