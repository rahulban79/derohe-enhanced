#!/usr/bin/env python3
"""test_g37_carry_r35g.py — R35 D-53: G37 with VACUOUS tensions is report-only (INFO) only while every vacuous pair is
carried by a child rft decision to a later round by an explicit '<pair> -> R<n>' token; uncarried, it FAILS.

  C1 gametheory/gt_gate.py g37_vacuous reads the pairs out of a g37_status detail; none -> []
  C2 g37_carry on a temp root: every pair carried -> (True, []); one pair without a token -> (False, [pair]); a token to
     the CURRENT round (not later) does not carry; a pair named in prose without '->' does not carry
  C3 kit/roundtracks.py gate_tally counts a G37 INFO row as passed and a G37 FAIL row as bad; an INFO row of a gate
     outside INFO_GATES stays bad
  C4 run_gates.py turns an uncarried PENDING G37 into FAIL before the row is written (the wiring is present)
  C5 the committed tree: G37 is PENDING with its vacuous pairs carried (D-GT-88), or PASS
Planted defects: g37_vacuous blind; g37_carry ignores the tokens; G37 dropped from INFO_GATES; run_gates skips the carry.
  python3 -I harness/kat/test_g37_carry_r35g.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GG_SRC = ROOT / 'harness/gametheory/gt_gate.py'
RT_SRC = ROOT / 'harness/kit/roundtracks.py'
RG_SRC = ROOT / 'harness/run_gates.py'
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
sys.path.insert(0, str(ROOT / 'harness/kit'))


def load(path, text=None):
    spec = importlib.util.spec_from_file_location(f'k{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(text if text is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


DET = ("pairs 36 · tensions 12 (8 proven, 4 vacuous) · checks 10/10 · KAT rc 0 · VACUOUS (holds with 0 exercised "
       "instances): ['O1-O6', 'O3-O6', 'O6-O9', 'O7-O9']")
CHILD_HEAD = "# child\n\n### 0.4 Decision log\n\n| id | date | q | options | choice | anchors |\n|---|---|---|---|---|---|\n"


def temp_root(td, decision):
    r = Path(td)
    (r / 'harness/kit').mkdir(parents=True)
    (r / 'artifacts').mkdir()
    shutil.copy(ROOT / 'harness/kit/roundrows.py', r / 'harness/kit/roundrows.py')
    (r / 'harness/round.json').write_text(json.dumps({'current': 'r35', 'rounds': [{'id': 'r35', 'status': 'measured'}]}))
    (r / 'artifacts/dero-game-theory-rft.md').write_text(CHILD_HEAD + decision + '\n\n## 1. next\n')
    return r


def kats(gg, rt, rg_src):
    out = []
    v = gg.g37_vacuous(DET)
    out.append(('C1', v == ['O1-O6', 'O3-O6', 'O6-O9', 'O7-O9'] and gg.g37_vacuous('pairs 36 · checks 10/10') == [], v))
    full = '| D-GT-9 | d | q | o | (a) O1-O6 -> R36, O3-O6 -> R36, O6-O9 -> R36, O7-O9 -> R36 | x |'
    part = '| D-GT-9 | d | q | o | (a) O1-O6 -> R36, O3-O6 -> R36, O6-O9 -> R36 | x |'
    same = '| D-GT-9 | d | q | o | (a) O1-O6 -> R35, O3-O6 -> R36, O6-O9 -> R36, O7-O9 -> R36 | x |'
    prose = '| D-GT-9 | d | q | o | (a) carry O1-O6, O3-O6, O6-O9 and O7-O9 to R36 | x |'
    res = {}
    for k, dec in (('full', full), ('part', part), ('same', same), ('prose', prose)):
        with tempfile.TemporaryDirectory(prefix='g37c-') as td:
            res[k] = gg.g37_carry(temp_root(td, dec), v)
    out.append(('C2', res['full'] == (True, []) and res['part'] == (False, ['O7-O9']) and res['same'] == (False, ['O1-O6'])
                and res['prose'][0] is False and len(res['prose'][1]) == 4, res))
    row = lambda g, r: f'| t | run | {g} | {r} | d |'   # noqa: E731
    p1, _, b1 = rt.gate_tally([row('G37 objectives coherent', 'INFO')], 'paused')
    p2, _, b2 = rt.gate_tally([row('G37 objectives coherent', 'FAIL')], 'paused')
    p3, _, b3 = rt.gate_tally([row('G26 observatory', 'INFO')], 'paused')
    out.append(('C3', bool((p1, b1) == (1, []) and p2 == 0 and b2 and p3 == 0 and b3), ((p1, b1), (p2, b2), (p3, b3))))
    blk = rg_src[rg_src.find('v37 = GG.g37_vacuous(det37)'):][:600]
    out.append(('C4', "if st37 == 'PENDING' and v37:" in blk and "ok37c, miss37 = GG.g37_carry(HERE.parent, v37)" in blk and "st37, det37 = 'FAIL'" in blk, blk[:60]))
    st, det = gg.g37_status(ROOT)
    vv = gg.g37_vacuous(det)
    out.append(('C5', st == 'PASS' or (st == 'PENDING' and gg.g37_carry(ROOT, vv)[0]), (st, vv)))
    return out


MUTANTS = [
    ('gg', '    return re.findall(r"\'([^\']+)\'", m.group(1)) if m else []\n', '    return []\n', 'g37_vacuous blind'),
    ('gg', "    missing = [p for p in pairs if not rr.carried_by(p, decs, reg.get('current'))]\n",
     "    missing = []\n", 'g37_carry ignores the tokens'),
    ('rt', "INFO_GATES = ('G34', 'G37')", "INFO_GATES = ('G34',)", 'G37 dropped from INFO_GATES'),
    ('rg', "        if st37 == 'PENDING' and v37:\n", "        if False:\n", 'run_gates skips the carry'),
]


def main():
    srcs = {'gg': GG_SRC.read_text(), 'rt': RT_SRC.read_text(), 'rg': RG_SRC.read_text()}

    def run(s):
        return kats(load(GG_SRC, s['gg']), load(RT_SRC, s['rt']), s['rg'])
    res = run(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:180]}")
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        m = dict(srcs, **{which: srcs[which].replace(a, b)})
        try:
            dead = not all(ok for _, ok, _ in run(m))
        except Exception:
            dead = True
        caught += dead
        print(f"  {'caught  ' if dead else 'MISSED  '} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f"r35g G37 carry KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}")
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
