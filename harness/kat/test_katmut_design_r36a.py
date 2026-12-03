#!/usr/bin/env python3
"""test_katmut_design_r36a.py — KAT: named couplings (R36 rft §7 B372, child GT-B157) in harness/kit/katmut.py.

  KD1 by_design: a coupled set inside one declared group with a reason of >= 40 characters is named; a set that spills
      outside every group, an empty set, and a group with a short reason are not
  KD2 summary: 'mutations coupled C' counts only the unnamed couplings and the line states 'coupled by design D';
      with D = 0 the line is the pre-R36 line byte for byte (tooling_intel KAT_COUPLED_RX reads C)
  KD3 the tree: every KAT file that declares COUPLED_BY_DESIGN passes it to katmut (by_design + summary), and each group
      names KATs the file defines and carries a reason of >= 40 characters
Planted defects: one per check.
  python3 -I harness/kat/test_katmut_design_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import ast, importlib.util, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/kit/katmut.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kkd_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


R = 'every KAT of this file reads the one page the mutated generator writes'


def kd1(K):
    g = [{'kats': ['A', 'B', 'C'], 'reason': R}, {'kats': ['X', 'Y'], 'reason': 'short'}]
    got = (K.by_design(['A', 'B'], g), K.by_design(['A', 'Z'], g), K.by_design([], g), K.by_design(['X'], g),
           K.by_design(['A'], None))
    return got == (True, False, False, False, False), got


def kd2(K):
    a = K.summary('x KATs', 5, 10, 0, 4, 3)
    b = K.summary('x KATs', 5, 10, 1, 2)
    ok = a == 'x KATs: 5/5 ok · mutations proved 10/10 · mutations coupled 1 · coupled by design 3' and \
        b == 'x KATs: 5/5 ok · mutations proved 9/10 · mutations coupled 2'
    return ok, (a, b)


def kd3(_K):
    bad = []
    n = 0
    for p in sorted((ROOT / 'harness/kat').glob('test_*.py')):
        if p.name == Path(__file__).name:
            continue
        s = p.read_text(errors='replace')
        if 'COUPLED_BY_DESIGN = [' not in s:
            continue
        n += 1
        if 'K.by_design(cpl, COUPLED_BY_DESIGN)' not in s or ', designed)' not in s:
            bad.append(f'{p.name}: not wired')
        tree = ast.parse(s)
        groups = next((ast.literal_eval(x.value) for x in tree.body if isinstance(x, ast.Assign)
                       and any(getattr(t, 'id', '') == 'COUPLED_BY_DESIGN' for t in x.targets)), None)
        ids = set(re.findall(r"\('([A-Z]+[0-9]+[a-z]?)', ", s))
        for g in groups or []:
            if len(str(g.get('reason', '')).strip()) < 40:
                bad.append(f'{p.name}: short reason')
            if not set(g.get('kats') or []) <= ids:
                bad.append(f'{p.name}: unknown KATs {sorted(set(g.get("kats") or []) - ids)}')
    return not bad and n > 0, f'{n} files declare; {bad[:4]}'


KATS = [('KD1', kd1), ('KD2', kd2), ('KD3', kd3)]
MUTANTS = [
    ("        if isinstance(g, dict) and len(str(g.get('reason') or '').strip()) >= DESIGN_MIN_REASON and c <= set(g.get('kats') or ()):\n",
     "        if isinstance(g, dict) and c & set(g.get('kats') or ()):\n", 'KD1: a spill outside the group is named', 'KD1'),
    ("        if isinstance(g, dict) and len(str(g.get('reason') or '').strip()) >= DESIGN_MIN_REASON and c <= set(g.get('kats') or ()):\n",
     "        if isinstance(g, dict) and c <= set(g.get('kats') or ()):\n", 'KD1: a group without a reason names', 'KD1'),
    ("    if not c:\n        return False\n", "", 'KD1: an empty coupling counts as named', 'KD1'),
    ("            f'{coupled - by_design}{tail}')", "            f'{coupled}{tail}')", 'KD2: named couplings still counted', 'KD2'),
    ("    tail = f' · coupled by design {by_design}' if by_design else ''\n", "    tail = ''\n",
     'KD2: the named count is hidden', 'KD2'),
]


def main():
    K = load()
    res = []
    for k, fn in KATS:
        try:
            ok, d = fn(K)
        except Exception as e:                                       # noqa: BLE001
            ok, d = False, f'{type(e).__name__}: {e}'
        res.append((k, ok, d))
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a katmut-design KATs: a KAT failed · mutants not run')
        return 1
    src = SRC.read_text()
    caught = 0
    for a, b, why, owner in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            M = load(src.replace(a, b))
            dead = not dict(KATS)[owner](M)[0]
        except Exception:                                            # noqa: BLE001 — a crash is a caught mutant
            dead = True
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    print(f'\nr36a katmut-design KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main())
