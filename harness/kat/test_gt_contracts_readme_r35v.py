#!/usr/bin/env python3
"""test_gt_contracts_readme_r35v.py — KAT: R35 GT-B153 (child rft R35-GT28), harness/gametheory/contracts_readme.py:
gametheory/contracts/README.md §1 has one row per INSTALLED contract generation and each row's entrypoints are exactly
its source's public functions, in source order. Offline: the tree's sources and README, plus planted copies in a temp
tree.

  C1  the committed README passes: 12 installed generations (6 top-level v3 + 6 R34; r34/gt_pool_v3.bas is the
      top-level gt_pool.bas byte for byte and has no row of its own), 0 problems
  C2  a removed row (pool v4) is reported 'no row'
  C3  a row missing an entrypoint (MakeWhole), with an extra one, or in another order is reported
  C4  a README naming a sidecar under r34/ that does not exist is reported
  C5  two rows for one file are reported
  C6  installed(): r33/ (frozen) and r35/ (candidates) have no row; a byte-identical r34 copy is skipped
  C7  rewrite() regenerates a corrupted entrypoint cell from the source
  C8  the README states the ring > 2 deposit destruction (citing L12 and AUD2-P1) and does not claim r34/ sidecars for
      pool v4 and beacon v3
  C9  entrypoints(): only upper-case Function names, in source order
  python3 -I harness/kat/test_gt_contracts_readme_r35v.py      exit 0 all pass and every planted defect caught · 1 otherwise
"""
import shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/contracts_readme.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_creadme_'))


def load(src):
    m = types.ModuleType(f'kcr_{uuid.uuid4().hex[:6]}')
    m.__file__ = str(SRC)
    exec(compile(src, str(SRC), 'exec'), m.__dict__)
    return m


def tmptree():
    t = TMP / uuid.uuid4().hex[:6]
    shutil.copytree(ROOT / 'gametheory/contracts', t / 'gametheory/contracts')
    return t


def kats(m):
    out = []
    text = (ROOT / m.README).read_text()
    inst = m.installed(ROOT)

    def t(name, fn):
        try:
            ok, d = fn()
        except Exception as x:  # noqa: BLE001 — a KAT that raises fails
            ok, d = False, f'raised {type(x).__name__}: {x}'
        out.append((name, ok, d))

    def c1():
        p = m.check(text, inst, ROOT)
        names = [f for f, _ in inst]
        return (not p and len(inst) == 12 and 'r34/gt_pool_v4.bas' in names and 'r34/gt_pool_v3.bas' not in names
                and 'gt_pool.bas' in names), (p, names)

    def c2():
        bad = '\n'.join(l for l in text.split('\n') if not l.startswith('| `r34/gt_pool_v4.bas`'))
        p = m.check(bad, inst, ROOT)
        return any('r34/gt_pool_v4.bas: installed, but §1 has no row' in x for x in p), p

    def c3():
        row = next(l for l in text.split('\n') if l.startswith('| `r34/gt_pool_v4.bas`'))
        miss = text.replace(row, row.replace('`MakeWhole`, ', ''))
        extra = text.replace(row, row.replace('`ClaimMW`', '`ClaimMW`, `Withdraw`'))
        swap = text.replace(row, row.replace('`MakeWhole`, `ClaimMW`', '`ClaimMW`, `MakeWhole`'))
        a, b, c = (m.check(x, inst, ROOT) for x in (miss, extra, swap))
        return (any("missing ['MakeWhole']" in x for x in a) and any("not in the source ['Withdraw']" in x for x in b)
                and any('order differs' in x for x in c)), (a, b, c)

    def c4():
        p = m.check(text + '\nsee `r34/gt_pool_v4.md` for the notes\n', inst, ROOT)
        return any('r34/gt_pool_v4.md, which does not exist' in x for x in p), p

    def c5():
        row = next(l for l in text.split('\n') if l.startswith('| `r34/gt_beacon_v3.bas`'))
        p = m.check(text.replace(row, row + '\n' + row), inst, ROOT)
        return any('more than one §1 row' in x for x in p), p

    def c6():
        t_ = tmptree()
        c = t_ / 'gametheory/contracts'
        (c / 'r35').mkdir(exist_ok=True)
        (c / 'r35/gt_x.bas').write_text('Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n')
        (c / 'r34/gt_copy.bas').write_bytes((c / 'gt_beacon.bas').read_bytes())
        names = [f for f, _ in m.installed(t_)]
        return (not any(n.startswith(('r33/', 'r35/')) for n in names) and 'r34/gt_copy.bas' not in names
                and 'r34/gt_attest_v4.bas' in names), names

    def c7():
        row = next(l for l in text.split('\n') if l.startswith('| `r34/gt_beacon_v3.bas`'))
        bad = text.replace(row, row.rsplit('|', 2)[0] + '| `Initialize` |')
        fixed = m.rewrite(bad, inst)
        return fixed == text and m.check(bad, inst, ROOT) and not m.check(fixed, inst, ROOT), m.check(bad, inst, ROOT)[:1]

    def c8():
        ok = ('DESTROYS the deposit' in text and 'L12' in text and 'AUD2-P1' in text
              and 'pool v4 and beacon v3\n  have none in `r34/`' in text
              and 'each has its design notes beside its\n  source in `r34/` (`*.md`)' not in text)
        return ok, 'ring > 2 rule and sidecar sentence'

    def c9():
        src = 'Function Foo() Uint64\nEnd Function\nFunction bar() Uint64\nEnd Function\nFunction Baz(x Uint64) Uint64\nEnd Function\n'
        return m.entrypoints(src) == ['Foo', 'Baz'], m.entrypoints(src)

    for n, fn in (('C1', c1), ('C2', c2), ('C3', c3), ('C4', c4), ('C5', c5), ('C6', c6), ('C7', c7), ('C8', c8), ('C9', c9)):
        t(n, fn)
    return out


MUTANTS = [
    ("FUNC_RX = re.compile(r'^Function ([A-Z]\\w*)\\(', re.M)", "FUNC_RX = re.compile(r'^Function (\\w+)\\(', re.M)",
     'private (lower-case) functions counted as entrypoints'),
    ("        if f not in rs:\n            probs.append(f'{f}: installed, but §1 has no row for it')\n            continue\n",
     "        if f not in rs:\n            continue\n", 'a missing row is not reported'),
    ("        elif got != want:\n", "        elif sorted(got) != sorted(want):\n", 'entrypoint order ignored'),
    ("        if not (Path(root) / CDIR / m.group(1)).is_file():\n", "        if False:\n", 'sidecar claims unchecked'),
    ("            out[m.group(1)] = (out[m.group(1)][0], None)     # duplicate: flagged by check\n",
     "            pass\n", 'duplicate rows accepted'),
    ("        if b in top.values():\n            continue\n", "        if False:\n            continue\n",
     'a byte-identical r34 copy gets its own row'),
    ("    for p in sorted((c / 'r34').glob('*.bas')):\n", "    for p in sorted((c / 'r34').glob('*_v4.bas')):\n",
     'only some R34 generations are required'),
]


def main():
    src = SRC.read_text()
    res = kats(load(src))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    shutil.rmtree(TMP, ignore_errors=True)
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35 contracts README KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
