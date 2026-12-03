#!/usr/bin/env python3
"""test_dead_pkg_r36a.py — KAT: the deprecated pow/ package stays dead (R36 rft §7 B383, R35-B48).

  D1  import census: no .go file of this module (tests included, vendor and testdata excluded) imports
      github.com/deroproject/derohe/pow, in a single import or an import block, plain, aliased or blank
  D2  pow/pow.go carries a 'Deprecated:' package comment (go doc / staticcheck SA1019 read it)
  D3  the census finds a planted importer in a fixture tree (one per import form), so a new importer cannot hide
Planted defects (on the census function): the import-block form not scanned, an aliased import not matched,
_test.go files skipped, the Deprecated check dropped.
  python3 -I harness/kat/test_dead_pkg_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import re, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DEAD = 'github.com/deroproject/derohe/pow'

SRC = r'''
IMPORT_ONE = re.compile(r'^\s*import\s+(?:[\w.]+\s+)?"([^"]+)"', re.M)
IMPORT_BLOCK = re.compile(r'^\s*import\s*\((.*?)\)', re.M | re.S)
IMPORT_LINE = re.compile(r'^\s*(?:[\w.]+\s+)?"([^"]+)"', re.M)


def importers(root, pkg):
    """[relative path] of every .go file under root that imports pkg (vendor/ and testdata/ skipped)."""
    out = []
    for p in sorted(Path(root).rglob('*.go')):
        rel = p.relative_to(root).as_posix()
        if rel.startswith(('vendor/', '.git/')) or '/testdata/' in '/' + rel:
            continue
        t = p.read_text(errors='replace')
        got = set(IMPORT_ONE.findall(t))
        for b in IMPORT_BLOCK.findall(t):
            got |= set(IMPORT_LINE.findall(b))
        if pkg in got:
            out.append(rel)
    return out


def deprecated(root):
    t = (Path(root) / 'pow/pow.go').read_text(errors='replace')
    head = t.split('package pow', 1)[0]
    return bool(re.search(r'^// Deprecated: ', head, re.M))
'''

FIXTURES = {
    'a/one.go': 'package a\n\nimport "github.com/deroproject/derohe/pow"\n',
    'b/block.go': 'package b\n\nimport (\n\t"fmt"\n\t"github.com/deroproject/derohe/pow"\n)\n',
    'c/alias.go': 'package c\n\nimport (\n\tp "github.com/deroproject/derohe/pow"\n)\n',
    'd/blank_test.go': 'package d\n\nimport _ "github.com/deroproject/derohe/pow"\n',
    'e/clean.go': 'package e\n\nimport "github.com/deroproject/derohe/powx"\n',
}


def kats(ns):
    out = []
    real = ns['importers'](ROOT, DEAD)
    out.append(('D1', real == [], real))
    out.append(('D2', ns['deprecated'](ROOT) is True, None))
    d = Path(tempfile.mkdtemp(prefix='kat_deadpkg_'))
    for rel, t in FIXTURES.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(t)
    (d / 'pow').mkdir()
    (d / 'pow/pow.go').write_text('package pow\n')
    got = ns['importers'](d, DEAD)
    nodep = ns['deprecated'](d)
    shutil.rmtree(d, ignore_errors=True)
    out.append(('D3', got == ['a/one.go', 'b/block.go', 'c/alias.go', 'd/blank_test.go'] and nodep is False, (got, nodep)))
    return out


MUTANTS = [
    ("        for b in IMPORT_BLOCK.findall(t):\n            got |= set(IMPORT_LINE.findall(b))\n", "", 'the import-block form not scanned'),
    ("IMPORT_LINE = re.compile(r'^\\s*(?:[\\w.]+\\s+)?\"([^\"]+)\"', re.M)", "IMPORT_LINE = re.compile(r'^\\s*\"([^\"]+)\"', re.M)",
     'an aliased import in a block not matched'),
    ("    for p in sorted(Path(root).rglob('*.go')):\n", "    for p in sorted(x for x in Path(root).rglob('*.go') if not x.name.endswith('_test.go')):\n",
     '_test.go files skipped'),
    ("    return bool(re.search(r'^// Deprecated: ', head, re.M))\n", "    return True\n", 'the Deprecated check dropped'),
]


def ns_of(src):
    ns = {'re': re, 'Path': Path}
    exec(compile(src, 'dead_pkg_census', 'exec'), ns)
    return ns


def main():
    res = kats(ns_of(SRC))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for a, b, why in MUTANTS:
        if SRC.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({SRC.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(ns_of(SRC.replace(a, b))))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36a dead-package KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
