#!/usr/bin/env python3
"""test_gt_audit_manifest_r34h.py — KAT: harness/gametheory/audit_manifest.py refuses an install whose source sha256 is
not in gametheory/audit/manifest.json (r34h GT-B21: no manifest bound an audited .bas to its sha256; the live sha12s
were only in the rft).

  AM1 a listed source (str or bytes) is allowed and its entry returned
  AM2 the same source with one byte changed is refused (its sha256 is not listed)
  AM3 an entry with open_high 1 or open_critical 1 is refused; open_medium 1 alone is not a refusal (the GT-B21 rule
      is 0 open critical/high)
  AM4 a listed source installed under another file name is refused
  AM5 manifest_problems: a good manifest -> []; a stale sha256, a missing report, a current source not listed, a
      non-count finding and an empty basis are each reported
  AM6 the repo manifest: 0 problems, and every current contract source (gametheory/contracts/*.bas, r34/*.bas) passes
      require (the r33/ frozen copies are refused)
  AM7 the CLI: check exit 0 on the repo; require exit 5 for a refused file, 0 for a listed one
Planted defects: the sha256 match ignored; the open critical/high check removed; the file-name check removed; the
stale-entry check removed; the coverage check removed.
  python3 -I harness/kat/test_gt_audit_manifest_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, copy, hashlib, importlib.util, io, json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/audit_manifest.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location('audit_manifest_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


A = 'Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n'
B = 'Function Initialize() Uint64\n20 RETURN 0\nEnd Function\n'


def tree(td):
    r = Path(td)
    (r / 'gametheory/contracts/r34').mkdir(parents=True)
    (r / 'gametheory/audit').mkdir(parents=True)
    (r / 'gametheory/contracts/gt_a.bas').write_text(A)
    (r / 'gametheory/contracts/r34/gt_b.bas').write_text(B)
    (r / 'gametheory/audit/rep.md').write_text('report\n')
    ent = lambda f, s: {'file': f, 'version': f, 'sha256': hashlib.sha256(s.encode()).hexdigest(), 'report': ['gametheory/audit/rep.md'],
                        'findings': {'open_critical': 0, 'open_high': 0, 'open_medium': 0, 'stated_residuals': [], 'basis': 'kat'}}
    return r, {'contracts': [ent('gt_a.bas', A), ent('r34/gt_b.bas', B)]}


def refused(m, *a):
    try:
        m.require(*a)
        return False
    except m.InstallRefused:
        return True


def kats(m):
    out = []
    with tempfile.TemporaryDirectory() as td:
        r, doc = tree(td)
        e1 = m.require(A, 'gt_a.bas', doc)
        e2 = m.require(B.encode(), 'r34/gt_b.bas', doc)
        out.append(('AM1', e1['file'] == 'gt_a.bas' and e2['file'] == 'r34/gt_b.bas', None))
        out.append(('AM2', refused(m, A.replace('10', '11'), 'gt_a.bas', doc) and refused(m, A + ' ', None, doc), None))
        d3 = copy.deepcopy(doc)
        d3['contracts'][0]['findings']['open_high'] = 1
        d3['contracts'][1]['findings']['open_critical'] = 1
        d4 = copy.deepcopy(doc)
        d4['contracts'][0]['findings']['open_medium'] = 1
        out.append(('AM3', refused(m, A, 'gt_a.bas', d3) and refused(m, B, 'r34/gt_b.bas', d3) and not refused(m, A, 'gt_a.bas', d4), None))
        out.append(('AM4', refused(m, A, 'r34/gt_b.bas', doc) and not refused(m, A, None, doc), None))
        good = m.manifest_problems(doc, r)
        bad = copy.deepcopy(doc)
        bad['contracts'][0]['sha256'] = hashlib.sha256(b'old').hexdigest()
        bad['contracts'][1]['report'] = ['gametheory/audit/missing.md']
        bad['contracts'][1]['findings']['open_medium'] = 'none'
        bad['contracts'][0]['findings']['basis'] = ' '
        (r / 'gametheory/contracts/r34/gt_c.bas').write_text('Function Initialize() Uint64\n30 RETURN 0\nEnd Function\n')
        p = ' | '.join(m.manifest_problems(bad, r))
        want = ('stale', 'missing.md does not exist', 'r34/gt_c.bas: current contract source not in', 'open_medium', 'basis')
        out.append(('AM5', good == [] and all(w in p for w in want), (good, p[:300])))
    real = m.load()
    probs = m.manifest_problems(real)
    srcs = m.current_sources()
    ok_all = all(not refused(m, (ROOT / 'gametheory/contracts' / rel).read_bytes(), rel, real) for rel in srcs)
    r33 = sorted((ROOT / 'gametheory/contracts/r33').glob('*.bas'))
    out.append(('AM6', probs == [] and len(srcs) >= 13 and ok_all and r33 and
                all(refused(m, f.read_bytes(), 'r33/' + f.name, real) for f in r33), (probs, len(srcs))))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_c = m.main(['check'])
        rc_r = m.main(['require', 'r33/gt_attest.bas'])
        rc_o = m.main(['require', 'r34/gt_pool_v4.bas'])
    out.append(('AM7', (rc_c, rc_r, rc_o) == (0, 5, 0), (rc_c, rc_r, rc_o)))
    return out


MUTANTS = [
    ("isinstance(e, dict) and e.get('sha256') == h]", "isinstance(e, dict) and bool(e.get('sha256'))]",
     'the sha256 match ignored'),
    ("    for k in BLOCKING:\n", "    for k in ():\n", 'the open critical/high check removed'),
    ("    if rel is not None:\n        named", "    if False:\n        named", 'the file-name check removed'),
    ("        elif isinstance(h, str) and hashlib.sha256(p.read_bytes()).hexdigest() != h:\n",
     "        elif False:\n", 'the stale-entry check removed'),
    ("for rel in current_sources(root) if rel not in seen]", "for rel in current_sources(root) if False]",
     'the coverage check removed'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h audit manifest KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
