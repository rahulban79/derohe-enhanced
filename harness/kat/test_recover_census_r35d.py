#!/usr/bin/env python3
"""test_recover_census_r35d.py — KAT: the recover() census gate (R35 B364, R35-P12: "recover() census gate shows 0
unmapped sites"; harness/intel/recover_census.py + recover_census.json). Offline: synthetic Go trees in a temp dir,
plus the committed tree for K9.

  K1 a recover() whose block increments a counter is counted; exit 0
  K2 an unmapped, uncounted recover() is UNMAPPED; exit 3
  K3 a mapped site with '<category>: <reason>' is mapped; exit 0
  K4 a mapped site with an unknown category or a short reason is BAD; exit 3
  K5 a map key with no site is STALE; exit 3
  K6 a counter written AFTER the recover block (same function) does not count (window = the block only)
  K7 *_test.go, vendor/ and a recover() inside a // comment are not sites
  K8 keys are '<path>::<func>#<n>' (two sites in one function: #1, #2; a method receiver is skipped)
  K9 the committed tree: every first-party recover() counted or mapped, no stale entry (the gate itself)
Planted defects: the window back to N fixed lines; the STALE check dropped; the category check dropped; _test.go
  files scanned; comments not stripped; the exit status always 0.
  python3 -I harness/kat/test_recover_census_r35d.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/recover_census.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_recover_census_'))

COUNTED = '''package a
func Counted() {
	defer func() {
		if r := recover(); r != nil {
			panics.Inc()
		}
	}()
}
'''
PLAIN = '''package a
func Plain() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("x %v", r)
		}
	}()
	return nil
}
'''
AFTER = '''package a
func After() {
	func() {
		defer func() {
			if r := recover(); r != nil {
				log(r)
			}
		}()
		stats.Inc()
	}()
}
'''
ONELINE = '''package a
func One() {
	defer func() { recover() }()
	other.Inc()
}
'''
TWO = '''package a
func (s *T) Two() {
	defer func() { recover() }()
	defer func() {
		if r := recover(); r != nil {
			s.n = 0
		}
	}()
}
'''
COMMENT = '''package a
// recover() is mentioned here only
func C() {} // and recover() here
'''
GOOD = 'error-return: the recovery is returned to the caller as its error'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'krc_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def tree(files, mapping):
    t = TMP / uuid.uuid4().hex[:8]
    for rel, text in files.items():
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        (t / rel).write_text(text)
    mp = t / 'map.json'
    mp.write_text(json.dumps({'sites': mapping}))
    return t, mp


def run(m, files, mapping):
    t, mp = tree(files, mapping)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = m.main(['--root', str(t), '--map', str(mp), '--json'])
    return rc, json.loads(buf.getvalue())


def status(res, key):
    return next((s['status'] for s in res['sites'] if s['key'] == key), None)


def kats(m):
    out = []
    rc, r = run(m, {'a/c.go': COUNTED}, {})
    out.append(('K1', (rc, status(r, 'a/c.go::Counted#1')) == (0, 'counted'), (rc, r['counts'])))
    rc, r = run(m, {'a/p.go': PLAIN}, {})
    out.append(('K2', (rc, status(r, 'a/p.go::Plain#1')) == (3, 'unmapped'), (rc, r['problems'])))
    rc, r = run(m, {'a/p.go': PLAIN}, {'a/p.go::Plain#1': GOOD})
    out.append(('K3', (rc, status(r, 'a/p.go::Plain#1')) == (0, 'mapped'), (rc, r['problems'])))
    bad = [run(m, {'a/p.go': PLAIN}, {'a/p.go::Plain#1': v}) for v in
           ('whatever: the recovery is returned to the caller as its error', 'error-return: short', 'no colon here at all ok')]
    out.append(('K4', [(rc, status(r, 'a/p.go::Plain#1')) for rc, r in bad] == [(3, 'bad-entry')] * 3,
                [(rc, r['problems']) for rc, r in bad]))
    rc, r = run(m, {'a/p.go': PLAIN}, {'a/p.go::Plain#1': GOOD, 'a/gone.go::Gone#1': GOOD})
    out.append(('K5', rc == 3 and any(p.startswith('STALE a/gone.go::Gone#1') for p in r['problems']), (rc, r['problems'])))
    rc, r = run(m, {'a/after.go': AFTER, 'a/one.go': ONELINE}, {})
    out.append(('K6', (status(r, 'a/after.go::After#1'), status(r, 'a/one.go::One#1'), rc) == ('unmapped', 'unmapped', 3),
                (rc, r['counts'])))
    rc, r = run(m, {'a/x_test.go': PLAIN, 'vendor/v/v.go': PLAIN, 'a/c.go': COMMENT}, {})
    out.append(('K7', (rc, r['total']) == (0, 0), (rc, r['total'], r['problems'])))
    rc, r = run(m, {'a/two.go': TWO}, {})
    out.append(('K8', sorted(s['key'] for s in r['sites']) == ['a/two.go::Two#1', 'a/two.go::Two#2'], [s['key'] for s in r['sites']]))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = m.main(['--root', str(ROOT), '--map', str(ROOT / 'harness/intel/recover_census.json'), '--json'])
    live = json.loads(buf.getvalue())
    out.append(('K9', rc == 0 and live['counts']['unmapped'] == 0 and not live['problems'] and live['total'] >= 100,
                (rc, live['counts'], live['problems'][:3])))
    return out


MUTANTS = [("                window = block_after(lines, i, mt.end())\n",
            "                window = '\\n'.join(strip_comment(x) for x in lines[i:i + 1 + WINDOW])\n",
            'the window back to N fixed lines (a later counter counts)'),
           ("    for k in sorted(set(mapping) - keys):\n        problems.append(f'STALE {k}: no recover() site has this key')\n",
            "    for k in []:\n        problems.append(f'STALE {k}: no recover() site has this key')\n", 'the STALE check dropped'),
           ("    if cat not in CATEGORIES:\n", "    if False:\n", 'the category check dropped'),
           ("        if any(part in SKIP_DIRS for part in rel.parts) or p.name.endswith('_test.go'):\n",
            "        if any(part in SKIP_DIRS for part in rel.parts):\n", '_test.go files scanned'),
           ("    i = line.find('//')\n    return line if i < 0 else line[:i]\n", "    return line\n", 'comments not stripped'),
           ("    return 0 if not res['problems'] else 3\n", "    return 0\n", 'the exit status always 0')]


def main():
    try:
        res = kats(load())
        for k, ok, d in res:
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
        src = SRC.read_text()
        caught = 0
        for a, b, why in MUTANTS:
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST: {why}')
                continue
            try:
                dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
            except Exception as e:
                dead = True
                print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
        good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
        print(f'r35d recover() census KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
        return 0 if good else 1
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
