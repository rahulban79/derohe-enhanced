#!/usr/bin/env python3
"""test_full_suites_r35a.py — KAT: the pipeline's S3 'test' stage runs the WHOLE upstream suites of the consensus
packages proof, cryptography/*, rpc and astrobwt/* (R35 B378, finding HK-03: before R35 only p2p/ and blockchain/ ran
whole, the others ran only their NEW_TESTS regex), books them in the 'test' event with the suites it skips, and
restart_cert's F6 refuses a full run whose test stage booked fewer suites.
Offline: `go test` and git are fakes (harness/pipeline/fix_build_verify.py sh/event/finish replaced in the loaded copy).

  K1 FULL_PKGS lists p2p/, blockchain/ and every package dir with a *_test.go under proof/, cryptography/, rpc/,
     astrobwt/ of this tree (full_suite_gaps() == [])
  K2 full_suite_gaps on a temp tree: an unlisted test package is named, a dir without tests is not
  K3 s3_test: one `go test <pkg> -count=1` per FULL_PKGS package (no -run, no -race); the PASS event carries
     full_suites == FULL_PKGS, a wall per package and the committed skipped list (the tests/ DVM suite)
  K4 s3_test with an unlisted test package: a FAIL event naming it and finish(7) before any go test runs
  K5 rule #28 on the new suites: a red ./rpc/ green on the base -> FAIL; red on the base too -> PASS with the note
  K6 skipped_suites: the committed tests/ entry has a reason and evidence that exists (file:line within the file);
     an entry without a reason is dropped; a missing file is []
  K7 restart_cert F6: a test PASS booking every FULL_SUITES package certifies; one without ./rpc/ does not; an older
     writer's PASS without full_suites is not refused
  K8 the committed measurement record shows rc=0 for the 7 consensus suites
Planted defects: the old 2-package loop back; ./rpc/ dropped from FULL_PKGS; the gap check off; full_suite_gaps blind;
  the skipped list not booked; the PASS event without the booking; skipped_suites keeps reason-less entries; rule #28
  blames every red package; restart_cert F6 dropped; F6 refuses an older writer.
  python3 -I harness/kat/test_full_suites_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRCS = {'fbv': ROOT / 'harness/pipeline/fix_build_verify.py', 'rc': ROOT / 'harness/kit/restart_cert.py'}
CONSENSUS = ['./proof/', './cryptography/bn256/', './cryptography/crypto/', './rpc/', './astrobwt/',
             './astrobwt/astrobwt_fast/', './astrobwt/astrobwtv3/']
RECORD = ROOT / 'harness/runtime/r35_b378_full_suites_20261125.txt'


class Finished(Exception):
    pass


def load(key, src=None):
    path = SRCS[key]
    spec = importlib.util.spec_from_file_location(f'k35a_{key}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def fake(m, red=(), base_red=(), gaps=None):
    """patch the loaded fix_build_verify: no NEW_TESTS, go test answers rc 1 for `red` (and on the base for `base_red`)"""
    calls, events = [], []
    m.NEW_TESTS, m.NORACE_NEW_TESTS = {}, {}

    def sh(cmd, timeout=1800, cwd=None, env=None):
        calls.append((list(cmd), str(cwd) if cwd is not None else None))
        if cmd[:2] == ['go', 'test']:
            on_base = cwd is not None and str(cwd) != str(m.ROOT)
            bad = cmd[2] in (base_red if on_base else red)
            return (1, '', f'FAIL\t{cmd[2]}\n') if bad else (0, f'ok  \t{cmd[2]}\t0.1s\n', '')
        return 0, '', ''
    m.sh = sh
    m.event = lambda stage, status, **kv: events.append(dict(stage=stage, status=status, **kv))

    def fin(code):
        raise Finished(code)
    m.finish = fin
    if gaps is not None:
        m.full_suite_gaps = lambda *a, **k: list(gaps)
    return calls, events


def s3(m, **kw):
    calls, events = fake(m, **kw)
    code = None
    try:
        m.s3_test()
    except Finished as f:
        code = f.args[0]
    last = [e for e in events if e['stage'] == 'test' and e['status'] in ('PASS', 'FAIL')]
    return calls, (last[-1] if last else {}), code


def kats(F, R):
    out = []
    gaps = F.full_suite_gaps()
    k1 = (gaps, all(p in F.FULL_PKGS for p in ['./p2p/', './blockchain/'] + CONSENSUS))
    out.append(('K1', k1 == ([], True), k1))

    t = Path(tempfile.mkdtemp(prefix='kat_fullsuites_'))
    for d, f in (('proof', 'a_test.go'), ('rpc/sub', 'b_test.go'), ('rpc/nogo', 'x.go'), ('astrobwt', 'c_test.go')):
        (t / d).mkdir(parents=True, exist_ok=True)
        (t / d / f).write_text('package x\n')
    k2 = (F.full_suite_gaps(t, pkgs=('./proof/', './astrobwt/')), F.full_suite_gaps(t, pkgs=('./proof/', './rpc/sub/', './astrobwt/')))
    out.append(('K2', k2 == (['./rpc/sub/'], []), k2))

    calls, ev, code = s3(load('fbv', F._src), gaps=[])
    gt = [c for c, _ in calls if c[:2] == ['go', 'test']]
    plain = all('-run' not in c and '-race' not in c and '-count=1' in c for c in gt)
    sk = [e.get('suite', '')[:6] for e in ev.get('skipped') or []]
    k3 = ([c[2] for c in gt] == list(F.FULL_PKGS), plain, ev.get('status'), ev.get('full_suites') == list(F.FULL_PKGS),
          all('wall_s' in v for v in (ev.get('full') or {}).values()) and bool(ev.get('full')), 'tests/' in sk, code)
    out.append(('K3', k3 == (True, True, 'PASS', True, True, True, None), k3))

    calls, ev, code = s3(load('fbv', F._src), gaps=['./rpc/new/'])
    k4 = (ev.get('status'), './rpc/new/' in str(ev.get('why')), code, [c for c, _ in calls if c[:2] == ['go', 'test']])
    out.append(('K4', k4 == ('FAIL', True, 7, []), k4))

    _, ev_a, code_a = s3(load('fbv', F._src), gaps=[], red=('./rpc/',), base_red=())
    _, ev_b, code_b = s3(load('fbv', F._src), gaps=[], red=('./rpc/',), base_red=('./rpc/',))
    k5 = (ev_a.get('status'), code_a, ev_b.get('status'), code_b, 'also fail on' in str(ev_b.get('note')),
          ev_b.get('full_suites') == list(F.FULL_PKGS))
    out.append(('K5', k5 == ('FAIL', 7, 'PASS', None, True, True), k5))

    sk = F.skipped_suites()
    ent = next((e for e in sk if e['suite'].startswith('tests/')), {})
    evok = []
    for x in ent.get('evidence') or []:
        f, _, ln = x.partition(':')
        p = ROOT / f
        evok.append(p.exists() and (not ln or int(ln) <= len(p.read_text(errors='replace').splitlines())))
    tf = t / 'k.json'
    tf.write_text(json.dumps({'tests': [], 'skipped': [{'suite': 'a', 'reason': 'r'}, {'suite': 'b'}, 'junk']}))
    k6 = (bool(ent.get('reason')), bool(evok) and all(evok), 'Linux' in ent.get('reason', ''),
          [e['suite'] for e in F.skipped_suites(tf)], F.skipped_suites(t / 'missing.json'))
    out.append(('K6', k6 == (True, True, True, ['a'], []), k6))

    def runev(test_extra):
        return [{'stage': 'run', 'status': 'BEGIN', 'head': 'a' * 40, 'dirty': False, 'dirty_scope': R.DIRTY_SCOPE},
                dict({'stage': 'test', 'status': 'PASS'}, **test_extra)] + \
               [{'stage': s, 'status': 'PASS'} for s in R.FULL_STAGES + R.SKIP_OK_STAGES if s != 'test'] + \
               [{'stage': 'done', 'status': 'END', 'ok': True}]   # every B379 stage PASS (merged with restart_cert r35a)
    full = list(R.FULL_SUITES)
    k7 = (R.is_full(runev({'full_suites': full}))[0], R.is_full(runev({'full_suites': [p for p in full if p != './rpc/']}))[0],
          R.is_full(runev({}))[0], R.is_full(runev({'full_suites': 'all'}))[0],
          all(p in R.FULL_SUITES for p in CONSENSUS), set(R.FULL_SUITES) == set(F.FULL_PKGS))
    out.append(('K7', k7 == (True, False, True, False, True, True), k7))

    try:
        lines = RECORD.read_text().splitlines()
        k8 = [p for p in CONSENSUS if not any(l.startswith(p + ' rc=0 ') for l in lines)]
    except OSError as e:
        k8 = [type(e).__name__]
    out.append(('K8', k8 == [], k8))
    return out


MUTANTS = [
    ('fbv', "    for pkg in FULL_PKGS:                       # R35 B378: was ('./p2p/', './blockchain/')\n",
     "    for pkg in ('./p2p/', './blockchain/'):\n", "the old 2-package loop back"),
    ('fbv', "'./cryptography/crypto/', './rpc/',\n             './astrobwt/', './astrobwt/astrobwt_fast/'",
     "'./cryptography/crypto/',\n             './astrobwt/', './astrobwt/astrobwt_fast/'", './rpc/ dropped from FULL_PKGS'),
    ('fbv', "    if gaps:                                    # R35 B378: a test package", "    if False:  # a test package",
     'the gap check off'),
    ('fbv', "    return sorted(have - set(pkgs))\n", "    return []\n", 'full_suite_gaps blind'),
    ('fbv', "'skipped': skipped_suites()}", "'skipped': []}", 'the skipped list not booked'),
    ('fbv', "    event('test', 'PASS', new_tests=res, full=full, **book)\n",
     "    event('test', 'PASS', new_tests=res, full=full)\n", 'the PASS event without the booking'),
    ('fbv', "if isinstance(e, dict) and e.get('suite') and e.get('reason')]", "if isinstance(e, dict)]",
     'skipped_suites keeps reason-less entries'),
    ('fbv', "        ours = [p for p in bad if base.get(p) == 0]\n", "        ours = list(bad)\n",
     'rule #28 blames every red package'),
    ('rc', "            if miss:\n                return False, f'not full: the test stage",
     "            if False:\n                return False, f'not full: the test stage", 'restart_cert F6 dropped'),
    ('rc', "and e.get('status') == 'PASS' and 'full_suites' in e:\n            fs = e['full_suites'] if isinstance(e['full_suites'], list) else []\n",
     "and e.get('status') == 'PASS':\n            fs = e.get('full_suites') if isinstance(e.get('full_suites'), list) else []\n",
     'F6 refuses an older writer'),
]


def both(fsrc=None, rsrc=None):
    F = load('fbv', fsrc)
    F._src = fsrc if fsrc is not None else SRCS['fbv'].read_text()
    return kats(F, load('rc', rsrc))


def main():
    res = both()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = {k: p.read_text() for k, p in SRCS.items()}
    caught = 0
    for key, a, b, why in MUTANTS:
        if src[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src[key].count(a)}x): {why}')
            continue
        mut = src[key].replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in (both(fsrc=mut) if key == 'fbv' else both(rsrc=mut)))
        except SyntaxError as e:                         # an INVALID mutant (did not compile) proves nothing
            dead = False
            print(f'  INVALID mutant (SyntaxError: {str(e)[:80]})')
        except Exception as e:
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a full-suite S3 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
