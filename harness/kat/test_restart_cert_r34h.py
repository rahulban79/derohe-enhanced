#!/usr/bin/env python3
"""test_restart_cert_r34h.py — KAT: harness/kit/restart_cert.py names the newest FULL pipeline run whose recorded head
contains a source commit, or "none" (r34h GT-B106: the 2026-11-21 restart notification rested on targeted tests; the
last full run predated 13 non-test Go changes).

  RC1  a full run (every code stage PASS, R35 B379; done END) on a head that contains C is named; of two, the newest
  RC2  a newer PROJECT-ONLY run (project PASS, no test / mutate / kats) is not counted; the older full run is named
  RC3  a newer full run on an OLDER head (does not contain C) is not counted
  RC4  a full run that records no head certifies nothing -> none
  RC5  a stage with a FAIL event (a failed retry beside a PASS) is not full
  RC6  a run without its done END event (still running / killed) is not full
  RC7  --binary-sha: only a run whose build / install event names the binary; another binary -> none
  RC9  (r34i) a run whose BEGIN event says dirty true certifies nothing (the older clean run is named); dirty null
       certifies nothing; a clean BEGIN head certifies
  RC8  main: exit 2 for a non-commit and for a missing runs dir, exit 1 "none" on runs without a head, exit 0 naming
       the run when the head is the real HEAD (git ancestry, real repo)
Planted defects (each must fail a KAT): project-only counted as full; an older head counted; a FAIL beside a PASS
ignored; an unfinished run counted; the binary check skipped; the oldest run named instead of the newest; (r34i) F5 dropped; the BEGIN dirty flag ignored.
  python3 -I harness/kat/test_restart_cert_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/kit/restart_cert.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location('restart_cert_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


C, H_NEW, H_OLD = 'c' * 40, 'a' * 40, 'b' * 40
ANC = {H_NEW: {C, H_OLD, H_NEW}, H_OLD: {H_OLD}}       # H_NEW contains C; H_OLD (older) does not


def contains(c, h):
    return c in ANC.get(h, set())


def run(stages, head=H_NEW, done=True, extra=(), dirty=False):
    ev = [dict({'stage': 'run', 'status': 'BEGIN', 'round': 'r34'}, **({'head': head} if head else {}),
               **({} if dirty == 'absent' else {'dirty': dirty, 'dirty_scope': 'tracked+untracked'}))]   # R35 B379
    for s, st in stages:
        ev.append({'stage': s, 'status': st})
    ev += list(extra)
    if done:
        ev.append({'stage': 'done', 'status': 'END', 'ok': True})
    return ev


FULL = [(s, 'PASS') for s in ('guard', 'format', 'flaky', 'test', 'soundness', 'kats', 'mutate', 'race', 'build',
                              'shadow', 'install')]   # R35 B379: the whole code pipeline (F1)


def kats(m):
    out = []
    r1 = {'pipeline_20261120T010000': run(FULL), 'pipeline_20261121T010000': run(FULL)}
    n, _ = m.certify(r1, C, contains=contains)
    out.append(('RC1', n == 'pipeline_20261121T010000', n))
    r2 = {'pipeline_20261120T010000': run(FULL), 'pipeline_20261122T010000': run([('guard', 'PASS'), ('project', 'PASS')])}
    n, rej = m.certify(r2, C, contains=contains)
    out.append(('RC2', n == 'pipeline_20261120T010000' and any('not full' in w for _, w in rej), (n, rej[:1])))
    r3 = {'pipeline_20261120T010000': run(FULL), 'pipeline_20261122T010000': run(FULL, head=H_OLD)}
    n, rej = m.certify(r3, C, contains=contains)
    out.append(('RC3', n == 'pipeline_20261120T010000' and any('does not contain' in w for _, w in rej), (n, rej[:1])))
    n, rej = m.certify({'pipeline_20261122T010000': run(FULL, head=None)}, C, contains=contains)
    out.append(('RC4', n is None and 'records no head' in rej[0][1], (n, rej)))
    n, _ = m.certify({'pipeline_20261122T010000': run(FULL + [('test', 'FAIL')])}, C, contains=contains)
    out.append(('RC5', n is None, n))
    n, rej = m.certify({'pipeline_20261122T010000': run(FULL, done=False)}, C, contains=contains)
    out.append(('RC6', n is None and 'not ended' in rej[0][1], (n, rej)))
    inst = {'stage': 'install', 'status': 'PASS', 'binaries': {'derod': {'sha256': 'de' * 32}}}
    r7 = {'pipeline_20261120T010000': run(FULL, extra=[inst]), 'pipeline_20261122T010000': run(FULL)}
    n1, _ = m.certify(r7, C, binary_sha='de' * 6, contains=contains)
    n2, _ = m.certify(r7, C, binary_sha='ef' * 6, contains=contains)
    out.append(('RC7', n1 == 'pipeline_20261120T010000' and n2 is None, (n1, n2)))
    # RC8: main against the real repo's git (read-only) and a temporary runs dir
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True, timeout=300).stdout.strip()
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)

        def main(argv):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = m.main(argv)
            return rc, buf.getvalue()
        rc_bad, _ = main(['--commit', 'not-a-commit-r34h', '--runs', td])
        rc_nodir, _ = main(['--commit', 'HEAD', '--runs', str(d / 'missing')])
        (d / 'pipeline_20261122T010000.jsonl').write_text('\n'.join(json.dumps(e) for e in run(FULL, head=None)) + '\n')
        rc_none, o_none = main(['--commit', 'HEAD', '--runs', td])
        (d / 'pipeline_20261122T020000.jsonl').write_text('\n'.join(json.dumps(e) for e in run(FULL, head=head)) + '\n{"torn')
        rc_ok, o_ok = main(['--commit', 'HEAD~1', '--runs', td])
    out.append(('RC8', (rc_bad, rc_nodir, rc_none, rc_ok) == (2, 2, 1, 0) and o_none.startswith('none')
                and 'pipeline_20261122T020000' in o_ok, (rc_bad, rc_nodir, rc_none, rc_ok, o_ok[:80])))
    # RC9 (R34 GT-B106, r34i): the BEGIN event of fix_build_verify.run_head() carries head + dirty; a dirty (or unknown)
    # tree certifies no commit, the older clean full run is named instead; a clean BEGIN head certifies
    r9 = {'pipeline_20261120T010000': run(FULL, dirty=False), 'pipeline_20261122T010000': run(FULL, dirty=True)}
    n_d, rej_d = m.certify(r9, C, contains=contains)
    n_u, rej_u = m.certify({'pipeline_20261122T010000': run(FULL, dirty=None)}, C, contains=contains)
    n_c, _ = m.certify({'pipeline_20261122T010000': run(FULL, dirty=False)}, C, contains=contains)
    out.append(('RC9', n_d == 'pipeline_20261120T010000' and any('dirty' in w for _, w in rej_d) and n_u is None
                and 'dirty null' in rej_u[0][1] and n_c == 'pipeline_20261122T010000', (n_d, rej_d[:1], n_u, n_c)))
    return out


MUTANTS = [
    ("    missing = [s for s in FULL_STAGES if 'PASS' not in st.get(s, set())]\n"
     "    missing += [s for s in SKIP_OK_STAGES if not st.get(s, set()) & {'PASS', 'SKIP'}]\n", "    missing = []\n",
     'a project-only run counted as full'),
    ("        if c is not True:\n", "        if c is None:\n", 'a run on an older head counted'),
    ("    failed = sorted(s for s, v in st.items() if 'FAIL' in v and s not in POST_STAGES)\n", "    failed = []\n",
     'a FAIL beside a PASS ignored'),
    ("    if not any(e.get('stage') == 'done' and e.get('status') == 'END' for e in events):\n",
     "    if False:\n", 'an unfinished run counted'),
    ("        if binary_sha and not has_binary(ev, binary_sha):\n", "        if False:\n", 'the binary check skipped'),
    ("    for name in sorted(runs, reverse=True):\n", "    for name in sorted(runs):\n", 'the oldest run named'),
    ("        if dirty is not False:\n", "        if False:\n", 'a dirty BEGIN tree certifies (F5 dropped)'),
    ("            return e['dirty']\n", "            return False\n", 'the BEGIN dirty flag ignored'),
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
    print(f'r34h restart_cert KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
