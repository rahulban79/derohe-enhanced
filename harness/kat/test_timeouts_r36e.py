#!/usr/bin/env python3
"""test_timeouts_r36e.py: KAT for the R36e run-line and public-sync detectors in harness/kit/timeoutledger.py (rft §0.13
point 6; user 2026-12-03 'i see some failures being reported': close run 49's src-arch KAT FAIL, the pass-1 regen FEED
STALE of close 48/49 and two refused public syncs were never ledger events, because GATE_FAIL read only '[gate]' lines
of '*regen*.log' files).

  E1  KAT lines: 'harness/kat/X.py rc=N' with N != 0 is a GATE_FAIL 'kat X'; the LAST later line of the same KAT (same
      log or a later one) at rc 0 closes it as fixed (ref names that log); a later FAIL keeps it OPEN; a second failure
      of one KAT in one log is its own event (#2); other KATs and unrelated lines ('FAIL SA0', 'rc=0' prose) are not
      occurrences
  E2  regen lines: 'regen pass K rc=N': pass 1 rc 5 then pass 2 rc 0 is one event, fixed; three failing passes with no
      later pass are three OPEN events
  E3  syncs: each 'FAILED' line of a sync log is a GATE_FAIL 'sync'; a newer report with no check hit and readme_round
      ok closes it; a report with hits, a readme not ok or no newer report keeps it OPEN
  E4  sync_items: a report OLDER than the log is None; a newer one is read; a folder without sync.log is skipped
  E5  wiring: scan() reads job logs in time (mtime) order, not stallwatch's own logs, and <syncs>/sync_*/
  E6  merge: an OPEN run-line failure passes --check, is refused by --check --strict
Offline (temp dirs). Planted defects in copies of timeoutledger.py are each caught by a failed named check (a crash is
not a catch).
  python3 -I harness/kat/test_timeouts_r36e.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, os, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TL = ROOT / 'harness/kit/timeoutledger.py'


def load(text=None, tag='real'):
    path = TL
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-r36e-'))
        path = d / TL.name
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'timeoutledger_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.ROOT = ROOT
    return m


def st(evs):
    return {e['task']: (e.get('auto') or {}).get('status', 'OPEN') for e in evs}


A = ('harness/kat/test_src_arch_page_r33.py rc=3 secs=7\nFAIL SA0 [\'build rc 0; check rc 3\']\n'
     'harness/kat/test_other_r1.py rc=0 secs=1\n')
B = 'harness/kat/test_src_arch_page_r33.py rc=0 secs=8\nthe log said rc=3 in prose\n'
C = 'harness/kat/test_src_arch_page_r33.py rc=1 secs=8\n'
D = 'harness/kat/test_x_r1.py rc=2 secs=0\nharness/kat/test_x_r1.py rc=2 secs=0\n'


def e1(t):
    a = st(t.parse_run_lines([('c49.log', A), ('c50.log', B)]))
    b = st(t.parse_run_lines([('c49.log', A), ('c50.log', B), ('c51.log', C)]))
    c = st(t.parse_run_lines([('c49.log', A + B)]))
    d = st(t.parse_run_lines([('k.log', D)]))
    ref = [e for e in t.parse_run_lines([('c49.log', A), ('c50.log', B)]) if e.get('auto')]
    ok = (a == {'c49.log: kat test_src_arch_page_r33.py failed': 'fixed'}
          and b == {'c49.log: kat test_src_arch_page_r33.py failed': 'OPEN', 'c51.log: kat test_src_arch_page_r33.py failed': 'OPEN'}
          and c == {'c49.log: kat test_src_arch_page_r33.py failed': 'fixed'}
          and d == {'k.log: kat test_x_r1.py failed': 'OPEN', 'k.log: kat test_x_r1.py failed (#2)': 'OPEN'}
          and len(ref) == 1 and ref[0]['auto']['ref'] == 'c50.log kat test_src_arch_page_r33.py rc 0')
    return 'E1 KAT lines', ok, (a, b, c, d)


def e2(t):
    a = st(t.parse_run_lines([('c49.log', 'regen pass 1 rc=5\nregen pass 2 rc=0\n')]))
    b = st(t.parse_run_lines([('c48.log', 'regen pass 1 rc=5\nregen pass 2 rc=5\nregen pass 3 rc=5\nREGEN FAILED\n')]))
    ok = (a == {'c49.log: regen failed': 'fixed'}
          and b == {'c48.log: regen failed': 'OPEN', 'c48.log: regen failed (#2)': 'OPEN', 'c48.log: regen failed (#3)': 'OPEN'})
    return 'E2 regen lines', ok, (a, b)


def e3(t):
    log = 'staged 8239 files\ncheck FAILED: 2 hit(s); public repo NOT touched\n'
    good = {'check_hits': [], 'readme_round': 'ok'}
    a = st(t.parse_sync_logs([('sync_r36', log, good)]))
    b = st(t.parse_sync_logs([('sync_r36', log, {'check_hits': [['x', 'y']], 'readme_round': 'ok'})]))
    c = st(t.parse_sync_logs([('sync_r36', log, {'check_hits': [], 'readme_round': 'missing'})]))
    d = st(t.parse_sync_logs([('sync_r36', log, None)]))
    n = t.parse_sync_logs([('sync_r35', 'staged\ncheck: 0 hit(s)\n', None)])
    k = 'sync_r36: sync failed: check FAILED: 2 hit(s); public repo NOT touched'
    ok = a == {k: 'fixed'} and b == {k: 'OPEN'} and c == {k: 'OPEN'} and d == {k: 'OPEN'} and n == []
    return 'E3 sync logs', ok, (a, b, c, d, n)


def e4(t):
    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        for name, rep_first in (('sync_a', True), ('sync_b', False)):
            f = r / name
            f.mkdir()
            (f / 'sync.log').write_text('check FAILED: 1 hit(s)\n')
            (f / 'report.json').write_text(json.dumps({'check_hits': [], 'readme_round': 'ok'}))
            old, new = time.time() - 600, time.time()
            os.utime(f / ('report.json' if rep_first else 'sync.log'), (old, old))
            os.utime(f / ('sync.log' if rep_first else 'report.json'), (new, new))
        (r / 'sync_c').mkdir()
        (r / 'sync_c' / 'report.json').write_text('{}')
        items = t.sync_items(r)
    ok = [x[0] for x in items] == ['sync_a', 'sync_b'] and items[0][2] is None and items[1][2] == {'check_hits': [], 'readme_round': 'ok'}
    return 'E4 sync_items', ok, [(x[0], x[2]) for x in items]


def e5(t):
    with tempfile.TemporaryDirectory() as d:
        st_, se, sy = Path(d) / 'state', Path(d) / 'sess', Path(d) / 'syncs'
        for p in (st_, se, sy / 'sync_r36'):
            p.mkdir(parents=True)
        (st_ / 'close49.log').write_text(A)
        (st_ / 'close50.log').write_text(B)
        (st_ / 'stallwatch.log').write_text('harness/kat/test_sw_r1.py rc=9 secs=1\n')
        os.utime(st_ / 'close49.log', (time.time() - 900,) * 2)
        os.utime(st_ / 'close50.log', (time.time() - 300,) * 2)
        (sy / 'sync_r36' / 'sync.log').write_text('check FAILED: 2 hit(s)\n')
        evs, _ = t.scan(state=st_, sessions=se, project='proj', budgets={'steps': {}, 'default_s': 60},
                        now='2027-01-15T08:00:00', runs=st_, syncs=sy)
        os.utime(st_ / 'close49.log', (time.time(),) * 2)                    # the failing log is now the newest
        evs2, _ = t.scan(state=st_, sessions=se, project='proj', budgets={'steps': {}, 'default_s': 60},
                         now='2027-01-15T08:00:00', runs=st_, syncs=sy)
    pick = lambda es: st([e for e in es if e['source'].startswith(('runlog:', 'sync:'))])   # noqa: E731
    a, b = pick(evs), pick(evs2)
    ok = (a == {'close49.log: kat test_src_arch_page_r33.py failed': 'fixed', 'sync_r36: sync failed: check FAILED: 2 hit(s)': 'OPEN'}
          and b.get('close49.log: kat test_src_arch_page_r33.py failed') == 'OPEN')
    return 'E5 scan reads job logs in time order and the sync folders', ok, (a, b)


def e6(t):
    led = {'events': {}, 'at_risk': {}}
    t.merge(led, t.parse_run_lines([('c48.log', 'regen pass 1 rc=5\n')]), [], now='2026-12-03T00:00:00')
    ok = t.problems(led) == [] and len(t.problems(led, strict=True)) == 1
    return 'E6 an OPEN run-line failure: strict-only refusal', ok, (t.problems(led), t.problems(led, strict=True))


def kats(t):
    out = []
    for f in (e1, e2, e3, e4, e5, e6):
        try:
            out.append(f(t))
        except Exception as e:                     # a crash is a failed check, never a pass
            out.append((f'{f.__name__.upper()} raised', False, f'{type(e).__name__}: {e}'))
    return out


MUTANTS = [
    ("                occ.append((name, f'kat {m.group(1)}', m.group(2) == '0'))",
     "                occ.append((name, f'kat {m.group(1)}', True))", 'E1/E5: a failing KAT line read as a pass'),
    ("        if later and later[-1][1]:", "        if later:", 'E1/E2: a later FAIL closes it'),
    ("        if later and later[-1][1]:", "        if later and later[0][1]:", 'E1: the first later run, not the last, decides'),
    ("        k = n_of[(name, g)]\n", "        k = 1\n", 'E1/E2: repeated failures in one log share one event'),
    ("_REGEN_RC = re.compile(r'^\\s*regen pass \\d+ rc=(-?\\d+)\\b')", "_REGEN_RC = re.compile(r'^\\s*regen pass 1 rc=(-?\\d+)\\b')",
     'E2: only the first regen pass read'),
    ("            if isinstance(rep_, dict) and rep_.get('check_hits') == [] and rep_.get('readme_round') == 'ok':",
     "            if isinstance(rep_, dict):", 'E3: a report with hits closes the failure'),
    ("        bad = [ln.strip() for ln in text.splitlines() if 'FAILED' in ln]", "        bad = []", 'E3/E5: sync failures never events'),
    ("        if rp.is_file() and rp.stat().st_mtime > lg.stat().st_mtime:", "        if rp.is_file():",
     'E4: an older report closes the failure'),
    ("                key=os.path.getmtime)                                                    # R36e",
     "                key=lambda f: -os.path.getmtime(f))                                                    # R36e",
     'E5: the job logs out of time order'),
    ("+ glob.glob(str(state / '*' / '*.out')) if 'stallwatch' not in f},", "+ glob.glob(str(state / '*' / '*.out'))},",
     "E5: stallwatch's own log read"),
    ("    events += parse_sync_logs(sync_items(syncs or Path(state).parent))", "    pass", 'E5: scan does not read the syncs'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {'' if ok else str(d)[:400]}")
    src = TL.read_text()
    caught = 0
    for j, (a, b, why) in enumerate(MUTANTS):
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        named = set(why.split(':')[0].split('/'))
        try:
            r = kats(load(src.replace(a, b), f'm{j}'))
            failed = {k.split()[0] for k, ok, _ in r if not ok and 'raised' not in k}
            hit = bool(named & failed)
        except Exception as e:                    # a crash is not a catch
            hit = False
            print(f'  (raised {type(e).__name__}: not counted)')
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36e run-line / sync KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
