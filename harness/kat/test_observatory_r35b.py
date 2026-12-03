#!/usr/bin/env python3
"""test_observatory_r35b.py — KATs: lossless error census, run-boundary integrity, triage input age and privacy, the G16
carry-over ratchet and the peer series detector map (R35 B341 peer part, B343, B385 G16). Offline: forged derod JSON
logs, console logs and coverage snapshots in a temp dir; the real modules are loaded from their files; nothing is
written in the repository.

  EC1 B343 error_census cursor: a two-run log whose ERRORs are in the OLDER run: census_since_cursor books the closed
      run (its node-bug kind and its future-timestamp refusal) and the current run, and the cursor records the closed run
  EC2 B343 exactly once: the same log with the new cursor books 0 closed runs; a third run appearing books 1 (the
      run that just closed)
  EC3 B343 end to end (main): the snapshot carries closed_runs, the cursor is written next to it, exit 5 for the
      closed run's node bug, the second call books nothing and exits 0; --run 1 (pre-R35 mode) writes no cursor
  EC4 B343 a head fragment (the log rotated past its start line) keeps its key when more of its head rotates away
  LI1 B343 (FX35-15) log_intel: two daemons logging into two directories: runs are split per stream (node 1's run is
      not cut at the other daemon's start-up line) and node 1's newest run is runs[-1] even when the other started later
  LI2 B343 startup_banner_missing: WARN for a run without --log-dir or without an Arguments record, not for a node-1
      start; the data dir is written with ~ for the home directory
  TR1 B343 (FX35-12) triage: every DERO address in a snapshot fact becomes addr-<8 hex> (salted, stable, distinct)
  TR2 B343 input-age gate: a console log older than the newest derod start-up line is STALE-INPUT, newer CURRENT,
      no start line UNKNOWN; current_run_start reads the NEWEST start-up line
  CV1 B385 (FX35-11) G16: a function lost across a method change fails unless carried over with a reason; an entry
      without a reason or a stale entry fails; a same-method loss fails whatever the carry-over says
  CV2 B385 the live tree: run_gates calls covratchet.g16 and G26c; the committed carry-over entries match the
      functions the committed snapshots lose (G16 PASS on the committed records)
  PD1 B341 (FX35-05) peer_intel: detector_map gives each detector's grade and finding count; the series line carries it
Planted defects (exact replacements in the module sources) must each fail a KAT.

  python3 -I harness/kat/test_observatory_r35b.py     exit 0 all pass and every defect caught · 1 otherwise
"""
import contextlib, glob, importlib.util, io, json, os, sys, tempfile, time, uuid
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
SRCS = {'ec': HARNESS / 'intel/error_census.py', 'li': HARNESS / 'intel/log_intel.py', 'tr': HARNESS / 'miners/mine_triage.py',
        'cv': HARNESS / 'kit/covratchet.py', 'pi': HARNESS / 'intel/peer_intel.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_obs35b_'))
HOMEDIR = '/' + 'Users' + '/kat'                    # a synthetic home dir, built at run time (no home-path literal)
for sub in ('kit', 'intel', 'miners'):
    if str(HARNESS / sub) not in sys.path:
        sys.path.insert(0, str(HARNESS / sub))


def load(key, src=None):
    path = SRCS[key]
    spec = importlib.util.spec_from_file_location(f'o35b_{key}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    text = src if src is not None else path.read_text()
    m.__dict__['KAT_SOURCE'] = text                     # PD1 reads the (possibly mutated) source it was loaded from
    exec(compile(text, str(path), 'exec'), m.__dict__)
    return m


def T(h, m=0, s=0):
    return f'2026-11-10T{h:02d}:{m:02d}:{s:02d}.000-0800'


def start(t, logdir=True, args=True, ddir=HOMEDIR + '/dero-data'):
    out = [{'L': 'INFO', 'T': t, 'N': 'derod', 'C': 'derod/main.go:270', 'M': 'DERO HE daemon :  It is an alpha version'},
           {'L': 'INFO', 'T': t, 'N': 'derod', 'C': 'derod/main.go:273', 'M': '', 'Version': '3.6.0-153.DEROHE.STARGATE+22102026.r35'}]
    if args:
        a = {'--add-priority-node': [], '--data-dir': ddir, '--min-peers': '20'}
        if logdir:
            a['--log-dir'] = ddir + '/logs'
        out.append({'L': 'DEBUG', 'T': t, 'N': 'derod', 'C': 'derod/main.go:277', 'M': '', 'Arguments': a})
    return out


def two_run_log(d, third=False):
    recs = start(T(1))
    recs += [{'L': 'ERROR', 'T': T(2), 'N': 'CORE.blid_' + 'ab' * 32, 'C': 'blockchain/blockchain.go:527', 'M': 'rejecting block',
              'error': 'Rejecting Block, timestamp is too much into future, make sure that system clock is correct'},
             {'L': 'ERROR', 'T': T(3), 'N': 'CORE', 'C': 'blockchain/store.go:99', 'M': 'something nobody explains', 'error': 'boom'}]
    recs += start(T(5)) + [{'L': 'INFO', 'T': T(6), 'N': 'RPC', 'C': 'cmd/derod/rpc/getwork_absence.go:10', 'M': 'WARNING: no miner connected'}]
    if third:
        recs += start(T(8)) + [{'L': 'INFO', 'T': T(9), 'N': 'CORE', 'C': 'x.go:1', 'M': 'Chain extended', 'new height': 5}]
    p = d / 'derod.log'
    p.write_text(''.join(json.dumps(r) + '\n' for r in recs))
    return p


def ec1(m):
    d = TMP / uuid.uuid4().hex[:6]
    d.mkdir()
    log = two_run_log(d)
    cur, closed, cursor = m.census_since_cursor(m.records([log]), {'closed': {}}, call_log=str(d / 'none.jsonl'))
    c = closed[0] if closed else {}
    ok = (len(closed) == 1 and c['run']['start'] == T(1) and c['run']['closed'] is True and len(c['node_bug_kinds']) == 1
          and c['future_timestamp']['blocks'] == 1 and cur['run']['start'] == T(5) and cur['node_bug_kinds'] == []
          and list(cursor['closed']) == [f'start|{T(1)}'])
    return ok, f"closed {len(closed)} bugs {c.get('node_bug_kinds')} ft {(c.get('future_timestamp') or {}).get('blocks')}; current {cur['run']['start']}; cursor {list(cursor['closed'])}"


def ec2(m):
    d = TMP / uuid.uuid4().hex[:6]
    d.mkdir()
    log = two_run_log(d)
    cl = str(d / 'none.jsonl')
    _, c1, cur1 = m.census_since_cursor(m.records([log]), {'closed': {}}, call_log=cl)
    _, c2, cur2 = m.census_since_cursor(m.records([log]), cur1, call_log=cl)
    log = two_run_log(d, third=True)
    _, c3, cur3 = m.census_since_cursor(m.records([log]), cur2, call_log=cl)
    ok = len(c1) == 1 and len(c2) == 0 and len(c3) == 1 and c3[0]['run']['start'] == T(5) and len(cur3['closed']) == 2
    return ok, f'closed per call {len(c1)}, {len(c2)}, {len(c3)} (third: {c3[0]["run"]["start"] if c3 else None}); cursor {len(cur3["closed"])}'


def ec3(m):
    d = TMP / uuid.uuid4().hex[:6]
    d.mkdir()
    log = two_run_log(d)
    cl = str(d / 'none.jsonl')

    def run(argv):
        old = sys.argv
        sys.argv = ['error_census.py'] + argv
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return m.main()
        finally:
            sys.argv = old
    rc1 = run(['--files', str(log), '--call-log', cl, '--out', str(d / 'o1.json'), '--json-only'])
    o1 = json.loads((d / 'o1.json').read_text())
    cur_ok = (d / m.CURSOR_NAME).exists()
    rc2 = run(['--files', str(log), '--call-log', cl, '--out', str(d / 'o2.json'), '--json-only'])
    o2 = json.loads((d / 'o2.json').read_text())
    (d / 'legacy').mkdir()
    rc3 = run(['--files', str(log), '--call-log', cl, '--out', str(d / 'legacy/o3.json'), '--run', '1', '--json-only'])
    ok = (rc1 == 5 and len(o1.get('closed_runs') or []) == 1 and o1['cursor']['closed_runs_censused_now'] == 1 and cur_ok
          and rc2 == 0 and o2.get('closed_runs') == [] and rc3 == 0 and not (d / 'legacy' / m.CURSOR_NAME).exists())
    return ok, f"rc {rc1}/{rc2}/{rc3}; closed {len(o1.get('closed_runs') or [])}/{len(o2.get('closed_runs') or [])}; cursor written {cur_ok}"


def ec4(m):
    frag = [{'T': T(1, 5), 'M': 'a', 'C': 'x'}, {'T': T(1, 6), 'M': 'b', 'C': 'x'}, {'T': T(1, 7), 'M': 'c', 'C': 'x'}]
    k1, k2 = m.run_key(frag), m.run_key(frag[1:])
    k3 = m.run_key(start(T(4)) + frag)
    return k1 == k2 and k1.startswith('partial-ending|') and k3 == f'start|{T(4)}', f'{k1} {k2} {k3}'


def li_logs():
    d = TMP / uuid.uuid4().hex[:6]
    a, b = d / 'node1/logs', d / 'bin'
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    ch = lambda t, h: {'L': 'DEBUG', 'T': t, 'N': 'CORE', 'C': 'blockchain/blockchain.go:929', 'M': 'Chain extended', 'new height': h}
    A = start(T(1)) + [ch(T(1, i + 1), 100 + i) for i in range(40)] + start(T(6)) + [ch(T(6, i + 1), 200 + i) for i in range(10)]
    B = start(T(1, 20), logdir=False, ddir=HOMEDIR + '/node2') + [ch(T(1, 21), 0)] + \
        start(T(7), logdir=False, ddir=HOMEDIR + '/node2') + [ch(T(7, 1), 1)]
    (a / 'derod.log').write_text(''.join(json.dumps(r) + '\n' for r in A))
    (b / 'derod.log').write_text(''.join(json.dumps(r) + '\n' for r in B))
    return a, b


def li1(m):
    a, b = li_logs()
    sr = m.runs_by_stream([a / 'derod.log', b / 'derod.log'], primary=str(a))
    first_a = next(r for st, r in sr if st == str(a))
    heights = [x.get('new height') for x in first_a if x.get('M') == 'Chain extended']
    ok = (len(sr) == 4 and sr[-1][0] == str(a) and sr[-1][1][0]['T'] == T(6) and heights == list(range(100, 140))
          and [st for st, _ in sr[:2]] == [str(b), str(b)])
    return ok, f"{len(sr)} runs, last {sr[-1][1][0]['T']} of {Path(sr[-1][0]).parent.name}; node-1 first run heights {heights[:2]}..{heights[-1:]}"


def li2(m):
    a, b = li_logs()
    sr = m.runs_by_stream([a / 'derod.log', b / 'derod.log'], primary=str(a))
    got = []
    for st, r in sr:
        p = m.profile(r)
        p['stream'] = st
        got.append((Path(st).name, p.get('data_dir'), 'startup_banner_missing' in [x[0] for x in m.rules(p)]))
    noargs = m.profile(start(T(3), args=False) + [{'L': 'INFO', 'T': T(3, 1), 'M': 'x', 'C': 'x'}])
    ok = (got == [('bin', '~/node2', True), ('bin', '~/node2', True), ('logs', '~/dero-data', False), ('logs', '~/dero-data', False)]
          and 'startup_banner_missing' in [x[0] for x in m.rules(noargs)])
    return ok, f'{got}; no-args run flagged {"startup_banner_missing" in [x[0] for x in m.rules(noargs)]}'


def tr1(m):
    a1 = 'dero1' + 'q' * 58                         # built at run time: no address-shaped literal in this file
    a2 = 'dero1' + 'p' * 58
    snap = {'facts': [f'tx {"aa" * 32} block_height=7 signer={a1} valid_block=NONE', f'tx {"bb" * 32} signer={a1}',
                      f'tx {"cc" * 32} signer={a2}', 'tx dd signer=NONE']}
    out = m.scrub_snapshot(snap, 'kat-salt-r35')
    sig = [f.split('signer=')[1].split()[0] for f in out['facts']]
    import privkit
    ok = (sig[0] == sig[1] and sig[0] != sig[2] and all(s.startswith('addr-') and len(s) == 13 for s in sig[:3]) and sig[3] == 'NONE'
          and not any(privkit.ADDR_RX.search(f) for f in out['facts']))
    return ok, f'{sig}'


def tr2(m):
    d = TMP / uuid.uuid4().hex[:6]
    d.mkdir()
    log = d / 'derod_console_x.log'
    log.write_text('x\n')
    jl = d / 'derod.log'
    recs = start('2026-11-10T01:00:00.000-0800') + start('2026-11-12T01:00:00.000-0800')
    jl.write_text(''.join(json.dumps(r) + '\n' for r in recs))
    rs = m.current_run_start([jl])
    import datetime
    want = datetime.datetime.fromisoformat('2026-11-12T01:00:00-08:00').timestamp()
    os.utime(log, (want - 3600, want - 3600))
    s_old = m.input_state(log, rs)
    os.utime(log, (want + 3600, want + 3600))
    s_new = m.input_state(log, rs)
    ok = rs == want and s_old == 'STALE-INPUT' and s_new == 'CURRENT' and m.input_state(log, None) == 'UNKNOWN'
    return ok, f'run start {rs}; older {s_old}; newer {s_new}'


def snap(method, cov, exists):
    return {'method': method, 'total': {'risk': len(exists), 'risk_covered': len(cov)},
            'packages': {'blockchain': {'risk': 35, 'risk_covered': 20}},   # R36 B385: the target is gated (>= 20)
            'facts': [f'coverage risk-function {f} covered={1 if f in cov else 0}' for f in sorted(exists)]}


def cv1(m):
    ex = {'a.go::F1', 'a.go::F2', 'a.go::F3'}
    s = [('s1', snap('A', {'a.go::F1', 'a.go::F2'}, ex)), ('s2', snap('B', {'a.go::F2'}, ex))]
    r_none = m.g16(s, None)
    r_carry = m.g16(s, {'carry': [{'function': 'a.go::F1', 'reason': 'moved to F1b (kat)'}]})
    r_noreason = m.g16(s, {'carry': [{'function': 'a.go::F1', 'reason': ' '}]})
    r_stale = m.g16(s, {'carry': [{'function': 'a.go::F1', 'reason': 'r'}, {'function': 'a.go::F3', 'reason': 'r'}]})
    s_same = s + [('s3', snap('B', set(), ex))]
    r_same = m.g16(s_same, {'carry': [{'function': 'a.go::F1', 'reason': 'r'}, {'function': 'a.go::F2', 'reason': 'r'}]})
    ok = (not r_none[0] and r_none[2]['unlisted'] == ['a.go::F1'] and r_carry[0] and not r_noreason[0] and not r_stale[0]
          and r_stale[2]['stale'] == ['a.go::F3'] and not r_same[0] and r_same[2]['lost_same'] == ['a.go::F2'] and 'target >= 20, gated' in r_carry[1])
    return ok, f'none {r_none[0]} carry {r_carry[0]} noreason {r_noreason[0]} stale {r_stale[0]} same {r_same[0]} · {r_carry[1][-90:]}'


def cv2(m):
    rg = (HARNESS / 'run_gates.py').read_text()
    fs = sorted(glob.glob(str(HARNESS / 'runtime/coverage_*.json')))
    snaps = [(Path(f).name, json.loads(Path(f).read_text())) for f in fs]
    ok16, det, info = m.g16(snaps, m.load_carry(ROOT))
    wired = '_CR.g16(' in rg and 'CI.g26_coverage(HERE.parent)' in rg and "'G26c the consensus observatory covers the round" in rg
    # R35 verifier: G26c has its own try, so a coverage error is a G26c FAIL row (not a 2nd G26 row / a missing gate)
    wired = wired and rg.count("'G26c the consensus observatory covers the round") == 2 and "f'coverage could not run: " in rg
    return ok16 and wired, f'G16 {ok16} wired {wired}: {det[-160:]}'


def pd1(m):
    rep = {'detectors': [{'id': 'D2', 'grade': 'ANOMALY', 'findings': [1, 2]}, {'id': 'D5', 'grade': 'NORMAL', 'findings': []},
                         {'id': 'D9', 'grade': 'pending'}]}
    dm = m.detector_map(rep)
    src = m.KAT_SOURCE
    ok = dm == {'D2': {'g': 'ANOMALY', 'n': 2}, 'D5': {'g': 'NORMAL', 'n': 0}, 'D9': {'g': 'pending', 'n': 0}} and \
        "'detectors': detector_map(rep)}) + '\\n')" in src
    return ok, f'{dm}'


KATS = {'ec': [('EC1', ec1), ('EC2', ec2), ('EC3', ec3), ('EC4', ec4)], 'li': [('LI1', li1), ('LI2', li2)],
        'tr': [('TR1', tr1), ('TR2', tr2)], 'cv': [('CV1', cv1), ('CV2', cv2)], 'pi': [('PD1', pd1)]}

MUTANTS = [
    ('ec', "        if key in seen:\n            continue", "        if False:\n            continue", 'every closed run re-censused each time'),
    ('ec', "    for i, run in enumerate(runs[:-1]):", "    for i, run in enumerate(runs[-1:-1]):", 'only the newest run censused (run_from_end=1)'),
    ('ec', "else ('partial-ending|' + str(run[-1].get('T')))", "else ('partial|' + str(run[0].get('T')))",
     'a head fragment keyed by its (rotating) first line'),
    ('ec', "        write_atomic(cpath, json.dumps(newcur, indent=1, ensure_ascii=False))", "        pass", 'the cursor is never written'),
    ('ec', "    return 5 if (rep['node_bug_kinds'] or rep.get('closed_node_bug_kinds')) else 0", "    return 5 if rep['node_bug_kinds'] else 0",
     'a closed run\'s node bug exits 0'),
    ('li', "    out.sort(key=lambda x: (x[0] == prim, sort_key(x[1][0])))", "    out.sort(key=lambda x: sort_key(x[1][0]))",
     'another daemon\'s later run becomes runs[-1]'),
    ('li', "        groups.setdefault(stream_of(p), []).append(p)", "        groups.setdefault('all', []).append(p)",
     'streams merged by time (node 1 run cut at node 2 start-up)'),
    ('li', "    if not p.get('arguments_seen') or not p.get('log_dir'):", "    if not p.get('arguments_seen'):", 'a start without --log-dir not flagged'),
    ('li', "            p['arguments_seen'] = True                       # R35 B343 (FX35-15)\n", "", 'every run flagged banner-missing'),
    ('tr', "    return pseud_addresses(privkit.pseudonymise_obj(snap, salt), salt)", "    return privkit.pseudonymise_obj(snap, salt)",
     'full signer addresses kept in the triage snapshot'),
    ('tr', "    return 'STALE-INPUT' if Path(log).stat().st_mtime < run_start else 'CURRENT'", "    return 'CURRENT'", 'no input-age gate'),
    ('tr', "                    last = t if last is None else max(last, t)", "                    last = t if last is None else min(last, t)",
     'the oldest start-up line taken as the current run'),
    ('cv', "    lost_change = sorted((ever_any & now_all) - now_cov - set(lost_same))", "    lost_change = []",
     'a method change resets the ratchet (pre-R35)'),
    ('cv', "    if stale:\n        problems.append(", "    if False:\n        problems.append(", 'stale carry-over entries accepted'),
    ('cv', "        if not fn or not str(e.get('reason') or '').strip():", "        if not fn:", 'a carry-over entry without a reason accepted'),
    ('cv', "    ok = bool(now_all) and not lost_same and not unlisted and not problems", "    ok = bool(now_all) and not lost_same",
     'unlisted losses pass G16'),
    ('pi', "            'detectors': detector_map(rep)}) + '\\n')", "            }) + '\\n')", 'the peer series keeps counts only'),
    ('pi', "    return {d['id']: {'g': d.get('grade'), 'n': len(d.get('findings') or [])} for d in rep.get('detectors') or [] if d.get('id')}",
     "    return {d['id']: {'g': d.get('grade')} for d in rep.get('detectors') or [] if d.get('id')}", 'finding counts dropped'),
]


def kats(key, m):
    out = []
    for n, f in KATS[key]:
        try:
            ok, d = f(m)
        except Exception as e:                                    # noqa: BLE001 — a raising KAT fails
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((n, bool(ok), d))
    return out


def main():
    res = []
    for key in KATS:
        res += kats(key, load(key))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        src = SRCS[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(key, load(key, src.replace(a, b))))
        except Exception as e:                                    # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35b observatory census/run/triage/ratchet KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
