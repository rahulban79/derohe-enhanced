#!/usr/bin/env python3
"""test_emission_coverage_r35w.py — KAT: emission coverage is computed from recorded segments only (R35 B338,
GT-B156, R35-P2; findings FX35-01, FX35-03, FX35-04; harness/forensics/emission_coverage.py).
Offline: every segment source (archive -json summary, checkpoint series, disclosure_live text) and every GT epoch record
is a synthetic file in a temp dir; no RPC, no store.

  E1 judge: a clean archive segment is clean; alerts, an inconsistent emission, gap heights, payees != explained and
     unknown payees each make it dirty
  E2 series: a torn/corrupt line is dropped (crc32), the newest checkpoint per seg_start wins, gap heights are derived
     from the audited count, a pre-v2 record has unknown payees (dirty)
  E3 join: overlapping and ADJACENT clean segments merge; a dirty segment never counts as covered
  E4 uncovered: holes at the start, the middle and the end of [floor, tip]
  E5 epochs: start/end and call/proof heights bound a record; a record with only call heights is bounded by them; a
     record with no height is bound by [floor, tip]; a non-mainnet record is ignored; the rule fails on a straddling epoch
  E6 disclosure_live text parses into a live segment
  E7 main + --check: the written file PASSes; a hand-edited `covered` FAILs; a new uncovered epoch FAILs; --require-full
     FAILs while a hole remains
  E8 a source name carrying a 64-hex id is refused (nothing written)
  E9 per-checkpoint buckets are deltas of the cumulative series
  E10 a segment below the floor is clipped to the floor
  E12 the shared privkit recogniser refuses a routable IP, an integrated address, any home path (verifier fix)
  E11 --bound: a no-height record takes its stated bound (written, re-applied by --check); a reversed bound is refused;
      a record with heights ignores it
Planted defects: each judge rule dropped, dirty segments joined, adjacency not merged, the tail hole lost, the crc
  check dropped, series gaps forced 0, the no-height bound collapsed, the network filter dropped, call heights ignored,
  --check trusting the file's `covered` / epochs, --require-full ignored, the leak check dropped, floor clip dropped.
  python3 -I harness/kat/test_emission_coverage_r35w.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, shutil, sys, tempfile, uuid, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/emission_coverage.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_emcov_'))
FLOOR, TIP = 1000, 1999


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kemc_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def aseg(lo, hi, **kw):
    s = {'from': lo, 'to': hi, 'blocks': hi - lo + 1, 'verified_heights': hi - lo + 1, 'unverified_heights': 0,
         'alerts': 0, 'emission_consistent': True, 'gap_heights': 0, 'payees': 6 * (hi - lo + 1),
         'payees_verified': 6 * (hi - lo + 1), 'payees_explained': 6 * (hi - lo + 1), 'issued_matches_formula': True}
    s.update(kw)
    return s


def sline(**r):
    body = json.dumps(r, separators=(',', ':'))
    return f'{body} {zlib.crc32(body.encode()) & 0xffffffff:08x}'


def cp(lo, hi, start, v=2, **kw):
    r = {'kind': 'checkpoint', 'seg_start': start, 'segment_from': lo, 'segment_to': hi, 'verified_heights': hi - lo + 1,
         'unverified_heights': 0, 'alerts': 0, 'emission_consistent': True, 'observed_emission': 10, 'issued_emission': 10,
         'fees': 0, 'burns': 0, 'sc_deposits': 0, 'sc_payouts': 0}
    if v:
        r.update(v=v, payees=5, payees_verified=5, payees_explained=5)
    r.update(kw)
    return r


def runtime(records):
    d = TMP / uuid.uuid4().hex[:6]
    d.mkdir()
    for name, doc in records.items():
        (d / name).write_text(json.dumps(doc))
    return d


EPOCHS = {'gt_pool_mainnet_A.json': {'network': 'mainnet', 'epoch': 1, 'start_height': 1100, 'end_height': 1200,
                                     'calls': [{'bh': 1150}], 'proofs': [{'h': 1190}]},
          'gt_cycle_mainnet_B.json': {'network': 'mainnet', 'calls': [{'bh': 1300}, {'bh': 1350}]},
          'gt_cycle_mainnet_C.json': {'network': 'mainnet', 'calls': [{'entry': 'SetParams'}]},
          'gt_pool_mainnet_S.json': {'network': 'simulator', 'start_height': 5, 'end_height': 9}}


def kats(m):
    out = []
    c = m.from_archive({'segments': [aseg(1, 9)]}, 'a')[0]
    dirty = [m.from_archive({'segments': [aseg(1, 9, **kw)]}, 'a')[0]['clean'] for kw in
             ({'alerts': 1}, {'emission_consistent': False}, {'gap_heights': 2}, {'payees_explained': 1})]
    nopay = aseg(1, 9)
    del nopay['payees']
    dirty.append(m.from_archive({'segments': [nopay]}, 'a')[0]['clean'])
    out.append(('E1', c['clean'] and dirty == [False] * 5, (c['clean'], dirty)))

    good = [cp(10, 19, 7), cp(10, 29, 7), cp(40, 49, 8, verified_heights=8), cp(60, 69, 9, v=0)]
    text = '\n'.join(sline(**r) for r in good) + '\n' + sline(**cp(10, 99, 7))[:-1] + '0\n{"torn'
    recs, bad = m.parse_series(text)
    ss = m.from_series(recs, 's')
    e2 = ([(s['from'], s['to'], s['gaps'], s['clean']) for s in ss], bad)
    out.append(('E2', e2 == ([(10, 29, 0, True), (40, 49, 2, False), (60, 69, 0, False)], 2), e2))

    segs = m.from_archive({'segments': [aseg(100, 199), aseg(200, 299), aseg(250, 320), aseg(400, 499, alerts=1)]}, 'a')
    j = m.join(segs)
    out.append(('E3', j == [[100, 320]], j))

    u = m.uncovered([[1100, 1199], [1300, 1400]], FLOOR, TIP)
    out.append(('E4', u == [[1000, 1099], [1200, 1299], [1401, 1999]], u))

    rt = runtime(EPOCHS)
    eps = {e['record']: (e['from'], e['to'], e['heights_recorded']) for e in m.epochs(rt, FLOOR, TIP)}
    want = {'gt_pool_mainnet_A.json': (1100, 1200, True), 'gt_cycle_mainnet_B.json': (1300, 1350, True),
            'gt_cycle_mainnet_C.json': (FLOOR, TIP, False)}
    full = [[FLOOR, TIP]]
    ok_full = m.rule(m.epochs(rt, FLOOR, TIP), full, [])[0]
    holed = m.rule(m.epochs(rt, FLOOR, TIP), [[FLOOR, 1320], [1322, TIP]], [[1321, 1321]])
    hole_c = m.rule(m.epochs(rt, FLOOR, TIP), [[FLOOR, 1500], [1502, TIP]], [[1501, 1501]])
    e5 = (eps, ok_full, holed[0], hole_c[0], len(holed[1]), len(hole_c[1]))
    out.append(('E5', eps == want and ok_full and not holed[0] and not hole_c[0] and len(holed[1]) == 2
                and len(hole_c[1]) == 1, e5))

    dl = ('x\nintegrity.emission.audited 233\nintegrity.emission.alerts 0\nintegrity.emission.segment_from 1500\n'
          'integrity.emission.segment_to 1732\nintegrity.emission.emission_consistent True\n'
          'integrity.emission.issued_matches_formula True\nintegrity.emission.payees 9\n'
          'integrity.emission.payees_explained 9\nintegrity.emission.gaps 0\n')
    d = m.from_disclosure(dl, 'live')
    out.append(('E6', d and (d['from'], d['to'], d['kind'], d['clean']) == (1500, 1732, 'live', True), d))

    # E7: end to end through main() and --check
    w = TMP / uuid.uuid4().hex[:6]
    w.mkdir()
    rt = runtime(EPOCHS)
    (w / 'a.json').write_text(json.dumps({'segments': [aseg(FLOOR, 1499), aseg(1500, TIP)]}))
    o = w / 'cov.json'
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc = m.main(['--archive-json', str(w / 'a.json'), '--disclosure', str(w / 'none*'), '--runtime', str(rt),
                     '--floor', str(FLOOR), '--tip', str(TIP), '--out', str(o)])
        doc = json.loads(o.read_text()) if o.exists() else {}
        chk = m.check(o, rt)[0]
        chkf = m.check(o, rt, True)[0]
        t = dict(doc)
        t['covered'] = [[FLOOR, TIP + 5]]
        (w / 't.json').write_text(json.dumps(t))
        tamper = m.check(w / 't.json', rt)[0]
        t = dict(doc)
        t['segments'] = m.from_archive({'segments': [aseg(FLOOR, 1499), aseg(1500, 1599)]}, 'a')
        t['covered'] = [[FLOOR, 1599]]
        (w / 'h.json').write_text(json.dumps(t))
        nohc = runtime({k: v for k, v in EPOCHS.items() if k != 'gt_cycle_mainnet_C.json'})
        holes_c = m.check(w / 'h.json', rt)[0]          # C has no heights: bound [floor, tip], the hole fails it
        holes_ok = m.check(w / 'h.json', nohc)[0]
        holes_full = m.check(w / 'h.json', nohc, True)[0]
        (nohc / 'gt_pool_mainnet_N.json').write_text(json.dumps({'network': 'mainnet', 'start_height': 1700, 'end_height': 1710}))
        newep = m.check(w / 'h.json', nohc)[0]
    e7 = (rc, doc.get('uncovered'), doc.get('epochs_inside'), chk, chkf, tamper, holes_c, holes_ok, holes_full, newep)
    out.append(('E7', e7 == (0, [], 3, True, True, False, False, True, False, False), e7))

    w8 = TMP / uuid.uuid4().hex[:6]
    w8.mkdir()
    bad = w8 / ('ab' * 32 + '.json')
    bad.write_text(json.dumps({'segments': [aseg(FLOOR, TIP)]}))
    o8 = w8 / 'cov.json'
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc8 = m.main(['--archive-json', str(bad), '--disclosure', str(w8 / 'none*'), '--runtime', str(runtime({})),
                      '--floor', str(FLOOR), '--tip', str(TIP), '--out', str(o8)])
    out.append(('E8', rc8 == 1 and not o8.exists(), (rc8, o8.exists())))

    # E12 (verifier fix): the shared privkit recogniser: a routable IP, an integrated address and another user's home
    # path are refused; a documentation-range IP and a repo-relative path are not
    l12 = (m.leaks('src 203.0.113.7 x'), m.leaks('peer 8.8.4.4:11011'), m.leaks('x deroi1' + 'q' * 30),
           m.leaks('/Users/' + 'someone/x.json'), m.leaks('harness/runtime/a.json'))
    out.append(('E12', l12 == ([], ['IP address'], ['DERO address'], ['home path'], []), l12))

    recs = [cp(10, 19, 7, payees=50, payees_explained=50), cp(10, 29, 7, payees=120, payees_explained=120, alerts=0)]
    bk = m.buckets(recs, 's')
    e9 = [(b['from'], b['to'], b['verified_heights'], b['payees']) for b in bk]
    out.append(('E9', e9 == [(10, 19, 10, 50), (20, 29, 10, 70)], e9))

    d10 = m.build(m.from_archive({'segments': [aseg(900, TIP)]}, 'a'), [], runtime({}), FLOOR, TIP, [])
    e10 = (d10['covered'], d10['covered_heights'], d10['segments'][0].get('clipped_from'))
    out.append(('E10', e10 == ([[FLOOR, TIP]], TIP - FLOOR + 1, 900), e10))

    rt11 = runtime(EPOCHS)
    b = m.parse_bounds(['gt_cycle_mainnet_C.json=1500:1600:block timestamps', 'gt_pool_mainnet_A.json=1900:1950'])
    e11 = {e['record']: (e['from'], e['to'], e.get('bound_by')) for e in m.epochs(rt11, FLOOR, TIP, b)}
    d11 = m.build(m.from_archive({'segments': [aseg(1001, TIP)]}, 'a'), [], rt11, FLOOR, TIP, [], bounds=b)
    w11 = TMP / uuid.uuid4().hex[:6]
    w11.mkdir()
    (w11 / 'c.json').write_text(json.dumps(d11))
    chk11 = m.check(w11 / 'c.json', rt11)[0]
    try:
        m.parse_bounds(['x=5:4'])
        badb = False
    except ValueError:
        badb = True
    r11 = (e11['gt_cycle_mainnet_C.json'], e11['gt_pool_mainnet_A.json'], d11['rule']['ok'], d11['uncovered'], chk11, badb)
    out.append(('E11', r11 == ((1500, 1600, 'block timestamps'), (1100, 1200, None), True, [[1000, 1000]], True, True), r11))
    return out


MUTANTS = [
    ("    if seg.get('alerts') != 0:\n", "    if False:\n", 'judge: alerts rule dropped'),
    ("    if seg.get('consistent') is not True:\n", "    if False:\n", 'judge: consistency rule dropped'),
    ("    if seg.get('gaps') != 0:\n", "    if False:\n", 'judge: gap rule dropped'),
    ("    elif seg.get('payees') != seg.get('payees_explained'):\n", "    elif False:\n", 'judge: payees == explained dropped'),
    ("    if not seg.get('payees_known'):\n", "    if False:\n", 'judge: unknown payees accepted'),
    ("for s in segs if s.get('clean') and s['to'] >= s['from'])", "for s in segs if s['to'] >= s['from'])",
     'join: dirty segments counted as covered'),
    ("        if out and lo <= out[-1][1] + 1:\n", "        if out and lo <= out[-1][1]:\n", 'join: adjacent segments not merged'),
    ("    if cur <= hi:\n        out.append([cur, hi])\n", "", 'uncovered: the tail hole lost'),
    ("            if f'{zlib.crc32(body.encode()) & 0xffffffff:08x}' != crc.strip():\n", "            if False:\n",
     'series: crc check dropped'),
    ("'gaps': (hi - lo + 1) - audited,", "'gaps': 0,", 'series: gap heights forced 0'),
    ("'from': r[0] if r else floor, 'to': r[1] if r else tip", "'from': r[0] if r else tip, 'to': r[1] if r else tip",
     'epochs: the no-height bound collapsed to the tip'),
    ("            if d.get('network') != 'mainnet':\n                continue\n", "", 'epochs: network filter dropped'),
    ("(('calls', 'bh'), ('proofs', 'h'), ('setup_calls', 'bh'))", "(('proofs', 'h'),)", 'epochs: call heights ignored'),
    ("    if cov != d.get('covered'):\n", "    if False:\n", "check: trusts the file's covered"),
    ("    eps = epochs(runtime, floor, tip, {k: tuple(v) for k, v in (d.get('bounds') or {}).items()})\n    ok, p2 = rule(",
     "    eps = d.get('epochs') or []\n    ok, p2 = rule(",
     "check: trusts the file's epochs (no re-scan)"),
    ("    if require_full and unc:\n", "    if False and unc:\n", 'rule: --require-full ignored'),
    ("    if HEX_RX.search(text):\n", "    if False:\n", 'leaks: hex id check dropped'),
    ("    if privkit.page_ip_leaks(text):\n", "    if False:\n", 'leaks: IP check dropped'),
    ("    if ADDR_RX.search(text):\n", "    if False:\n", 'leaks: address check dropped'),
    ("    if privkit.HOME_RX.search(text) or (", "    if (", 'leaks: other-user home path not seen'),
    ("            s['from'] = floor\n", "", 'build: floor clip dropped'),
    ("            if not r and p.name in bounds:\n", "            if False:\n", 'epochs: --bound ignored'),
    ("            if not r and p.name in bounds:\n", "            if p.name in bounds:\n", 'epochs: --bound overrides recorded heights'),
    ("    eps = epochs(runtime, floor, tip, {k: tuple(v) for k, v in (d.get('bounds') or {}).items()})\n",
     "    eps = epochs(runtime, floor, tip)\n", 'check: the recorded bounds not re-applied'),
    ("        if not name or hi < lo:\n", "        if not name:\n", 'parse_bounds: a reversed bound accepted'),
]


def main():
    try:
        res = kats(load())
        for k, ok, d in res:
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
        src = SRC.read_text()
        caught = 0
        for a, b, why in MUTANTS:
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
                continue
            try:
                dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
            except Exception as e:
                dead = True
                print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
        good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
        print(f'r35 emission coverage KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
        return 0 if good else 1
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
