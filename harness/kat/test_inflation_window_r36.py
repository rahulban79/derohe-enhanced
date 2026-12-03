#!/usr/bin/env python3
"""test_inflation_window_r36.py — KAT: the inflation-window forensics (rft §7 B400; harness/forensics/inflation_window_r36.py).

  I1  resolve_window: first height at or after `from`, last height before `to`, capped at the tip (incomplete window)
  I2  coverage names missing heights from max(h0, floor); floor_guard refuses a read below a node's prune floor
  I3  agreement: a hash, side-flag or reward difference between nodes is named; equal nodes give []
  I4  block_ids: an id mismatch, a height mismatch, an undecoded blob and a blob that does not re-serialize are named
  I5  rewards: header / Go / Python must all agree; the Python port reproduces the live header reward (30,750 at
      7,960,000) and the halving step
  I6  supply_points: Go / Python / auditor disagreements named; the port reproduces the auditor's recorded
      formula_supply at its checkpoint height (1,688,881,464,600 at 7,975,100) and not at the neighbours
  I7  emission series: a CRC-bad line is counted and dropped; a segment with alerts / inconsistency / unverified heights
      / issued != formula / unexplained payees is not clean; uncovered() names the holes of the window
  I8  flows: SC deposits vs plaintext burns, canonicality failures, misplaced, not byte-exact and id != txid are named
  I9  verdicts: all clean -> PROVEN-NO-INFLATION-IN-SCOPE; a reward / supply / alert failure -> PROVEN-INFLATION; a node
      disagreement or an uncovered height -> pending; hidden amounts always NOT-DECIDABLE; reports SPECULATION only when
      the public verdict is decided clean
  I10 check(): a stored verdict that does not follow from the stored checks FAILs
  I11 render: the block markers, every check row, a verdict cell that names its check (G22: a bare "yes" collided with
      another section's unit), no address-shaped text
  I12 collect refuses a stage inside the repository (before any RPC)
  I13 W9 attribution: our txs and everyone else's are split (count, fees, SC deposits, burns, types)
  I14 W6 sources 2-3: an emission-audit -archive text and the live GetEmissionAudit segments are clean only under the
      series rule (plus 0 unavailable / 0 errors, enabled, 0 gaps); a text without a run header covers nothing
  I15 collect: a tx body is read from txs_as_hex when as_hex is empty (R36 run 1: 872 'no body'), and a 'no body' row
      is fetched again on resume
  I16 ours_txids: txids named by a committed record or a private run state are ours; others are not
Offline: fixtures only (no RPC, no decoder). Planted defects in a copy of the tool are each caught.
  python3 -I harness/kat/test_inflation_window_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, copy, importlib.util, io, json, re, sys, tempfile, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/inflation_window_r36.py'


def load(text=None, tag='real'):
    path = SRC
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-infwin-'))
        path = d / 'inflation_window_r36.py'
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'infwin_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    m.__dict__['ROOT_OVERRIDE'] = ROOT
    spec.loader.exec_module(m)
    m.ROOT = ROOT
    return m


def series_line(o, good=True):
    j = json.dumps(o, separators=(',', ':'))
    crc = zlib.crc32(j.encode()) & 0xffffffff
    return f'{j} {crc if good else crc ^ 1:08x}'


def cp(fr, to, **kw):
    r = {'kind': 'checkpoint', 'seg_start': fr, 'segment_from': fr, 'segment_to': to, 'height': to, 'alerts': 0,
         'emission_consistent': True, 'unverified_heights': 0, 'issued_emission': 5, 'formula_emission': 5,
         'payees': 3, 'payees_explained': 3, 'formula_supply': 0}
    r.update(kw)
    return r


def clean_checks():
    return {'missing_n1': [], 'missing_n2': [], 'missing_n3': [], 'missing_blocks': [], 'agreement': [], 'ids_bad': [],
            'rewards_bad': [], 'supply_bad': [], 'capture_supply': {}, 'emission_segments': {'n1': [[1, 10, []]]},
            'emission_alerts': [], 'uncovered': [], 'series': {},
            'flows': {'txs': 2, 'by_type': {'NORMAL': 2}, 'fees': 1, 'burns': 0, 'sc_deposits': 0, 'registrations': 0,
                      'premine_key': 0, 'canon_fail_txs': [], 'undecoded': [], 'misplaced': [], 'invalid_elsewhere': 0,
                      'not_reserialized': [], 'id_mismatch': []},
            'baseline': {'txs': {'z_max': 0.1}}, 'daily': [], 'side_blocks': 0, 'versions': ['3.3']}


def kats(m):
    out = []
    ts = {h: 1000 + 10 * h for h in range(0, 101)}
    h0, h1 = m.resolve_window(ts.get, 100, 1095, 1505, 0)
    h0b, h1b = m.resolve_window(ts.get, 100, 1095, 5000, 0)
    out.append(('I1 window edges, capped at the tip', (h0, h1, h0b, h1b) == (10, 50, 10, 100), (h0, h1, h0b, h1b)))

    hd = {h: {} for h in (5, 6, 8)}
    miss = m.coverage(hd, 4, 9, floor=5)
    miss2 = m.coverage(hd, 6, 9, floor=3)          # a floor below the window start: the window start wins
    try:
        m.floor_guard('n3', m.FLOORS['n3'] - 1)
        refused = False
    except ValueError:
        refused = True
    ok_floor = True
    try:
        m.floor_guard('n3', m.FLOORS['n3'])
    except ValueError:
        ok_floor = False
    out.append(('I2 coverage from the floor; reads below a floor refused', miss == [7, 9] and miss2 == [7, 9] and refused and ok_floor,
                (miss, miss2, refused, ok_floor)))

    x = {'hash': 'aa', 'sideblock': False, 'orphan_status': False, 'reward': 30750}
    same = m.agreement({'n1': {1: x}, 'n2': {1: dict(x)}, 'n3': {}})
    dif = m.agreement({'n1': {1: x, 2: x}, 'n2': {1: dict(x, hash='bb'), 2: dict(x, reward=1)}})
    side = m.agreement({'n1': {1: x}, 'n2': {1: dict(x, sideblock=True)}})
    out.append(('I3 node agreement', same == [] and [(h, f) for h, f, _ in dif] == [(1, 'hash'), (2, 'reward')]
                and [(h, f) for h, f, _ in side] == [(1, 'sideblock')], (same, dif, side)))

    hdr = {h: {'hash': f'h{h}'} for h in range(1, 6)}
    blk = {1: {'ok': True, 'rs': True, 'id': 'h1', 'h': 1}, 2: {'ok': True, 'rs': True, 'id': 'zz', 'h': 2},
           3: {'ok': False}, 4: {'ok': True, 'rs': False, 'id': 'h4', 'h': 4}, 5: {'ok': True, 'rs': True, 'id': 'h5', 'h': 9}}
    out.append(('I4 block ids', m.block_ids(blk, hdr) == [2, 3, 4, 5], m.block_ids(blk, hdr)))

    pr, pc, meta = m.py_formula(ROOT)
    hr = {7960000: {'reward': 30750}, 7960001: {'reward': 30750}, 7960002: {'reward': 30751}, 7960003: {'reward': 30750},
          7960004: {'reward': 99}}
    bk = {7960000: {'rw': 30750}, 7960001: {'rw': 30749}, 7960002: {'rw': 30750}, 7960003: {'rw': 30750},
          7960004: {'rw': 99}}                     # header and Go agree on a wrong value: only the Python port sees it
    bad = [b[0] for b in m.rewards(hr, bk, pr)]
    rri = meta['RRI']
    halves = pr(rri - 1) == 2 * pr(2 * rri - 1) if pr(2 * rri - 1) else False
    out.append(('I5 reward: three readings; port = live header 30,750; halving', bad == [7960001, 7960002, 7960004] and pr(7960000) == 30750
                and halves, (bad, pr(7960000), halves)))

    sb = m.supply_points({7975100: pc(7975100), 7975101: pc(7975101) + 1, 7975102: pc(7975102)}, pc,
                         {7975102: pc(7975102) - 1})
    pin = pc(7975100) == 1688881464600 and pc(7975099) != 1688881464600 and pc(7975101) != 1688881464600
    out.append(('I6 supply: Go / Python / auditor; port = auditor at its checkpoint height', [b[0] for b in sb] == [7975101, 7975102]
                and pin, (sb, pin)))

    text = '\n'.join([series_line(cp(1, 50)), series_line(cp(1, 100)), series_line(cp(120, 200), good=False),
                      series_line(cp(120, 150)), series_line(cp(151, 160, alerts=1)), series_line(cp(161, 170, emission_consistent=False)),
                      series_line(cp(171, 175, unverified_heights=2)), series_line(cp(176, 180, issued_emission=6)),
                      series_line(cp(181, 185, payees_explained=2)), series_line(cp(186, 230)), 'garbage line'])
    recs, crc_bad = m.parse_series(text)
    segs = m.clean_segments(recs)
    reasons = {(a, b): why for a, b, why in segs}
    unc = m.uncovered(segs, 1, 240)
    ok7 = (crc_bad == 2 and reasons[(1, 100)] == [] and reasons[(120, 150)] == [] and all(reasons[k] for k in
           [(151, 160), (161, 170), (171, 175), (176, 180), (181, 185)]) and unc == [(101, 119), (151, 185), (231, 240)])
    out.append(('I7 series CRC, clean segments, uncovered', ok7, (crc_bad, unc)))

    blocks = {10: {'id': 'B10', 'txs': ['t1', 't2', 't3', 't4', 't5', 't6']}, 11: {'id': 'B11', 'txs': ['t7']}}
    txs = {'t1': {'ok': True, 'id': 't1', 'rs': True, 'ty': 'SC', 'burn': 7, 'fee': 2, 'valid_block': 'B10', 'cf': {}},
           't2': {'ok': True, 'id': 't2', 'rs': True, 'ty': 'BURN', 'burn': 5, 'fee': 1, 'valid_block': 'B10', 'cf': {'x': 1}},
           't3': {'ok': True, 'id': 't3', 'rs': True, 'ty': 'NORMAL', 'burn': 0, 'fee': 1, 'valid_block': 'B11', 'cf': {}},
           't4': {'ok': True, 'id': 't4', 'rs': False, 'ty': 'NORMAL', 'fee': 0, 'valid_block': 'B10'},
           't5': {'ok': True, 'id': 'tX', 'rs': True, 'ty': 'REGISTRATION', 'rk': True, 'gk': True, 'valid_block': 'B10'},
           't6': {'ok': False}, 't7': {'ok': True, 'id': 't7', 'rs': True, 'ty': 'NORMAL', 'valid_block': 'B11', 'invalid': 1},
           't8': {'ok': True, 'id': 't8', 'rs': True, 'ty': 'NORMAL'}}
    f = m.flows(txs, blocks)
    ok8 = (f['sc_deposits'] == 7 and f['burns'] == 5 and f['fees'] == 4 and f['canon_fail_txs'] == ['t2']
           and f['misplaced'] == ['t3', 't8'] and f['not_reserialized'] == ['t4'] and f['id_mismatch'] == ['t5']
           and f['undecoded'] == ['t6'] and f['registrations'] == 1 and f['premine_key'] == 1 and f['invalid_elsewhere'] == 1)
    out.append(('I8 flows', ok8, {k: f[k] for k in ('sc_deposits', 'burns', 'fees', 'canon_fail_txs', 'misplaced',
                                                     'not_reserialized', 'id_mismatch', 'undecoded')}))

    g = lambda c: m.verdicts(c)['public']['grade']
    c0 = clean_checks()
    cases = {'clean': (c0, 'PROVEN-NO-INFLATION-IN-SCOPE')}
    for k, v, want in (('rewards_bad', [[1, 2, 3, 3]], 'PROVEN-INFLATION'), ('supply_bad', [[1, 2, 2, None]], 'PROVEN-INFLATION'),
                       ('emission_alerts', [['n1', 1, 2, ['alerts 1']]], 'PROVEN-INFLATION'),
                       ('agreement', [[1, 'hash', {}]], 'pending'), ('uncovered', [[3, 4]], 'pending'),
                       ('missing_n2', [5], 'pending'), ('ids_bad', [2], 'pending')):
        c = copy.deepcopy(c0)
        c[k] = v
        cases[k] = (c, want)
    c = copy.deepcopy(c0)
    c['flows']['id_mismatch'] = ['t']
    cases['id_mismatch'] = (c, 'pending')
    got = {k: g(c) for k, (c, _) in cases.items()}
    v0 = m.verdicts(c0)
    vr = m.verdicts(cases['rewards_bad'][0])
    ok9 = (all(got[k] == w for k, (_, w) in cases.items()) and v0['hidden']['grade'] == 'NOT-DECIDABLE-FROM-PUBLIC-DATA'
           and vr['hidden']['grade'] == 'NOT-DECIDABLE-FROM-PUBLIC-DATA' and v0['reports']['grade'] == 'SPECULATION'
           and m.verdicts(cases['agreement'][0])['reports']['grade'] == 'pending')
    out.append(('I9 verdict grades', ok9, got))

    rec = {'checks': c0, 'verdicts': m.verdicts(c0)}
    tam = copy.deepcopy(rec)
    tam['verdicts']['public']['grade'] = 'PROVEN-INFLATION'
    tam2 = copy.deepcopy(rec)
    tam2['checks']['rewards_bad'] = [[1, 2, 3, 3]]
    out.append(('I10 check re-judges', m.check(rec) == [] and m.check(tam) != [] and m.check(tam2) != [], (m.check(tam), m.check(tam2))))

    r = {'window': {'from_utc': '2026-11-27', 'to_utc': '2026-12-01', 'h0': 1, 'h1': 10, 'captured': 'x'}, 'checks': c0,
         'verdicts': m.verdicts(c0), 'counts': {'blocks_decoded': 10}}
    html = m.render(r)
    ok11 = (html.startswith('<!--infwin:begin-->') and html.endswith('<!--infwin:end-->') and all(f'W{i}' in html for i in range(1, 8))
            and 'PROVEN-NO-INFLATION-IN-SCOPE' in html and '<td>W1 holds</td>' in html and '<td>yes</td>' not in html
            and not re.search(r'dero1[a-z0-9]{20,}|/Users/|127\.0\.0\.1', html))
    out.append(('I11 render', ok11, len(html)))

    d = Path(tempfile.mkdtemp(prefix='kat-infwin-w-'))
    (d / 'w.json').write_text(json.dumps({'h0': 1, 'h1': 2}))
    calls = []
    m.rpc = lambda *a, **k: calls.append(a) or {}
    inside = ROOT / 'harness/runtime' / f'kat_infwin_stage_{d.name}'     # unique; removed whatever happened
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m.main(['collect', '--window', str(d / 'w.json'), '--stage', str(inside)])
        made = inside.exists()
    except Exception as e:
        rc, made = f'raised {type(e).__name__}', inside.exists()
    finally:
        import shutil
        shutil.rmtree(inside, ignore_errors=True)
    out.append(('I12 a stage inside the repository is refused before any RPC', rc == 2 and not calls and not made, (rc, calls, made)))
    blocks = {1: {'id': 'B1', 'txs': ['a', 'b', 'c']}}
    tx3 = {'a': {'ok': True, 'id': 'a', 'rs': True, 'ty': 'SC', 'burn': 9, 'fee': 2, 'valid_block': 'B1'},
           'b': {'ok': True, 'id': 'b', 'rs': True, 'ty': 'NORMAL', 'burn': 0, 'fee': 3, 'valid_block': 'B1'},
           'c': {'ok': True, 'id': 'c', 'rs': True, 'ty': 'BURN', 'burn': 4, 'fee': 1, 'valid_block': 'B1'}}
    f3 = m.flows(tx3, blocks, ours={'a'})
    ok13 = (f3['ours'] == {'txs': 1, 'fees': 2, 'sc_deposits': 9, 'burns': 0} and f3['other']['txs'] == 2 and f3['other']['fees'] == 4
            and f3['other']['burns'] == 4 and f3['other']['sc_deposits'] == 0 and f3['other']['by_type'] == {'NORMAL': 1, 'BURN': 1})
    out.append(('I13 attribution split', ok13, (f3['ours'], f3['other'])))

    seg = ('segment 0 topo 10..20 heights 10..20: verified 11 unverified {u} observed 1 formula 1 issued 1 fees 0 burns 0 '
           'sc_deposits 0 sc_payouts 0 payees {p} payees_verified 1 payees_explained 3 consistent {c} issued_matches_formula {i}')
    head = 'archive topo 10..20 (heights 10..20 requested): audited 11 unavailable {n} errors {e} verdicts map[ok:11]'
    A = lambda n=0, e=0, u=0, p=3, c='true', i='true': m.archive_segments(head.format(n=n, e=e) + '\n' + seg.format(u=u, p=p, c=c, i=i))
    arch = {'clean': A(), 'unavail': A(n=1), 'err': A(e=2), 'unver': A(u=1), 'payees': A(p=4), 'incons': A(c='false'), 'issued': A(i='false')}
    good_live = {'enabled': True, 'alerts': 0, 'emission_consistent': True, 'unverified_heights': 0, 'issued_matches_formula': True,
                 'payees': 5, 'payees_explained': 5, 'gaps': 0, 'segment_from': 3, 'segment_to': 9}
    lv = {k: m.live_segments({'n1': {'emission': dict(good_live, **d)}})[0][2] for k, d in
          (('clean', {}), ('gaps', {'gaps': 1}), ('off', {'enabled': False}), ('alerts', {'alerts': 1}), ('payees', {'payees_explained': 4}))}
    ok14 = (arch['clean'] == [(10, 20, [])] and all(v[0][2] for k, v in arch.items() if k != 'clean')
            and m.archive_segments(seg.format(u=0, p=3, c='true', i='true')) == [] and lv['clean'] == []
            and all(lv[k] for k in lv if k != 'clean') and m.live_segments({'n3': {}}) == [])
    out.append(('I14 archive / live segments', ok14, ({k: v[0][2] if v else v for k, v in arch.items()}, lv)))

    st = Path(tempfile.mkdtemp(prefix='kat-infwin-c-'))
    (st / 'txs.jsonl').write_text(json.dumps({'k': 'tt1', 'ok': False, 'e': 'no body'}) + '\n')
    (st / 'blocks.jsonl').write_text(json.dumps({'k': 5, 'id': 'B5', 'txs': ['tt1']}) + '\n')
    seen = []

    def fake_rpc(port, method, params=None, timeout=60):
        seen.append(method)
        if method == 'DERO.GetTransaction':
            return {'txs': [{'as_hex': '', 'block_height': 5, 'valid_block': 'B5'}], 'txs_as_hex': ['abcd']}
        raise AssertionError(method)

    class FakeDec:
        def ask(self, req):
            return {'ok': True, 'id': 'tt1', 'ty': 'NORMAL', 'rs': True} if req.get('x') == 'abcd' else {'ok': False, 'e': 'bad'}
    m.rpc, m.FLOORS = fake_rpc, dict(m.FLOORS, n1=0)
    m.PAUSE_S = 0
    m.collect_blocks(st, 5, 5, FakeDec())
    rows = m._jl_read(st / 'txs.jsonl')
    ok15 = seen == ['DERO.GetTransaction'] and rows['tt1'].get('ok') is True and rows['tt1'].get('sha') is not None
    out.append(('I15 tx body from txs_as_hex; no-body rows refetched', ok15, (seen, rows.get('tt1'))))

    rd = Path(tempfile.mkdtemp(prefix='kat-infwin-o-'))
    (rd / 'harness/runtime').mkdir(parents=True)
    (rd / 'harness/runtime/gt_cycle_mainnet_x.json').write_text(json.dumps({'tx': 'a' * 64}))
    (rd / 'priv/r36-mainnet-x').mkdir(parents=True)
    (rd / 'priv/r36-mainnet-x/state.json').write_text(json.dumps({'txs': ['b' * 64]}))
    (rd / 'priv/r36-testnet-x').mkdir(parents=True)
    (rd / 'priv/r36-testnet-x/state.json').write_text(json.dumps({'txs': ['c' * 64]}))
    hit, nf = m.ours_txids(['a' * 64, 'b' * 64, 'c' * 64, 'd' * 64], rd, rd / 'priv')
    out.append(('I16 ours_txids: committed + private mainnet records only', hit == {'a' * 64, 'b' * 64} and nf == 2, (sorted(x[:4] for x in hit), nf)))
    return out


MUTANTS = [
    ('''{a.split()[0]} {"holds" if ok else "FAILS"}''', '''{"yes" if ok else "NO"}''', 'I11: a bare yes / NO verdict cell (G22 collision)'),
    ("    h1 = min(tip, first_at(t_to, h0, tip + 1) - 1) if ts_of(tip) >= t_to else tip\n",
     "    h1 = min(tip, first_at(t_to, h0, tip + 1)) if ts_of(tip) >= t_to else tip\n", 'I1: the window end includes the block at `to`'),
    ("    lo = max(h0, floor or h0)\n", "    lo = floor or h0\n", 'I2: coverage starts at the floor, before the window'),
    ("    if lo < FLOORS[node]:\n", "    if lo < FLOORS[node] - 1:\n", 'I2: one height below the floor allowed'),
    ("        for f in ('hash', 'sideblock', 'orphan_status', 'reward'):", "        for f in ('hash', 'orphan_status', 'reward'):", 'I3: side flags not compared'),
    ("        if not b.get('ok') or not b.get('rs') or h not in hdrs", "        if not b.get('ok') or h not in hdrs", 'I4: a non-byte-exact blob passes'),
    ("or b.get('id') != hdrs[h]['hash'] or b.get('h') != h:", "or b.get('id') != hdrs[h]['hash']:", 'I4: a height mismatch passes'),
    ("        if not (x.get('reward') == go == py_reward(h)):", "        if not (x.get('reward') == go):", 'I5: the Python port not consulted'),
    ("        if g != p or (a is not None and a != p):", "        if g != p:", 'I6: the auditor reading not consulted'),
    ("            if int(crc, 16) != zlib.crc32(j.encode()) & 0xffffffff:", "            if False:", 'I7: CRC not checked'),
    ("        if r.get('unverified_heights'):", "        if False:", 'I7: unverified heights count as clean'),
    ("        if 'payees' in r and r.get('payees') != r.get('payees_explained'):", "        if False:", 'I7: unexplained payees count as clean'),
    ("    iv = sorted((max(a, h0), min(b, h1)) for a, b, why in segs if not why and b >= h0 and a <= h1)",
     "    iv = sorted((max(a, h0), min(b, h1)) for a, b, why in segs if b >= h0 and a <= h1)", 'I7: unclean segments cover'),
    ("        if ty == 'SC':", "        if ty == 'SC_TX':", 'I8: SC deposits booked as burns'),
    ("        if sum((x.get('cf') or {}).values()):", "        if False:", 'I8: canonicality failures ignored'),
    ("        if x.get('id') != tid:", "        if False:", 'I8: id != txid ignored'),
    ("    if c['rewards_bad'] or c['supply_bad'] or c['emission_alerts']:", "    if c['rewards_bad'] or c['supply_bad']:", 'I9: an auditor alert is not inflation'),
    ("    covered = not (c['missing_n1'] or c['missing_n2'] or c['uncovered'])", "    covered = not (c['missing_n1'] or c['missing_n2'])", 'I9: uncovered heights pass'),
    ("                       or c['flows']['id_mismatch'] or c['flows']['misplaced'] or c['flows']['undecoded'])",
     "                       )", 'I9: tx-level chain faults pass'),
    ("    claim = {'grade': 'SPECULATION' if not public_fail else 'pending',", "    claim = {'grade': 'SPECULATION',", 'I9: reports graded before the chain is settled'),
    ("    return [] if want == rec['verdicts'] else", "    return [] if True else", 'I10: check never fails'),
    ("        if ROOT in stage.resolve().parents:\n            print('refused: the stage must lie outside the repository')\n            return 2\n        stage.mkdir",
     "        if False:\n            print('refused: the stage must lie outside the repository')\n            return 2\n        stage.mkdir", 'I12: a stage inside the repository accepted'),
    ("        side = t['ours'] if tid in ours else t['other']", "        side = t['other']", 'I13: our txs booked as everyone else\'s'),
    ("        side['sc_deposits' if ty == 'SC' else 'burns'] += x.get('burn', 0) or 0", "        side['burns'] += x.get('burn', 0) or 0", 'I13: SC deposits booked as burns in the split'),
    ("    run_why = ([f'unavailable {hd.group(2)}'] if int(hd.group(2)) else [])", "    run_why = ([]", 'I14: unavailable heights count as audited'),
    ("        if m.group(5) != m.group(6):", "        if False:", 'I14: archive payees unexplained pass'),
    ("        if e.get('gaps'):", "        if False:", 'I14: a live segment with gaps is clean'),
    ("    if not hd:\n        return []", "    if not hd:\n        hd = re.match('', '')", 'I14: a text without a run header covers'),
    ("    have_t = {k: v for k, v in _jl_read(pt).items() if v.get('e') != 'no body'}", "    have_t = _jl_read(pt)", 'I15: no-body rows never refetched'),
    ("                    hx = info.get('as_hex') or (hexes[j] if j < len(hexes) else '')", "                    hx = info.get('as_hex')", 'I15: txs_as_hex ignored'),
    ("        files += [Path(f) for f in glob.glob(str(Path(private) / '*mainnet*' / '**' / '*.json*'), recursive=True)]",
     "        files += [Path(f) for f in glob.glob(str(Path(private) / '*' / '**' / '*.json*'), recursive=True)]", 'I16: testnet runs counted as ours'),
]


def main():
    src = SRC.read_text()
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
    caught = 0
    for j, (a, b, why) in enumerate(MUTANTS):
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                r = kats(load(src.replace(a, b), tag=f'm{j}'))
            hit = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a mutant that crashes the KAT is caught
            hit = True
            print(f'  (raised {type(e).__name__})')
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 inflation-window KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
