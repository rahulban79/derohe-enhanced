#!/usr/bin/env python3
"""test_gt_pool_r34g_a2.py — R34g closure round 3 fix 2 (contracts/pool): KATs for the independent audit findings
R34g-A2-F1..F4 on the pool tooling (gt_pool_v4.bas and every deployed contract unchanged). They are the auditor PoCs
Z1..Z4 (r34g_audit_pool_r2_poc.py, not committed) turned into regressions. In-memory / temp-dir only; nothing is sent,
no RPC.
  Z1 (F2) pool_ids.label_text / gt_pool_cycle.labeled_record change no JSON number: a 16-digit lkb, the 16 fraction
     digits of a float stay; a 16-hex tag in a string value and in a dict key is still labeled; problems() does not call
     a 16-digit number a tag but still flags a 16-hex string; the two share_transfer values the R34g-P3-F4 relabel cut
     are restored and every committed labeled pool record re-labels to itself
  Z2 (F3) pool_v4.l8_pending with a tag scan (mined a list) lists only the scanned heights: a stranger's b<h> or a
     walked tip<h+1> whose blocks hold no miniblock of ours is not pending (pre-fix [40047]); a scanned height of ours
     still is; mined None (no scan) keeps the conservative anchored / tipped fallback; gt_pool_close.precheck_unlock
     without a scan keeps that fallback
  Z3 (F4) pool_v4.integration fails an S record below 25,000 (Initialize line 15) and accepts 25,000; S_MIN equals
     gt_pool_cycle.S_MIN and the contract's bound
  Z4 (F1) pool_v4 --check and gt_gate G38 pool_v4 pick records by the timestamp in the name: a failing mainnet exercise
     next to a newer-named sim record FAILs (rc 3); an older failing mainnet record next to a newer passing one still
     FAILs (every mainnet record is checked); the newest sim record by timestamp is the one checked; a plan record is
     never an exercise; the committed harness/runtime selection is the newest pre-flight and the newest sim exercise
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34g_a2.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, importlib.util, io, json, os, re, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'close': 'playbooks/gt_pool_close.py', 'pv4': 'harness/gametheory/pool_v4.py',
         'ids': 'harness/gametheory/pool_ids.py', 'gate': 'harness/gametheory/gt_gate.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json', 'harness/runtime/gt_pool_lockex_sim_20261121T000345.json',
              'harness/runtime/gt_pool_v4_sim_preflight_20261120.json', 'harness/runtime/gt_pool_v4_S_20261120.json',
              'harness/runtime/gt_pool_lockex_plan_mainnet_20261120T114008.json',
              'harness/runtime/gt_pool_sim_20261120T174913.json', 'harness/runtime/gt_pool_sim_20261120T192959.json']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34ga2_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
TAG = 'aa11bb22cc33dd44'


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external', 'gt_gate'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34ga2_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def z1(root):
    PI, P = mod(root, 'ids'), mod(root, 'pool')
    lkb = 7812500000 * 128000            # 1,000,000,000,000,000: 16 digits (PoC Z1)
    rec = {'audit': {'v4': {'stk': 7812500000, 'lkb': lkb, 'lkb_lower_bound': lkb, 'history': 'storage'},
                     'boost_transfer': {'max_weight_over_credits': 4 / 3, 'share_transfer': 0.1715728752538099}},
           'tags': {'m1': TAG}, 'W': {TAG: 4000}, 'note': f'tag {TAG} mined'}
    try:
        out, refused = P.labeled_record(rec), None
    except RuntimeError as ex:           # a refused valid record is a defect (the tooling's write path is denied)
        out, refused = {'audit': None, 'tags': None, 'W': None, 'note': None}, str(ex)[:200]
    det = {'refused': refused, 'out_audit': out['audit'], 'tags': out['tags'], 'W': out['W'], 'note': out['note'],
           'problems_num': PI.problems({'lkb': lkb}), 'problems_str': PI.problems({'x': TAG}),
           'problems_strnum': PI.problems({'x': str(lkb)})}
    # the committed records the R34g-P3-F4 relabel cut (git diff c797eb09 8a5fb156 -- harness/runtime), restored
    want = {'gt_pool_sim_20261120T174913.json': 0.0492831541218638, 'gt_pool_sim_20261120T192959.json': 0.0466374269005848}
    got = {n: json.loads((Path(root) / 'harness/runtime' / n).read_text())['audit']['boost_transfer']['share_transfer'] for n in want}
    det['restored'] = got
    fixed = []
    for f in sorted((Path(root) / 'harness/runtime').glob('gt_pool_*.json')):
        if PI.labeled_name(f.name):
            raw = f.read_bytes()
            if PI.label_bytes(raw) != raw:
                fixed.append(f.name)
    det['relabel_changes'] = fixed
    ok = (refused is None and out['audit'] == rec['audit'] and out['tags'] == {'m1': TAG[:8]} and out['W'] == {TAG[:8]: 4000}
          and out['note'] == f'tag {TAG[:8]} mined' and det['problems_num'] == [] and det['problems_str'] != []
          and det['problems_strnum'] != [] and got == want and fixed == [])
    return ok, det


def z2(root):
    PV, C = mod(root, 'pv4'), mod(root, 'close')
    L, G = 400, 100
    since = 100 * L + 50                 # our Unlock block (s_ 0), PoC Z2
    sv = {'epochlen': str(L), 'grace': str(G), f'since_{TAG}': str(since), f's_{TAG}': '0',
          f'b{since - 3}': '00' * 32,    # a stranger's Anchor: the block holds no miniblock of ours
          f'tip{since - 7}': '11' * 32}  # a walked parent at since - 8, no miniblock of ours
    h = since + 10
    det = {'scan_empty': PV.l8_pending(sv, TAG, h, []), 'scan_ours': PV.l8_pending(sv, TAG, h, [since - 3, since - 20]),
           'no_scan': PV.l8_pending(sv, TAG, h), 'no_scan_none': PV.l8_pending(sv, TAG, h, None),
           'window': PV.l8_window(sv, TAG, h)}
    sv4 = dict(sv, ver='4', **{f'tag_{TAG}': 'k1', f's_{TAG}': '5', f'ul_{TAG}': '1'})
    det['close_no_scan'] = C.precheck_unlock(sv4, h + 100, TAG, 'k1')
    det['close_scan_empty'] = C.precheck_unlock(sv4, h + 100, TAG, 'k1', [])
    ok = (det['scan_empty'] == [] and det['scan_ours'] == [since - 20, since - 3] and det['no_scan'] == [since - 8, since - 3]
          and det['no_scan_none'] == det['no_scan'] and det['window'] is not None and det['window'][0] <= since - 20
          and isinstance(det['close_no_scan'], str) and 'prove heights' in det['close_no_scan']
          and det['close_scan_empty'] is None)
    return ok, det


def z3(root):
    PV, P = mod(root, 'pv4'), mod(root, 'pool')
    det = {}
    for S in (1000, 24999, 25000, 500000):
        rt = Path(tempfile.mkdtemp(dir=TMP))
        (rt / 'gt_pool_v4_S_20261120.json').write_text(json.dumps({'S': S}))
        r = PV.integration(econsim_path=TMP / 'none.py', sizing_path=TMP / 'none.json', rt=rt)
        det[S] = [x for x in r['fail'] if f'S {S} ' in x]
    bas = (Path(root) / 'gametheory/contracts/r34/gt_pool_v4.bas').read_text()
    det['S_MIN'] = (PV.S_MIN, P.S_MIN, f'15 IF S < {PV.S_MIN} || S > {PV.POT_CAP} THEN GOTO 900' in bas)
    ok = bool(det[1000]) and bool(det[24999]) and not det[25000] and not det[500000] and det['S_MIN'] == (25000, 25000, True)
    return ok, det


def _bad_exercise(PV, epoch=100):
    W, w = {'aa11bb22': 400, 'ee55ff66': 100}, {'aa11bb22': 2, 'ee55ff66': 1}
    n = PV.neutrality(W, w, ['aa11bb22'], 100000, 30)
    owed = n['owed']['ee55ff66']['owed']
    ep = {'epoch': epoch, 'W': W, 'w': w, 'P0': 100000, 'cap': 30, 'TW': 500, 'ours': ['aa11bb22'],
          'external_credited': ['ee55ff66'], 'operator_boost_weight': n['operator_boost_weight'], 'owed': {'ee55ff66': owed},
          'paid': {'ee55ff66': 0}, 'escrow': {'ee55ff66': {'mw': 0, 'mp': 0}}, 'net_external_transfer_atomic': owed}
    lx = {'pool_version': 4, 'locks': [], 'held': [], 'source': 'storage', 'r4': None, 'epochs': [ep]}
    lx['neutrality'] = PV.summarize([ep])
    return {'run': 'x', 'network': 'mainnet', 'lock_exercise': lx}


def _check(PV, rt):
    PV.RT = rt
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = PV.main(['--check'])
    return rc, buf.getvalue()


def z4(root):
    PV = mod(root, 'pv4')
    good = json.loads((Path(root) / 'harness/runtime/gt_pool_lockex_sim_20261121T000345.json').read_text())
    pre = (Path(root) / 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json').read_text()
    plan = (Path(root) / 'harness/runtime/gt_pool_lockex_plan_mainnet_20261120T114008.json').read_text()
    bad = _bad_exercise(PV)
    det = {'bad_alone': [p for p in PV.check_exercise(bad) if 'short' in p], 'good_alone': PV.check_exercise(good)}
    # a: PoC Z4 (a failing mainnet record dated 20261122 next to the 20261121 sim record)
    a = Path(tempfile.mkdtemp(dir=TMP))
    (a / 'gt_pool_lockex_mainnet_20261122T000000.json').write_text(json.dumps(bad))
    (a / 'gt_pool_lockex_sim_20261121T000345.json').write_text(json.dumps(good))
    (a / 'gt_pool_lockex_plan_mainnet_20261120T114008.json').write_text(plan)
    det['a'] = _check(PV, a)
    # b: an OLDER failing mainnet record next to a newer passing mainnet record and a newer sim record
    b = Path(tempfile.mkdtemp(dir=TMP))
    gm = dict(good, network='mainnet')
    (b / 'gt_pool_lockex_mainnet_20261119T000000.json').write_text(json.dumps(bad))
    (b / 'gt_pool_lockex_mainnet_20261123T000000.json').write_text(json.dumps(gm))
    (b / 'gt_pool_lockex_sim_20261124T000000.json').write_text(json.dumps(good))
    det['b'] = _check(PV, b)
    # c: two sim records: the newest by timestamp is the one checked (the older one fails)
    c = Path(tempfile.mkdtemp(dir=TMP))
    (c / 'gt_pool_lockex_sim_20261101T000000.json').write_text(json.dumps(dict(bad, network='sim')))
    (c / 'gt_pool_lockex_sim_20261121T000345.json').write_text(json.dumps(good))
    (c / 'gt_pool_v4_sim_preflight_20261120.json').write_text(pre)
    (c / 'gt_pool_lockex_plan_sim_20261130T000000.json').write_text(plan)
    det['c'] = _check(PV, c)
    sel, probs = PV.gate_records([c])
    det['c_sel'] = [(k, Path(f).name) for k, f in sel], probs
    # d: G38 pool_v4 (gt_gate.g38_parts) over a tree whose runtime holds case a
    groot = Path(tempfile.mkdtemp(dir=TMP))
    shutil.copytree(Path(root) / 'harness/gametheory', groot / 'harness/gametheory', ignore=shutil.ignore_patterns('__pycache__', 'research'))
    shutil.copytree(Path(root) / 'harness/kit', groot / 'harness/kit', ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copytree(a, groot / 'harness/runtime')
    (groot / 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json').write_text(pre)
    GG = mod(root, 'gate')
    ok_g, txt_g = GG.g38_parts(groot)['pool_v4']()
    det['g38'] = (ok_g, txt_g[:300])
    ra, oa = det['a']
    rb, ob = det['b']
    rc_, oc = det['c']
    ok = (det['bad_alone'] and det['good_alone'] == []
          and ra == 3 and 'FAIL exercise gt_pool_lockex_mainnet_20261122T000000.json' in oa and 'plan' not in oa
          and rb == 3 and 'FAIL exercise gt_pool_lockex_mainnet_20261119T000000.json' in ob
          and 'PASS exercise gt_pool_lockex_mainnet_20261123T000000.json' in ob
          and rc_ == 0 and 'PASS exercise gt_pool_lockex_sim_20261121T000345.json' in oc and '20261101' not in oc
          and det['c_sel'] == ([('preflight', 'gt_pool_v4_sim_preflight_20261120.json'),
                                ('exercise', 'gt_pool_lockex_sim_20261121T000345.json')], [])
          and ok_g is False and 'gt_pool_lockex_mainnet_20261122T000000.json' in txt_g and 'short' in txt_g)
    # the committed tree: the gate sees the newest pre-flight and the newest sim exercise, no name problem
    sel_r, probs_r = PV.gate_records([Path(root) / 'harness/runtime'])
    det['committed'] = [(k, Path(f).name) for k, f in sel_r], probs_r
    newest_sim = max((f.name for f in (Path(root) / 'harness/runtime').glob('gt_pool_lockex_sim_*.json')),
                     key=lambda n: n[len('gt_pool_lockex_sim_'):-len('.json')])   # main tree: a later pre-flight may land
    # R36: committed mainnet exercises (e.g. the 2026-11-28 lockex) are each checked too (case b's rule), before the sim one
    mains = sorted((f.name for f in (Path(root) / 'harness/runtime').glob('gt_pool_lockex_mainnet_*.json')),
                   key=lambda n: n[len('gt_pool_lockex_mainnet_'):-len('.json')])
    ok = ok and det['committed'] == ([('preflight', 'gt_pool_v4_sim_preflight_20261120.json')]
                                     + [('exercise', m) for m in mains] + [('exercise', newest_sim)], [])
    return bool(ok), det


KATS = [('Z1', z1), ('Z2', z2), ('Z3', z3), ('Z4', z4)]


def run_kats(root):
    out = []
    for n, f in KATS:
        try:
            ok, det = f(root)
            out.append((n, bool(ok), det, None))
        except Exception as e:                          # a crash is INVALID, never a catch
            out.append((n, False, None, f'{type(e).__name__}: {e}'))
    return out


MUTANTS = [
    # F2
    ('ids', "    return [t for m in JSTR.finditer(text) for t in rx.findall(m.group(0))]\n\n\n"
            "def _sub_strings(text, rx, fn):\n    return JSTR.sub(lambda m: rx.sub(fn, m.group(0)), text)\n",
     "    return rx.findall(text)\n\n\ndef _sub_strings(text, rx, fn):\n    return rx.sub(fn, text)\n",
     'Z1 F2: labeling rewrites JSON numbers (pre-fix: the whole text)'),
    ('ids', "    if _string_tokens(blob, H16):\n", "    if H16.search(blob):\n",
     'Z1 F2: the label rule calls a 16-digit number a tag'),
    ('ids', "    if _string_tokens(blob, H16):\n", "    if False:\n", 'Z1 F2: the label rule misses a 16-hex string'),
    # F3
    ('pv4', "    if mined is None:\n        for k in sv:\n", "    if True:\n        for k in sv:\n",
     'Z2 F3: a scanned run still lists every anchored / tipped height (pre-fix)'),
    ('pv4', "    if mined is None:\n        for k in sv:\n", "    if False:\n        for k in sv:\n",
     'Z2 F3: no scan and no fallback: anchored heights are not pending'),
    ('pv4', "    hs = {int(x) for x in mined or ()}\n", "    hs = set()\n", 'Z2 F3: the scanned heights of ours are dropped'),
    ('close', "def precheck_unlock(sv, height, t, key_hex, mined=None):", "def precheck_unlock(sv, height, t, key_hex, mined=()):",
     'Z2 F3: precheck_unlock without a scan treats it as an empty scan'),
    # F4
    ('pv4', "            if not S_MIN <= S <= POT_CAP:", "            if not 0 < S <= POT_CAP:",
     'Z3 F4: integration accepts S below the Initialize bound (pre-fix)'),
    ('pv4', "S_MIN = 25000 ", "S_MIN = 2500 ", 'Z3 F4: S_MIN drifts from the contract and install_args'),
    # F1
    ('pv4', "        todo += sel\n", "        todo += sel[-1:]\n", 'Z4 F1: --check checks one record only'),
    ('pv4', "            elif m.group(1) == 'mainnet':\n", "            elif False:\n",
     'Z4 F1: a mainnet exercise competes with sim records for one newest slot'),
    ('pv4', "        out.append(('exercise', max(sim)[1]))\n", "        out.append(('exercise', min(sim)[1]))\n",
     'Z4 F1: the oldest sim exercise is checked'),
    ('pv4', "            if PLAN_NAME.fullmatch(n):\n                continue\n", "",
     'Z4 F1: a plan record is taken for an exercise'),
    ('pv4', "        out.append(('preflight', max(pf)[1]))\n", "        pass\n", 'Z4 F1: the pre-flight record is not checked'),
    ('gate', "        sel, probs = PV.gate_records([root / 'harness/runtime'])\n",
     "        sel, probs = PV.gate_records([root / 'harness/runtime'])\n        sel = sel[-1:]\n",
     'Z4 F1: G38 pool_v4 checks only the last selected record'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:1500]}")
    caught, invalid = 0, []
    for key, a, b, why in MUTANTS:
        src = (ROOT / PATHS[key]).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
            invalid.append(why)
            continue
        mroot = Path(tempfile.mkdtemp(dir=TMP))
        for d in COPY:
            shutil.copytree(ROOT / d, mroot / d, ignore=shutil.ignore_patterns('__pycache__', '*.html', 'research'))
        for f in COPY_FILES:
            (mroot / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, mroot / f)
        (mroot / PATHS[key]).write_text(src.replace(a, b))
        r = run_kats(mroot)
        failed = [n for n, ok, _, err in r if not ok and err is None]
        errs = [n for n, ok, _, err in r if err is not None]
        if failed:
            caught += 1
            print(f'  caught   {why}  [{",".join(failed)}]')
        else:
            print(f"  {'INVALID ' if errs else 'SURVIVED'} {why}" + (f'  (raised in {errs}: {[e for _, _, _, e in r if e][:1]})' if errs else ''))
            invalid.append(why)
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34g pool audit-a2 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
