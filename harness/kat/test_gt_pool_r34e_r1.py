#!/usr/bin/env python3
"""test_gt_pool_r34e_r1.py — R34e closure round 3 fix 1 (contracts/pool): KATs for the independent audit round 1
findings R34e-A1..A6 on the pool tooling (the contract gt_pool_v4.bas is unchanged). Inputs:
harness/kat/data/r34e_pool_audit_r1.json, written by dvm TestR34eAuditPoolR1Vectors from gt_pool_v4.bas.
  PA1 (A1) the real PoolCycle.lock_history on the A1 state (bob ours, locked by an earlier process and unlocked; alice
      locked by this process after h) scopes the history to alice; pool_audit PASSes with that history, with the
      pre-fix scope [alice, bob] too, and through PoolCycle.audit; every credit is weighed from storage (exact)
  PA2 (A2) --tags bob on the same state PASSes (TW over every tag) and names the checked tags; bob's W off FAILs
  PA3 (A3) an at_proof record without bob's keys falls back to storage (PASS, at_proof 5 + storage 4); a record that
      rpc_at_proof read for the tag (its 'tags') still reads absent keys as zeros
  PA4 (A4) pool_v4.l8_window covers the unanchored block; l8_pending lists it from the mined heights; the window starts
      at the oldest epoch still provable; PoolCycle.tag_blocks finds the member's heights by header; gt_pool_close
      refuses the Unlock while a mined height is pending; setup and Close.one pass the mined heights
  PA5 (A5) pool_audit.block_at_height reads by HEIGHT on a fake chain whose topoheight != height (a side block), picks
      the block with the proven id, refuses an unknown id; audit_state FAILs a block whose id is not b<h> / tip<h + 1>
  PA6 (A6) PoolCycle.note_unlocks records an Unlock storage proves (s_ 0, since_ after our last Lock), once; the
      history then replays to storage and is kept
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
All inputs are in memory or committed; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_pool_r34e_r1.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, copy, hashlib, importlib.util, io, json, os, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'audit': 'harness/gametheory/pool_audit.py',
         'pv4': 'harness/gametheory/pool_v4.py', 'close': 'playbooks/gt_pool_close.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json', 'harness/kat/data/r34e_pool_audit_r1.json']
VEC = 'harness/kat/data/r34e_pool_audit_r1.json'
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34e1_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pa34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def vec(root):
    return json.loads((Path(root) / VEC).read_text())


def gb_of(rec):
    bl = rec['blocks']
    return lambda h: {'blob': bl[str(h)]['blob'], 'block_header': {'txcount': bl[str(h)]['txcount']}}


def audit(PA, rec, **kw):
    return PA.audit_state(rec['storage'], int(rec['balance']), int(rec['epoch']), kw.pop('tags', None), gb_of(rec), **kw)


def fcycle(p, rec, tags, lockex, proof_h=None, top=None):
    bl = rec['blocks']

    class F:
        pool_version = 4

        def __init__(self):
            self.tags, self.members, self.lockex, self.proven = tags, sorted(tags), lockex, set()
            self.run = type('R', (), {'state': {'scids': {'pool': 'f' * 64}}})()
            self.evs = []
            if proof_h is not None:
                self.proof_h = proof_h

        def vars(self, key):
            return rec['storage'], int(rec['balance'])

        def daemon(self, m, q=None):
            if m == 'DERO.GetInfo':
                return {'topoheight': top or 0, 'height': top or 0}
            if m == 'DERO.GetBlock':
                b = bl[str(int(q['height']))]
                return {'blob': b['blob'], 'block_header': {'txcount': b['txcount'], 'height': int(q['height'])}}
            raise RuntimeError(m)

        def ev(self, k, **kw):
            self.evs.append((k, kw))
    F.lock_history = p.PoolCycle.lock_history
    return F()


def pa1(root):
    p, PA = mod(root, 'pool'), mod(root, 'audit')
    a = vec(root)['a1']
    rec, m = a['rec'], a['meta']
    al, bo, h, H = m['alice'], m['bob'], int(m['h']), int(m['H'])
    locks = [{'who': 'm1', 'h': int(m['lock_h']), 'amount': 100000, 'tier': 2000}]
    f = fcycle(p, rec, {'m1': al, 'm2': bo}, {'locks': locks}, proof_h={h: H}, top=H + 5)
    hist = p.PoolCycle.lock_history(f, rec['storage'])
    r_new = audit(PA, rec, history=hist)
    old = dict(hist or {}, scope=sorted([al, bo]))
    r_old = audit(PA, rec, history=old)
    cyc = p.PoolCycle.audit(f, int(rec['epoch']), 0)
    det = {'scope': (hist or {}).get('scope'), 'new': [r_new['verdict'], r_new['weighed_from'], r_new['problems'][:2]],
           'old_scope': [r_old['verdict'], r_old['problems'][:2]], 'cycle': [cyc['verdict'], cyc['problems'][:2]]}
    ok = (hist is not None and hist.get('scope') == [al] and r_new['verdict'] == 'PASS' and r_new['weighed_from'] == {'storage': 9}
          and r_old['verdict'] == 'PASS' and cyc['verdict'] == 'PASS' and r_new['weights'].get(bo) == int(m['W_bob']))
    return ok, det


def pa2(root):
    PA = mod(root, 'audit')
    a = vec(root)['a1']
    rec, bo = a['rec'], a['meta']['bob']
    r = audit(PA, rec, tags=[bo])
    bad = copy.deepcopy(rec)
    e = int(rec['epoch'])
    bad['storage'][f'W{e}_{bo}'] = int(bad['storage'][f'W{e}_{bo}']) + 25
    rb = audit(PA, bad, tags=[bo])
    p = TMP / f'pa2_{uuid.uuid4().hex[:6]}.json'
    p.write_text(json.dumps(rec))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = PA.main(['--state-file', str(p), '--tags', bo])
    det = {'verdict': r['verdict'], 'problems': r['problems'][:2], 'tags_checked': r.get('tags_checked'), 'TW': r['TW'],
           'tampered': rb['verdict'], 'cli': rc}
    ok = (r['verdict'] == 'PASS' and r.get('tags_checked') == [bo[:12]] and r['TW'] == int(rec['storage'][f'TW{e}'])
          and rb['verdict'] == 'FAIL' and rc == 0 and f"tags checked ['{bo[:12]}']" in out.getvalue())
    return ok, det


def pa3(root):
    PA = mod(root, 'audit')
    a = vec(root)['a3']
    only, both, m = a['rec']['only'], a['rec']['both'], a['meta']
    h, bo = int(m['h']), m['bob']
    r1, r2 = audit(PA, only, at_proof=only['at_proof']), audit(PA, both, at_proof=both['at_proof'])
    S, L = int(only['storage']['S']), int(only['storage']['epochlen'])
    none = PA.at_proof_weights(only['at_proof'][str(h)], bo, h, S, L)
    read = PA.at_proof_weights({'H': h + 1, 'before': {}, 'after': {}, 'tags': {bo: True}}, bo, h, S, L)
    det = {'only': [r1['verdict'], r1['weighed_from'], r1['problems'][:2]], 'both': [r2['verdict'], r2['weighed_from']],
           'missing_tag': none, 'rpc_read_absent': sorted(read or [])}
    ok = (r1['verdict'] == 'PASS' and r1['weighed_from'] == {'at_proof': 5, 'storage': 4} and r2['verdict'] == 'PASS'
          and none is None and read == {100})
    return ok, det


def pa4(root):
    PV, p, C = mod(root, 'pv4'), mod(root, 'pool'), mod(root, 'close')
    a = vec(root)['a4']
    sv, t, h, ul = a['storage'], a['tag'], int(a['h']), int(a['ul'])
    win = PV.l8_window(sv, t, ul + 1)
    pend, anch = PV.l8_pending(sv, t, ul + 1, [h]), PV.l8_pending(sv, t, ul + 1)
    # the window starts at the oldest epoch still provable: at 1250 (L 400, grace 100) epoch 2 (800..1199) is open
    syn = {'epochlen': 400, 'grace': 100, 'since_aa': 1240, 's_aa': 5, 'ul_aa': 1200, 'tag_aa': 'k1', 'ver': 4}
    w2 = PV.l8_window(syn, 'aa', 1250)
    w3 = PV.l8_window(syn, 'aa', 1300)              # epoch 2's window closed at 1300: only epoch 3 from 1200
    # PoolCycle.tag_blocks reads headers by height and matches the member's pool tag
    hdrs = {h - 1: ['x', 'y'], h: [t, t, 'z'], h + 1: ['z', t]}       # the last miner is the final (integrator) one

    class F:
        def daemon(self, m_, q=None):
            return {'block_header': {'height': int(q['height']), 'miners': hdrs.get(int(q['height']), [])}}

        def _tag_of(self, x):
            return x
    tb = p.PoolCycle.tag_blocks(F(), t, h - 1, h + 1)
    why = C.precheck_unlock(syn, 1250, 'aa', 'k1', [1100])
    why0 = C.precheck_unlock(syn, 1250, 'aa', 'k1', [])
    src_p = (Path(root) / PATHS['pool']).read_text()
    src_c = (Path(root) / PATHS['close']).read_text()
    wired = (src_p.count("PV4.l8_pending(sv4, self.tags[n], h4, self.tag_blocks(self.tags[n], *win) if win else ())") == 1
             and src_c.count("precheck_unlock(sv, h, c['tag'], self.keys()[c['tag']], self.tag_blocks(sv, c['tag'], h))") == 1)
    det = {'window': win, 'pending': pend, 'anchored_only': anch, 'window_1250': w2, 'window_1300': w3, 'tag_blocks': tb,
           'close_refuses': why, 'close_clear': why0, 'wired': wired}
    ok = (win is not None and win[0] <= h <= win[1] and pend == [h] and anch == [] and tuple(w2) == (800, 1240)
          and tuple(w3) == (1200, 1240) and tb == [h] and why and '1100' in why and why0 is None and wired)
    return ok, det


class Chain:
    """a fake node whose topoheight differs from height: a side block at height 5 (topo 5 and 6), so height h >= 6 is at
    topo h + 1"""

    def __init__(self):
        self.b = []
        for t in range(12):
            hh = t if t <= 5 else t - 1
            blob = bytes([t]) * 40
            self.b.append({'height': hh, 'topoheight': t, 'hash': hashlib.sha3_256(blob).hexdigest(), 'blob': blob.hex()})

    def __call__(self, m, p=None):
        if m == 'DERO.GetInfo':
            return {'topoheight': len(self.b) - 1, 'height': self.b[-1]['height']}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            x = self.b[int(p['topoheight'])]
            return {'block_header': {k: x[k] for k in ('height', 'topoheight', 'hash')}}
        if m == 'DERO.GetBlock':
            if p.get('hash'):
                x = next(y for y in self.b if y['hash'] == p['hash'])
            else:
                x = self.b[int(p['height'])]
            return {'blob': x['blob'], 'block_header': {k: x[k] for k in ('height', 'topoheight', 'hash')}}
        raise RuntimeError(m)


def pa5(root):
    PA = mod(root, 'audit')
    ch = Chain()
    b7 = PA.block_at_height(ch, 7)
    side = ch.b[6]['hash']                                        # the second block of height 5
    b5 = PA.block_at_height(ch, 5, {side})
    try:
        PA.block_at_height(ch, 7, {'00' * 32})
        refused = False
    except ValueError:
        refused = True
    # audit_state checks the id of the block it read against b<h> / tip<h + 1>
    a = vec(root)['a1']
    rec = copy.deepcopy(a['rec'])
    h = int(a['meta']['h'])
    blob = rec['blocks'][str(h)]['blob']
    bid = hashlib.sha3_256(bytes.fromhex(blob)).hexdigest()
    gb = lambda x: {'blob': rec['blocks'][str(x)]['blob'], 'block_header': {'txcount': rec['blocks'][str(x)]['txcount'], 'hash': bid}}
    st = dict(rec['storage'], **{f'b{h}': bid})
    good = PA.audit_state(st, int(rec['balance']), int(rec['epoch']), None, gb)
    st2 = dict(rec['storage'], **{f'b{h}': 'ab' * 32})
    wrong = PA.audit_state(st2, int(rec['balance']), int(rec['epoch']), None, gb)
    det = {'h7': [b7['block_header']['height'], b7['block_header']['topoheight']], 'h5_side': b5['block_header']['topoheight'],
           'unknown_id_refused': refused, 'good': [good['verdict'], good.get('block_ids_checked')],
           'wrong': [wrong['verdict'], wrong['problems'][:1]]}
    ok = (b7['block_header']['height'] == 7 and b7['block_header']['topoheight'] == 8 and b5['block_header']['topoheight'] == 6
          and refused and good['verdict'] == 'PASS' and good.get('block_ids_checked') == 1
          and wrong['verdict'] == 'FAIL' and any(x.startswith(f'block id at {h}') for x in wrong['problems']))
    return ok, det


def pa6(root):
    p = mod(root, 'pool')
    T = 'a5a5a5a5a5a5a5c1'
    sv = {f's_{T}': 0, f'since_{T}': 2200, f'ul_{T}': 2100, 'stk': 0, 'lkb': 200000000}
    locks = [{'who': 'm1', 'h': 100, 'amount': 100000, 'tier': 2000}]
    rec = {'storage': sv, 'balance': 0, 'blocks': {}}
    f = fcycle(p, rec, {'m1': T}, {'locks': locks})
    add1 = p.PoolCycle.note_unlocks(f, sv)
    add2 = p.PoolCycle.note_unlocks(f, sv)
    f2 = fcycle(p, rec, {'m1': T}, {'locks': copy.deepcopy(locks)})
    hist = p.PoolCycle.lock_history(f2, sv)
    held = dict(sv, **{f's_{T}': 100000})                          # still locked: no Unlock to record
    f3 = fcycle(p, {'storage': held, 'balance': 0, 'blocks': {}}, {'m1': T}, {'locks': copy.deepcopy(locks)})
    add3 = p.PoolCycle.note_unlocks(f3, held)
    det = {'first': add1, 'second': add2, 'history_events': (hist or {}).get('events'), 'held': add3}
    ok = (len(add1) == 1 and add1[0]['h'] == 2200 and add2 == [] and add3 == [] and hist is not None
          and [x['kind'] for x in hist['events']] == ['lock', 'unlock'] and hist['events'][1]['h'] == 2200)
    return ok, det


KATS = [('PA1', pa1), ('PA2', pa2), ('PA3', pa3), ('PA4', pa4), ('PA5', pa5), ('PA6', pa6)]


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
    ('audit', "                if not storage_ambiguous(v, fl, h):     # storage is exact here (R34d AUD-P2 snapshot rule)\n",
     "                if states is not None and (scope is None or fl in scope) and Hx:\n"
     "                    cand, how = {state_weight(PV.snap_state([tuple(x) for x in states.get(fl, [])], h, Hx), h, S, epochlen)}, 'history'\n"
     "                elif not storage_ambiguous(v, fl, h):     # storage is exact here (R34d AUD-P2 snapshot rule)\n",
     'PA1 A1: a scoped history weighs an in-scope tag with no events (the pre-fix order)'),
    ('pool', "                'scope': sorted({x['member'] for x in ev})}", "                'scope': sorted(set(self.tags.values()))}",
     'PA1 A1: lock_history scopes every tag of ours'),
    ('audit', "    tagset = {k[4:] for k in v if k.startswith('tag_')} | set(tags or ())\n",
     "    tagset = set(tags) if tags else {k[4:] for k in v if k.startswith('tag_')}\n", 'PA2 A2: --tags recomputes TW over the subset'),
    ('audit', "    if t not in (rec.get('tags') or {}) and not any(f'{k}{t}' in b or f'{k}{t}' in a for k in AT_PROOF_KEYS):\n        return None\n",
     "", 'PA3 A3: an at_proof record without the tag weighs it as zeros'),
    ('pv4', "    hs = {int(x) for x in mined or ()}\n", "    hs = set()\n", 'PA4 A4: l8_pending ignores the unanchored mined heights'),
    ('pv4', "    lo = max(0, (int(height) - G) // L) * L\n", "    lo = max(0, int(height) // L) * L\n",
     'PA4 A4: l8_window forgets the previous epoch still in its grace'),
    ('pool', "PV4.l8_pending(sv4, self.tags[n], h4, self.tag_blocks(self.tags[n], *win) if win else ())",
     "PV4.l8_pending(sv4, self.tags[n], h4, ())", 'PA4 A4: setup checks anchored heights only'),
    ('close', "        pend = _pool_v4().l8_pending(sv, t, height, mined)", "        pend = _pool_v4().l8_pending(sv, t, height)",
     'PA4 A4: gt_pool_close ignores the mined heights'),
    ('audit', "    if int(hh) == int(h) and (not ids or hs in ids):\n", "    if True:\n",
     'PA5 A5: GetBlock {height} taken as the block of that height (a topoheight)'),
    ('audit', "            if sha3_hex(b.get('blob') or '') != str(hd['hash']).lower() or str(hd['hash']).lower() not in ids:\n",
     "            if False:\n", 'PA5 A5: the audited block is not checked against the proven id'),
    ('pool', "        PoolCycle.note_unlocks(self, v)      # R34e-A6\n", "", 'PA6 A6: lock_history never records an Unlock'),
    ('pool', "            if since > max(hs) and not any(x.get('who') == who and int(x['h']) == since for x in un):",
     "            if since > max(hs):", 'PA6 A6: the same Unlock recorded twice'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:600]}")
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
            print(f"  {'INVALID ' if errs else 'SURVIVED'} {why}" + (f'  (raised in {errs})' if errs else ''))
            invalid.append(why)
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34e pool audit-r1 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
