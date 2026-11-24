#!/usr/bin/env python3
"""test_gt_pool_r34e_r2.py — R34e closure round 3 fix 2 (contracts/pool): KATs for the independent audit round 2
findings R2-F1..F3 on the pool tooling (the contract gt_pool_v4.bas is unchanged). Inputs:
harness/kat/data/r34e_pool_audit_r2.json, written by dvm TestR34eAuditPoolR2Vectors from gt_pool_v4.bas (X alice x9
holds b<h>; Y bob x9 is the tip of Z at h + 1 and was proven by ProveParent; block ids are recomputed here).
  PR1 (F1) pool_audit.proven_block on a fake node with the two blocks of height h in either topo order: the audit
      PASSes (bob 9, alice 0, both ids checked); the pre-fix read (block_at_height with both ids) FAILs with X first
  PR2 (F1) when the stored traces do not single one block out (both agree: census / w made to fit X too; neither: t<h>
      off) the verdict is UNVERIFIED, never FAIL or PASS
  PR3 (F1) PoolCycle.prove_call sends tip<h + 1> = Y's bytes to ProveParent and b<h> = X's to ProveBlock with X first in
      topo order; walk_ids derives {h + 1: Z, h: Y} before tip<h + 1> exists, and block_of reads Y with it
  PR4 (F2) v4 makewhole: a MakeWhole that reverts (mw unchanged) is not written to run state 'makewhole' and is
      reported; a relaunch with the same run state resends owed - mw once the first tx is final; a legacy run state
      that says paid while mw < owed is resent; an in-flight deposit (in_pool) is never sent twice; makewhole_window
      in the same process retries an epoch whose record is short
  PR5 (F3) PoolCycle.tag_blocks and Close.tag_blocks list a height whose block (a side block too) carries the tag in the
      miniblock Flags field whoever mined it, and not a height whose header names the member but whose Flags do not
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
All inputs are in memory or committed; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_pool_r34e_r2.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import copy, hashlib, importlib.util, json, os, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'audit': 'harness/gametheory/pool_audit.py',
         'pv4': 'harness/gametheory/pool_v4.py', 'close': 'playbooks/gt_pool_close.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json', 'harness/kat/data/r34e_pool_audit_r2.json']
VEC = 'harness/kat/data/r34e_pool_audit_r2.json'
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34e2_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pa34r2_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def sha3(hx):
    return hashlib.sha3_256(bytes.fromhex(hx)).hexdigest()


def _q(blob, ntx, m=10):
    b = bytes.fromhex(blob)
    return len(b) - 32 * ntx - 1 - (1 if ntx > 127 else 0) - 48 * m - 1


def world(root):
    """the vectors with the block ids recomputed: Z's zeroed tip is set to SHA3(Y); b<h>, b<h+1>, tip<h+1>, tip<h> as
    the contract stored them (the ids of these blobs; tip<h> = Y's 32 bytes at q - 32, pproc line 170)"""
    d = json.loads((Path(root) / VEC).read_text())
    X, Y, Z = (dict(d['blocks'][k]) for k in ('X', 'Y', 'Z'))
    h = int(d['meta']['h'])
    xid, yid = sha3(X['blob']), sha3(Y['blob'])
    q = _q(Z['blob'], int(Z['txcount']))
    zb = bytes.fromhex(Z['blob'])
    if zb[q - 32:q] != bytes(32):
        raise ValueError('vector Z: its tip bytes are not zeroed')
    Z['blob'] = (zb[:q - 32] + bytes.fromhex(yid) + zb[q:]).hex()
    zid = sha3(Z['blob'])
    qy = _q(Y['blob'], int(Y['txcount']))
    st = dict(d['rec']['storage'], **{f'b{h}': xid, f'b{h + 1}': zid, f'tip{h + 1}': yid,
                                      f'tip{h}': bytes.fromhex(Y['blob'])[qy - 32:qy].hex()})
    return {'storage': st, 'balance': int(d['rec']['balance']), 'epoch': int(d['rec']['epoch']), 'h': h, 'X': X, 'Y': Y, 'Z': Z,
            'xid': xid, 'yid': yid, 'zid': zid, 'alice': d['meta']['alice'], 'bob': d['meta']['bob']}


class Chain:
    """a fake read-only node: entries [(height, block, miners)] in topo order (topoheight = index + base)"""

    def __init__(self, entries, base):
        self.e = []
        for i, (hh, b, ms) in enumerate(entries):
            self.e.append({'topo': base + i, 'height': hh, 'hash': sha3(b['blob']), 'blob': b['blob'], 'txcount': int(b['txcount']),
                           'miners': ms or []})
        self.base = base

    def hdr(self, c):
        return {'height': c['height'], 'hash': c['hash'], 'topoheight': c['topo'], 'txcount': c['txcount'], 'miners': c['miners']}

    def __call__(self, m, p=None):
        if m == 'DERO.GetInfo':
            return {'topoheight': self.e[-1]['topo'], 'height': self.e[-1]['height']}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            t = int(p['topoheight'])
            if t < self.base:          # below the fake chain: a lower height
                return {'block_header': {'height': -1, 'topoheight': t, 'hash': '00' * 32}}
            return {'block_header': self.hdr(self.e[t - self.base])}
        if m == 'DERO.GetBlock':
            if p.get('hash'):
                c = next(x for x in self.e if x['hash'] == p['hash'])
            else:
                t = int(p['height'])
                if t < self.base:
                    return {'block_header': {'height': -1, 'topoheight': t, 'hash': '00' * 32}, 'blob': ''}
                c = self.e[t - self.base]
            return {'blob': c['blob'], 'block_header': self.hdr(c)}
        if m == 'DERO.GetTransaction':
            raise RuntimeError('no tx in this fake')
        raise RuntimeError(m)


def chain_of(W, order):
    h = W['h']
    return Chain([(h, W[order[0]], None), (h, W[order[1]], None), (h + 1, W['Z'], None)], h)


def run_audit(PA, W, v, ch):
    return PA.audit_state(v, W['balance'], W['epoch'], None, lambda x: PA.proven_block(ch, v, x, ch.e[-1]['topo']))


def pr1(root):
    PA, W = mod(root, 'audit'), world(root)
    v = W['storage']
    out = {}
    for order in (('X', 'Y'), ('Y', 'X')):
        r = run_audit(PA, W, v, chain_of(W, order))
        out[''.join(order)] = [r['verdict'], r['credits'].get(W['bob']), r['credits'].get(W['alice'], 0), r['block_ids_checked'], r['problems'][:2]]
    ch = chain_of(W, ('X', 'Y'))
    pre = PA.audit_state(v, W['balance'], W['epoch'], None, lambda x: PA.block_at_height(ch, x, PA.proof_ids(v, x), ch.e[-1]['topo']))
    why = PA.proof_mismatch(v, W['h'], {'blob': W['X']['blob'], 'block_header': {'txcount': W['X']['txcount']}})
    ok = (all(x[:4] == ['PASS', 9, 0, 2] for x in out.values()) and pre['verdict'] == 'FAIL' and why
          and PA.proof_mismatch(v, W['h'], {'blob': W['Y']['blob'], 'block_header': {'txcount': W['Y']['txcount']}}) is None)
    return ok, {'fixed': out, 'pre_fix_x_first': [pre['verdict'], pre['problems'][:2]], 'x_rejected_by': why}


def pr2(root):
    PA, W = mod(root, 'audit'), world(root)
    g = PA._g()
    h, e, al = W['h'], W['epoch'], W['alice']
    both = copy.deepcopy(W['storage'])         # the stored traces fit X as well: census of X's keyhashes, alice's w / W
    _, mx = g.parse_block(W['X']['blob'], int(W['X']['txcount']), 10, h=h)
    for _, kh, _, _ in [x for x in mx if not x[0]]:
        both[f'k{e}_{kh}'] = str(int(both.get(f'k{e}_{kh}', 0) or 0) + 1)
    both[f'w{e}_{al}'], both[f'W{e}_{al}'] = '9', '900'
    both[f'TW{e}'] = str(int(both.get(f'TW{e}', 0)) + 900)
    neither = copy.deepcopy(W['storage'])
    neither[f't{h}'] = '30' * 16                 # a timestamp neither block carries
    # census alone singles Y out: w / W fit X too, the census holds only Y's keyhashes
    cen = copy.deepcopy(W['storage'])
    cen[f'w{e}_{al}'], cen[f'W{e}_{al}'] = '9', '900'
    ch = chain_of(W, ('X', 'Y'))
    pick = PA.proven_block(ch, cen, h, ch.e[-1]['topo'])
    out = {'census_only': [str((pick.get('block_header') or {}).get('hash'))[:12], W['yid'][:12],
                           PA.proof_mismatch(cen, h, {'blob': W['X']['blob'], 'block_header': {'txcount': W['X']['txcount']}})]}
    cen_ok = (pick.get('block_header') or {}).get('hash') == W['yid'] and str(out['census_only'][2]).startswith('census')
    for name, v in (('both', both), ('neither', neither)):
        for order in (('X', 'Y'), ('Y', 'X')):
            r = run_audit(PA, W, v, chain_of(W, order))
            out[f'{name}_{"".join(order)}'] = [r['verdict'], r['problems'][:2], r['unverified'][:1]]
    ok = cen_ok and all(x[0] == 'UNVERIFIED' and not x[1] and x[2] for k, x in out.items() if k != 'census_only')
    return ok, out


def fcycle(p, W, ch, extra=None):
    v = dict(W['storage'], **(extra or {}))

    class F:
        pool_version, ver = 4, 4
        a = types.SimpleNamespace(chunks=False, network='sim')
        tags = {'m1': W['alice'], 'm2': W['bob']}
        run = types.SimpleNamespace(state={'scids': {'pool': 'ab' * 32}}, save=lambda: None)

        def __init__(self):
            self.fees, self.proofs, self.proven, self.evs, self.sent = [], [], set(), [], []

        bh_of = {'ef' * 32: W['h'] + 4}     # R34f-P1-F2: our tx's block (topoheight); pr<h> absent before it

        def daemon(self, m, q=None):
            if m == 'DERO.GetSC':
                return {'valuesstring': ['NOT AVAILABLE err: key not found']}
            return ch(m, q)

        def vars(self, key):
            if getattr(self, '_pre', False):     # R34f R3-F1: before our proof lands, pr<h> is not in storage yet
                return {k: x for k, x in v.items() if k != f"pr{W['h']}"}, W['balance']
            return v, W['balance']

        def height(self):
            return W['h'] + 5

        def gas_estimate(self, who, scid, q):
            return {'gasstorage': 1500}

        def send(self, who, q, label=''):
            self.sent.append(q)
            self._pre = False
            return 'ef' * 32

        def fee_of(self, n, txid):
            return 1700

        def balance(self, n):
            return 0

        def ev(self, kind, **k):
            self.evs.append(kind)
    F.walk_ids = p.PoolCycle.walk_ids
    return F()


def pr3(root):
    p, W = mod(root, 'pool'), world(root)
    h = W['h']
    ch = chain_of(W, ('X', 'Y'))
    f = fcycle(p, W, ch)
    sent = {}
    for entry in ('ProveParent', 'ProveBlock'):
        f._pre = True                      # R34f R3-F1: prove_call skips a height whose pr<h> is already stored
        p.PoolCycle.prove_call(f, 'm1', entry, h)
        hx = next(a['value'] for a in f.sent[-1]['sc_rpc'] if a['name'] == 'hx')
        sent[entry] = sha3(hx)
    # before the proof of h + 1: no tip<h + 1> in storage, walk_ids derives Y from Z's bytes
    pre = fcycle(p, W, ch)
    pre.vars = lambda key, _v={k: x for k, x in W['storage'].items() if k != f'tip{h + 1}'}: (_v, W['balance'])
    wk = pre.walk_ids(h + 1, h)
    rd = p.block_of(pre, h, wk.get(h, ()))['block_header']['hash']
    det = {'parent_sent': sent['ProveParent'][:12], 'block_sent': sent['ProveBlock'][:12], 'y': W['yid'][:12], 'x': W['xid'][:12],
           'walk': {k: sorted(i[:12] for i in x) for k, x in wk.items()}, 'walk_read_h': rd[:12]}
    ok = (sent['ProveParent'] == W['yid'] and sent['ProveBlock'] == W['xid'] and wk.get(h + 1) == {W['zid']}
          and wk.get(h) == {W['yid']} and rd == W['yid'])
    return ok, det


def _ban_tmp():
    f = TMP / 'ban.json'
    f.write_text(json.dumps({'banned_sha256': ['0' * 64]}))
    os.environ['GT_BANNED_FILE'] = str(f)


def _mw_world():
    key = bytes(range(1, 34))
    xt = hashlib.sha3_256(key).hexdigest()[:16]
    A = '1111aaaa2222bbbb'
    sv = {'ver': '4', 'epochlen': '400', 'grace': '100', 'cap': '30', 'fee': '1000', 'K': '8', f'tag_{xt}': key.hex(),
          f'tag_{A}': '02' + '22' * 32, f's_{A}': '100000', f'ul_{A}': '6002',
          f'W11_{A}': '2000', f'w11_{A}': '10', f'W11_{xt}': '500', f'w11_{xt}': '5', 'TW11': '2500', 'P11': '100000'}
    locks = [{'who': 'm1', 'label': 'ours', 'amount': 100000, 'tier': 2000, 'h': 4002, 'unlock_from': 6002, 'declared_until': 6002}]
    return sv, xt, A, locks


def mwcycle(p, sv, A, locks, state, txs, reverts):
    """a v4 fake cycle: call(MakeWhole) adds to mw unless reverts[0] > 0 (then it reverts, mw unchanged);
    GetTransaction answers from txs {txid: tx}"""
    c = object.__new__(p.PoolCycle)
    c.pool_version, c.ver, c.calls, c.evs = 4, 4, [], []

    def call(n, key, entry, args=(), dero=0, asset=None):
        a = {x['name']: x['value'] for x in args}
        c.calls.append((entry, int(a.get('e', -1)), dero))
        txid = f'{len(state.setdefault("_n", [])) + 1:064x}'
        state['_n'].append(1)
        if entry == 'MakeWhole':
            if reverts[0] > 0:
                reverts[0] -= 1
            else:
                k = f"{a['e']}_{a['x']}"
                sv[f'mw{k}'] = str(int(sv.get(f'mw{k}', 0)) + int(dero))
                sv.setdefault(f'mp{k}', '0')
                sv['inM'] = str(int(sv.get('inM', 0)) + int(dero))
            txs[txid] = {'valid_block': True, 'block_height': 6590, 'in_pool': False}
        return txid
    c.call = call
    c.tags = {'m1': A}
    c.members = []
    c.run = types.SimpleNamespace(state=state, save=lambda: None)
    c.lockex = {'pool_version': 4, 'who': 'm1', 'locks': locks, 'epochs': [], 'periods': 1, 'r4': {}}
    c.a = types.SimpleNamespace(network='sim')
    c.vars = lambda key: (dict(sv), 0)
    c.ev = lambda kind, **kw: c.evs.append(kind)
    c.height = lambda: 6600

    def daemon(m, q=None):
        if m == 'DERO.GetTransaction':
            return {'txs': [txs.get(q['txs_hashes'][0], {})]}
        if m == 'DERO.GetInfo':          # R34f-P3-F3: tx_state compares topoheights (this fake chain: topo == height)
            return {'height': 6600, 'topoheight': 6600}
        raise RuntimeError(m)
    c.daemon = daemon
    return c


def pr4(root):
    _ban_tmp()
    p = mod(root, 'pool')
    det, ok = {}, True
    # a MakeWhole that reverts, then a relaunch with the same run state
    sv, xt, A, locks = _mw_world()
    state, txs = {}, {}
    c1 = mwcycle(p, sv, A, locks, state, txs, [1])
    r1 = c1.makewhole(11)
    k = f'11_{xt}'
    first_done = k in state.get('makewhole', {})
    c2 = mwcycle(p, sv, A, locks, state, txs, [0])
    r2 = c2.makewhole(11)
    c3 = mwcycle(p, sv, A, locks, state, txs, [0])
    r3 = c3.makewhole(11)
    det['revert_then_relaunch'] = {'first': [r1['makewhole_paid_atomic'], first_done, c1.evs],
                                   'relaunch': [r2['makewhole_paid_atomic'], len(c2.calls), k in state.get('makewhole', {})],
                                   'again': len(c3.calls), 'mw': sv.get(f'mw{k}')}
    ok &= (r1['makewhole_paid_atomic'] == 0 and not first_done and 'makewhole_unconfirmed' in c1.evs
           and r2['makewhole_paid_atomic'] == 10000 and len(c2.calls) == 1 and k in state['makewhole'] and len(c3.calls) == 0
           and sv.get(f'mw{k}') == '10000')
    # the exact F2 shape: a legacy run state says paid, the escrow holds nothing, the tx is final -> resent
    sv, xt, A, locks = _mw_world()
    txs = {'aa' * 32: {'valid_block': True, 'block_height': 6500, 'in_pool': False}}
    state = {'makewhole': {f'11_{xt}': {'paid': 10000, 'txid': 'aa' * 32}}}
    c4 = mwcycle(p, sv, A, locks, state, txs, [0])
    r4 = c4.makewhole(11)
    det['legacy_paid_mw0'] = [r4['makewhole_paid_atomic'], [x[2] for x in c4.calls], c4.evs]
    ok &= r4['makewhole_paid_atomic'] == 10000 and [x[2] for x in c4.calls] == [10000] and 'makewhole_resend' in c4.evs
    # in flight: the deposit is in the pool, nothing is sent twice
    sv, xt, A, locks = _mw_world()
    txs = {'bb' * 32: {'in_pool': True}}
    state = {'makewhole_sent': {f'11_{xt}': {'txid': 'bb' * 32, 'h': 6598}}}
    c5 = mwcycle(p, sv, A, locks, state, txs, [0])
    r5 = c5.makewhole(11)
    det['in_flight'] = [r5['makewhole_paid_atomic'], len(c5.calls), c5.evs]
    ok &= len(c5.calls) == 0 and 'makewhole_pending' in c5.evs
    # the same process: makewhole_window retries an epoch whose record is short
    sv, xt, A, locks = _mw_world()
    state, txs = {}, {}
    c6 = mwcycle(p, sv, A, locks, state, txs, [1])
    c6.lockex['epochs'].append(c6.makewhole(11))
    PV = p._pool_v4()
    due = set(PV.window_due(locks, 400, 100, 6600)) | set(PV.makewhole_epochs(sv, [A], 6600))
    c6.makewhole_window()
    ep11 = [x for x in c6.lockex['epochs'] if x.get('epoch') == 11]
    det['window_retry'] = {'due_has_11': 11 in due, 'calls': [x[2] for x in c6.calls], 'paid': [x['makewhole_paid_atomic'] for x in ep11]}
    ok &= 11 in due and [x[2] for x in c6.calls] == [10000, 10000] and [x['makewhole_paid_atomic'] for x in ep11] == [10000]
    return ok, det


def pr5(root):
    p, cl, W = mod(root, 'pool'), mod(root, 'close'), world(root)
    h, al, bo = W['h'], W['alice'], W['bob']
    # height h: Y (bob flags) first, then X (alice flags) as a side block, both mined under an outsider's key;
    # height h + 1: Z (no member flags) whose header names alice as a miner
    ch = Chain([(h, W['Y'], ['k-out', 'k-out', 'k-fin']), (h, W['X'], ['k-out', 'k-fin']), (h + 1, W['Z'], ['k-al', 'k-fin'])], h)
    names = {'k-al': al, 'k-out': 'ffffffffffffffff'}

    class F:
        def daemon(self, m_, q=None):
            return ch(m_, q)

        def vars(self, key):
            return W['storage'], 0

        def _tag_of(self, x):
            return names.get(x)
    ta, tb = p.PoolCycle.tag_blocks(F(), al, h, h + 1), p.PoolCycle.tag_blocks(F(), bo, h, h + 1)
    c = object.__new__(cl.Close)
    c.daemon = lambda m_, q=None: ch(m_, q)
    cl._pool_v4 = lambda: types.SimpleNamespace(l8_window=lambda sv, t, height: (h, h + 1))
    cl.gtlib.pool_tag = lambda x: names.get(x)
    ca = cl.Close.tag_blocks(c, W['storage'], al, h + 5)
    det = {'cycle_alice': ta, 'cycle_bob': tb, 'close_alice': ca}
    ok = ta == [h] and tb == [h] and ca == [h]
    return ok, det


KATS = [('PR1', pr1), ('PR2', pr2), ('PR3', pr3), ('PR4', pr4), ('PR5', pr5)]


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
    ('audit', "    if len(ids) <= 1:\n        return block_at_height(call, h, ids, hi_topo)\n",
     "    if True:\n        return block_at_height(call, h, ids, hi_topo)\n", 'PR1 F1: proven_block takes the first block with either id (pre-fix)'),
    ('audit', "            if int(v.get(f'k{e}_{kh}', 0) or 0) < c:\n", "            if False:\n",
     'PR2 F1: the census trace is not checked (X is not ruled out once w fits)'),
    ('audit', "    if f't{h}' in v and _str_var(v[f't{h}']).lower() != blob[4:20].lower():\n", "    if False:\n",
     'PR2 F1: the stored t<h> is not checked'),
    ('audit', "        if key(ok[0]) == key(ok[1]):\n            return ok[0]\n", "        return ok[0]\n",
     'PR2 F1: two agreeing blocks with different credits are taken as the first'),
    ('audit', "            w[t] = int(v.get(f'w{e}_{t}', 0) or 0)     # the contract's count stands in: its w is not re-derivable\n", "",
     'PR2 F1: a tag of an unknown block FAILs the w check (never a FAIL)'),
    ('pool', "        b = block_of(self, h, entry_ids_of(self, h, entry))\n", "        b = block_of(self, h, proof_ids_of(self, h))\n",
     'PR3 F1: prove_call reads the block with both ids (pre-fix)'),
    ('pool', "                    ids = {t} if t else set()\n", "                    ids = set()\n",
     'PR3 F1: walk_ids does not derive the parent id from the block above'),
    ('pool', "                if mw2 < int(v['owed']):          # reverted (e.g. Insufficient Storage Gas: the fee is kept)\n",
     "                if False:\n", 'PR4 F2: a reverted MakeWhole is recorded paid'),
    ('pool', "                if sent and self.makewhole_tx_state(sent) in ('pending', 'unknown'):\n", "                if False:\n",
     'PR4 F2: a deposit in flight is sent again'),
    ('pool', "                if key in done:                   # recorded paid but the escrow holds less: the MakeWhole reverted\n",
     "                if key in done:\n                    paid[x], txids[x] = done[key]['paid'], done[key]['txid']\n                    continue\n                if False:\n",
     'PR4 F2: v4 trusts run state over the escrow (pre-fix)'),
    ('pool', "        for e in sorted((due - have) | short | stale):\n", "        for e in sorted(due - have):\n",
     'PR4 F2: makewhole_window never retries a short epoch'),
    ('audit', "    if b.get('blob'):\n        try:\n", "    if False:\n        try:\n", 'PR5 F3: membership by header miners (pre-fix)'),
    ('pool', "            if any(PA.tag_in_block(b, tag, m, h, self._tag_of) for b in PA.blocks_at_height(lambda m_, p_: self.daemon(m_, p_), h)):\n",
     "            if any(PA.tag_in_block(b, tag, m, h, self._tag_of) for b in [block_of(self, h)]):\n",
     'PR5 F3: the cycle reads only the first block of a height'),
    ('close', "            if any(PA.tag_in_block(b, t, m, h, tag_of) for b in PA.blocks_at_height(lambda m_, p_: self.daemon(m_, p_), h)):\n",
     "            if any(PA.tag_in_block(b, t, m, h, tag_of) for b in [PA.block_at_height(lambda m_, p_: self.daemon(m_, p_), h)]):\n",
     'PR5 F3: gt_pool_close reads only the first block of a height'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:700]}")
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
    print(f'r34e pool audit-r2 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
