#!/usr/bin/env python3
"""test_gt_pool_r34g_a1.py — R34g closure round 3 fix 1 (contracts/pool): KATs for the independent audit findings
R34g-A1-F1..F4 on the pool tooling (gt_pool_v4.bas and every deployed contract unchanged). They are the auditor PoCs
Y1..Y4 (r34g_audit_pool_r1_poc.py, not committed) turned into regressions. In-memory fakes only; nothing is sent, no RPC.
  Y1 (F1) a v4 PoolCycle built by its REAL __init__ without --lock / --lock-exercise (lockex None) while our tag holds
     a boosted stake: claim(100) builds the record from storage (source 'storage'), waits to the final depth, runs the
     REAL makewhole (MakeWhole 10000 sent once) and check_exercise passes; a stake already unlocked (s_ 0, the boost
     still in W) is made whole the same way, paid by the boosted tag's wallet, and passes (no 'no r4'); nothing of ours in storage and a v3 run leave
     lockex None (v3: storage cannot show a private make-whole, the lock-flag record guards against paying twice)
  Y2 (F2) an outside tag sharing 12 hex digits with ours: the MakeWhole is sent once, the epoch record keys the two
     tags '<12-hex>~1' / '~2' (no ValueError), check_exercise passes, labeled_record writes it with no 16-hex token; a
     second pass sends nothing; a makewhole that raises ValueError becomes a {'epoch', 'problem'} record, the next epoch
     is still made whole, and the problem epoch is retried on the next pass
  Y3 (F3) pass 1 at the deadline: epoch 100 is not final (MW_FINAL_DEPTH), the record (98, 99, depth 8) passes
     check_exercise; storage then credits 2 more boosted miniblocks of ours; pass 2 adds 100 and deposits exactly 1482
     (makewhole_due then empty, check_exercise passes); a later storage change raising owed is recomputed (stale) and
     deposits the remainder; one lowering owed re-records with nothing sent
  Y4 (F4) gt_pool_close.one() on a fake node with topoheight = height + 1: a Rollover in the block at height
     (e + 7) L + grace - 1 is confirmed against the contract's spread (56..63), the record's bh is the height and
     topoheight is kept (pre-fix: RuntimeError 'Rollover 50: effect ...')
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34g_a1.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, os, re, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'close': 'playbooks/gt_pool_close.py', 'pv4': 'harness/gametheory/pool_v4.py',
         'ids': 'harness/gametheory/pool_ids.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34ga1_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
H16 = re.compile(r'(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])')
OURS, EXT = 'aa11bb22cc33dd44', 'ee55ff6600770088'
L, G, E = 400, 100, 100


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34ga1_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def storage(ext=EXT, P0=100000, stake=50000):
    """epoch E: ours 20 credits boosted (W 4000), external 10 credits unboosted (W 1000); owed 10000 (PoC Y1)"""
    sv = {'ver': '4', 'epochlen': str(L), 'grace': str(G), 'cap': '30', f'P{E}': str(P0), f'P0_{E}': str(P0),
          f'tag_{OURS}': '00' * 33, f'tag_{ext}': '00' * 33, f's_{OURS}': str(stake),
          f'since_{OURS}': str(E * L - 900), f'ul_{OURS}': str(E * L + 1100),
          f'W{E}_{OURS}': '4000', f'w{E}_{OURS}': '20', f'W{E}_{ext}': '1000', f'w{E}_{ext}': '10', f'TW{E}': '5000'}
    return sv


def fake(p, sv, H, lockex, version=4):
    """a PoolCycle with in-memory storage; call() of MakeWhole(e, x) adds the deposit to mw<e>_<x> as the contract does"""
    c = p.PoolCycle.__new__(p.PoolCycle)
    c.pool_version, c.ver, c.tags, c.members = version, version, {'m1': OURS}, ['m1']
    c.vars = lambda key: (sv, 0)
    c.h = [H]
    c.height = lambda: c.h[0]
    c.evs, c.sent, c.waits = [], [], []
    c.ev = lambda kind, **k: c.evs.append(kind)
    c.lockex = lockex
    c.wait_height = lambda h, **k: c.waits.append(h)
    c.run = types.SimpleNamespace(state={}, save=lambda: None)
    c.a = types.SimpleNamespace(network='sim')
    c.makewhole_tx_state = lambda s: 'final'

    def call(who, key, entry, args, dero=0):
        a = {x['name']: x['value'] for x in args}
        c.sent.append((entry, int(a.get('e', -1)), str(a.get('x', ''))[:8], dero))
        if entry == 'MakeWhole':
            k = f"mw{a['e']}_{a['x']}"
            sv[k] = str(int(sv.get(k, 0)) + dero)
            sv['inM'] = str(int(sv.get('inM', 0)) + dero)
        return 'ab' * 32
    c.call = call
    p.member_address = lambda sv_, t, n: 'deto1fake'
    p.banguard.assert_allowed = lambda *a, **k: None
    return c


# ───────────────────────────── Y1 (F1) ─────────────────────────────
def y1(root):
    p, PV = mod(root, 'pool'), mod(root, 'pv4')
    det = {}
    base = p.gt_cycle.Cycle.__init__

    def built(version):
        a = types.SimpleNamespace(members=None, pool_version=version, beacon_version=2, lock=None, lock_exercise=None, lock_periods=1)
        p.gt_cycle.Cycle.__init__ = lambda self, a_: setattr(self, 'names', ['m1'])
        try:
            return p.PoolCycle(a)
        finally:
            p.gt_cycle.Cycle.__init__ = base
    c0 = built(4)
    det['init_lockex'] = c0.lockex
    H = (E + 1) * L + G + 5
    sv = storage()
    sv[f'c{E}_{OURS}'] = '1'                 # our Claim already in: only the make-whole remains
    c = fake(p, sv, H, c0.lockex)
    called = []
    orig = p.PoolCycle.makewhole
    c.makewhole = lambda e: (called.append(e), orig(c, e))[1]
    p.PoolCycle.claim(c, E, L, G)
    det['called'], det['sent'], det['waits'] = called, c.sent, c.waits
    det['source'] = (c.lockex or {}).get('source')
    det['epochs'] = [x.get('epoch') for x in (c.lockex or {}).get('epochs') or []]
    det['probs'] = PV.check_exercise({'lock_exercise': c.lockex}) if c.lockex else ['no lockex']
    det['due_after'] = PV.makewhole_due(sv, [OURS], H)
    # the stake already unlocked (s_ 0), the boost still in epoch 100's W: built from makewhole_epochs alone
    sv2 = storage(stake=0)
    sv2[f'c{E}_{OURS}'] = '1'
    c2 = fake(p, sv2, H + 10, None)
    p.PoolCycle.claim(c2, E, L, G)
    det['unlocked_sent'] = c2.sent
    det['unlocked_held'] = (c2.lockex or {}).get('held')
    det['unlocked_probs'] = PV.check_exercise({'lock_exercise': c2.lockex}) if c2.lockex else ['no lockex']
    # nothing of ours in storage: no record
    sv3 = {k: v for k, v in storage().items() if not k.startswith('s_')}
    sv3[f'W{E}_{OURS}'] = '2000'             # unboosted: W = 100 w
    c3 = fake(p, sv3, H + 10, None)
    det['idle_added'] = p.PoolCycle.makewhole_window(c3)
    det['idle_lockex'] = c3.lockex
    # v3: no storage-built record (a v3 make-whole is a private transfer storage cannot show)
    c4 = fake(p, storage(), H + 10, built(3).lockex, version=3)
    c4.send = lambda *a, **k: (c4.sent.append(('transfer',)), 'ef' * 32)[1]     # a v3 private make-whole, if any
    try:
        det['v3_added'] = p.PoolCycle.makewhole_window(c4)
    except Exception as ex:  # noqa: BLE001 — judged by the assertion
        det['v3_added'] = f'{type(ex).__name__}: {ex}'[:120]
    det['v3_sent'] = list(c4.sent)
    det['v3_lockex'] = c4.lockex
    ok = (det['init_lockex'] is None and called[:1] == [E] and c.sent == [('MakeWhole', E, EXT[:8], 10000)]
          and (E + 1) * L + G + p.MW_FINAL_DEPTH in c.waits and det['source'] == 'storage' and E in det['epochs']
          and det['probs'] == [] and det['due_after'] == []
          and det['unlocked_sent'] == [('MakeWhole', E, EXT[:8], 10000)] and not det['unlocked_held']
          and det['unlocked_probs'] == []
          and det['idle_added'] == [] and det['idle_lockex'] is None and det['v3_added'] == [] and det['v3_lockex'] is None and det['v3_sent'] == [])
    return ok, det


# ───────────────────────────── Y2 (F2) ─────────────────────────────
def y2(root):
    p, PV = mod(root, 'pool'), mod(root, 'pv4')
    det = {}
    ext = OURS[:12] + 'ffff'
    sv = storage(ext)
    H = (E + 1) * L + G + 5 + p.MW_FINAL_DEPTH
    c = fake(p, sv, H, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    try:
        rec = p.PoolCycle.makewhole(c, E)
        det['raised'] = None
    except Exception as ex:  # noqa: BLE001 — recorded, judged by the assertion below
        rec, det['raised'] = None, f'{type(ex).__name__}: {ex}'
    det['sent'] = list(c.sent)
    det['W'] = sorted((rec or {}).get('W') or {})
    det['ours'] = (rec or {}).get('ours')
    c.lockex['epochs'] = [rec] if rec else []
    try:          # the window pass (held from storage, epochs 98, 99): epoch 100 is not sent again
        det['second_pass'] = p.PoolCycle.makewhole_window(c)
    except Exception as ex:  # noqa: BLE001
        det['second_pass'] = f'{type(ex).__name__}: {ex}'
    det['sent_after_second'] = len(c.sent)
    det['probs'] = PV.check_exercise({'lock_exercise': c.lockex}) if rec else ['no record']
    try:
        lab = p.labeled_record({'run': 'r', 'network': 'sim', 'lock_exercise': c.lockex, 'tags': c.tags})
        det['labeled_16hex'] = H16.findall(json.dumps(lab))
    except Exception as ex:  # noqa: BLE001
        det['labeled_16hex'] = f'{type(ex).__name__}: {ex}'
    # a makewhole that raises ValueError for epoch 100 never stops epoch 101's make-whole
    sv2 = storage()
    for k in list(sv2):
        if k.startswith(f'W{E}_') or k.startswith(f'w{E}_') or k == f'TW{E}':
            sv2[k.replace(str(E), str(E + 1), 1)] = sv2[k]
    sv2[f'P0_{E + 1}'] = sv2[f'P{E + 1}'] = '100000'
    c2 = fake(p, sv2, (E + 2) * L + G + p.MW_FINAL_DEPTH, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    real = p.PoolCycle.makewhole
    boom = {'on': True}

    def mw(e):
        if e == E and boom['on']:
            raise ValueError('tag prefix collision (planted)')
        return real(c2, e)
    c2.makewhole = mw
    try:
        det['planted_added'] = p.PoolCycle.makewhole_window(c2)
        det['planted_raised'] = None
    except Exception as ex:  # noqa: BLE001
        det['planted_added'], det['planted_raised'] = None, f'{type(ex).__name__}: {ex}'
    det['planted_problem'] = [x.get('epoch') for x in c2.lockex['epochs'] if 'problem' in x]
    det['planted_sent'] = list(c2.sent)
    det['planted_probs'] = PV.check_exercise({'lock_exercise': c2.lockex})
    boom['on'] = False
    c2.h[0] += 1
    det['retry_added'] = p.PoolCycle.makewhole_window(c2)
    det['retry_sent'] = list(c2.sent)
    det['retry_probs'] = PV.check_exercise({'lock_exercise': c2.lockex})
    ok = (det['raised'] is None and det['sent'] == [('MakeWhole', E, OURS[:8], 10000)]
          and det['W'] == [OURS[:12] + '~1', OURS[:12] + '~2'] and det['ours'] == [OURS[:12] + '~1']
          and det['probs'] == [] and det['labeled_16hex'] == [] and det['sent_after_second'] == 1 and det['second_pass'] == [98, 99]
          and det['planted_raised'] is None and E in det['planted_problem'] and E + 1 in (det['planted_added'] or [])
          and ('MakeWhole', E + 1, EXT[:8], 10000) in det['planted_sent']
          and any(f'epoch {E}: no credit figures' in x for x in det['planted_probs'])
          and E in det['retry_added'] and ('MakeWhole', E, EXT[:8], 10000) in det['retry_sent']
          and len(det['retry_sent']) == 2 and det['retry_probs'] == [])
    return ok, det


# ───────────────────────────── Y3 (F3) ─────────────────────────────
def y3(root):
    p, PV = mod(root, 'pool'), mod(root, 'pv4')
    det = {}
    sv = storage()
    sv[f'mw{E}_{EXT}'], sv['inM'] = '10000', '10000'       # escrow 10000 paid (by gt_pool_close, say)
    H = (E + 1) * L + G
    c = fake(p, sv, H, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    det['first'] = p.PoolCycle.makewhole_window(c)
    det['first_probs'] = PV.check_exercise({'lock_exercise': c.lockex})
    det['first_depth'] = (c.lockex.get('window') or {}).get('depth')
    # the deadline - 1 block replaced by one crediting 2 more boosted miniblocks of ours (PoC Y3)
    sv[f'W{E}_{OURS}'], sv[f'w{E}_{OURS}'], sv[f'TW{E}'] = '4400', '22', '5400'
    c.h[0] = H + 30
    det['due_before'] = PV.makewhole_due(sv, [OURS], H + 30)
    det['second'] = p.PoolCycle.makewhole_window(c)
    det['second_sent'] = list(c.sent)
    det['second_probs'] = PV.check_exercise({'lock_exercise': c.lockex})
    det['due_after'] = PV.makewhole_due(sv, [OURS], H + 30)
    # storage changes again (owed up): the recorded epoch is stale and recomputed, only the remainder is deposited
    sv[f'W{E}_{OURS}'], sv[f'w{E}_{OURS}'], sv[f'TW{E}'] = '4800', '24', '5800'
    c.h[0] = H + 60
    rem = PV.makewhole_due(sv, [OURS], H + 60)
    det['third_due'] = rem
    det['third'] = p.PoolCycle.makewhole_window(c)
    det['third_sent'] = c.sent[len(det['second_sent']):]
    det['third_probs'] = PV.check_exercise({'lock_exercise': c.lockex})
    # owed down (fewer boosted credits than recorded): re-recorded from storage, nothing sent
    sv[f'W{E}_{OURS}'], sv[f'w{E}_{OURS}'], sv[f'TW{E}'] = '4000', '20', '5000'
    c.h[0] = H + 90
    n0 = len(c.sent)
    det['fourth'] = p.PoolCycle.makewhole_window(c)
    det['fourth_sent'] = c.sent[n0:]
    ep = [x for x in c.lockex['epochs'] if x.get('epoch') == E][0]
    det['fourth_TW'] = ep.get('TW')
    det['fourth_probs'] = PV.check_exercise({'lock_exercise': c.lockex})
    ok = (det['first'] == [98, 99] and det['first_probs'] == [] and det['first_depth'] == p.MW_FINAL_DEPTH
          and det['due_before'] and det['due_before'][0]['amount'] == 1482
          and det['second'] == [E] and det['second_sent'] == [('MakeWhole', E, EXT[:8], 1482)]
          and det['second_probs'] == [] and det['due_after'] == []
          and len(rem) == 1 and det['third'] == [E] and det['third_sent'] == [('MakeWhole', E, EXT[:8], rem[0]['amount'])]
          and det['third_probs'] == []
          and det['fourth'] == [E] and det['fourth_sent'] == [] and det['fourth_TW'] == 5000 and det['fourth_probs'] == [])
    return ok, det


# ───────────────────────────── Y4 (F4) ─────────────────────────────
def y4(root):
    GC = mod(root, 'close')
    det = {}
    e, D = 50, 1
    height = (e + 7) * L + G - 1           # the Rollover's block height (BLOCK_HEIGHT)
    topo = height + D                      # its topoheight after one side block (bh_of keeps this)
    sv = {'ver': '4', 'epochlen': str(L), 'grace': str(G), f'P{e}': '8000'}
    sv2 = dict(sv, **{f'P{e}': '0'}, **{f'P{x}': '1000' for x in range(e + 6, e + 14)})     # the contract's spread
    st = {'sv': sv}
    c = GC.Close.__new__(GC.Close)
    c.bh_of, c.fees, c.done_calls, c.refused, c.fee_recs, c.evs = {}, [], [], [], [], []
    c.ev = lambda kind, **k: c.evs.append(kind)
    c.vars = lambda key: (st['sv'], 5000)
    c.height = lambda: height
    # R34h-A1-F4: Close.one keeps the Rollover's block height in run state 'rolled' (the rollover make-whole target)
    c.run = type('R', (), {'state': {}, 'save': lambda self: None})()
    c.estimate_ok = lambda *a: {'gascompute': 1, 'gasstorage': 1}

    def daemon(m, q=None):
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            t = int(q['topoheight'])
            return {'block_header': {'height': t - D, 'topoheight': t}}
        raise KeyError(m)
    c.daemon = daemon

    def call(who, key, entry, args, dero=0):
        c.bh_of['cd' * 32] = topo
        c.fees.append({'fee': 100})
        st['sv'] = sv2
        return 'cd' * 32
    c.call = call
    GC.decomposition = lambda s, b, h: {'ok': True}
    det['by_height'] = GC.rollover_targets(sv, height, e)
    try:
        rec = GC.Close.one(c, {'entry': 'Rollover', 'epoch': e, 'who': 'm1', 'amount': 8000}, sv, 5000, height - 1)
        det['raised'] = None
        det['bh'], det['topoheight'], det['effect_ok'] = (rec or {}).get('bh'), (rec or {}).get('topoheight'), (rec or {}).get('effect_ok')
        det['into'] = ((rec or {}).get('effect') or {}).get('into_epochs')
        det['rolled_h'] = ((c.run.state.get('rolled') or {}).get(str(e)) or {}).get('h')
    except Exception as ex:  # noqa: BLE001 — the pre-fix RuntimeError, judged by the assertion
        det['raised'] = f'{type(ex).__name__}: {ex}'[:200]
    ok = (det['raised'] is None and det['bh'] == height and det['topoheight'] == topo and det['effect_ok'] is True
          and det['into'] == list(range(e + 6, e + 14)) and sorted(det['by_height']) == list(range(e + 6, e + 14))
          and det['rolled_h'] == height)
    return ok, det


KATS = [('Y1', y1), ('Y2', y2), ('Y3', y3), ('Y4', y4)]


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
    # F1
    ('pool', "        if self.lockex is not None or int(getattr(self, 'pool_version', 3) or 3) < 4:\n            return self.lockex\n",
     "        if True:\n            return self.lockex\n", 'Y1 F1: a run without lock flags never builds the record (pre-fix)'),
    ('pool', "        PoolCycle.ensure_lockex(self)                     # R34g-A1-F1", "        pass  #",
     'Y1 F1: claim() does not build the record from storage'),
    ('pool', "        if self.lockex is not None or int(getattr(self, 'pool_version', 3) or 3) < 4:\n",
     "        if self.lockex is not None:\n", 'Y1 F1: a v3 run builds a storage record (v3 run state alone guards a private make-whole)'),
    ('pv4', "        if locked or not (held or lx.get('source') == 'storage'):\n", "        if locked or not held:\n",
     "Y1 F1: a storage-built record of an unlocked stake is flagged 'no r4'"),
    ('pool', "        payers += [m for m, t in sorted(self.tags.items()) if t in n['boosted'] and m not in payers]\n", "",
     'Y1 F1: the wallet of an unlocked but boosted tag does not pay'),
    # F2
    ('ids', "        out[t] = t[:12] if len(same12) == 1 else f'{t[:12]}~{same12.index(t) + 1}'",
     "        if len(same12) > 1:\n            raise ValueError('tag prefix collision')\n        out[t] = t[:12]",
     'Y2 F2: a 12-hex collision raises after the MakeWhole was sent (pre-fix)'),
    ('ids', "        out[t] = t[:12] if len(same12) == 1 else f'{t[:12]}~{same12.index(t) + 1}'", "        out[t] = t[:12]",
     'Y2 F2: two tags sharing 12 hex digits merge under one label'),
    ('pool', "        except (ValueError, KeyError) as ex:\n            self.ev('makewhole_record_refused'",
     "        except ZeroDivisionError as ex:\n            self.ev('makewhole_record_refused'", 'Y2 F2: a record error leaves makewhole_window'),
    # F3
    ('pool', "        dp = MW_FINAL_DEPTH ", "        dp = 0 ", 'Y3 F3: an epoch counts as final at its bare deadline (pre-fix)'),
    ('pool', "        for e in sorted((due - have) | short | stale):\n", "        for e in sorted((due - have) | short):\n",
     'Y3 F3: a recorded epoch is never recomputed against storage (pre-fix)'),
    ('pool', "x.get('TW') is None or int(x['TW']) != n['TW'] or \\\n                    int(x.get('operator_boost_weight') or 0) != n['operator_boost_weight'] or \\\n                    int(x.get('shortfall_atomic') or 0) != n['shortfall_atomic']",
     "False", 'Y3 F3: a record whose figures differ from storage is kept'),
    ('pool', "            self.wait_height((e + 1) * epochlen + grace + MW_FINAL_DEPTH, timeout=3600)\n", "",
     "Y1 F3: claim's make-whole does not wait for the final depth"),
    ('pv4', "    return [e for e in lock_window(locks, L) if (e + 1) * L + g + iv(depth) <= iv(height)]",
     "    return [e for e in lock_window(locks, L) if (e + 1) * L + g <= iv(height)]", 'Y3 F3: window_due ignores the depth'),
    ('pv4', "        if (e + 1) * L + g + iv(depth) > iv(height):", "        if (e + 1) * L + g > iv(height):",
     'Y3 F3: makewhole_epochs ignores the depth'),
    ('pv4', "win['checked_h'], win.get('depth', 0))", "win['checked_h'])", "Y3 F3: check_exercise ignores the record's depth"),
    # F4
    ('close', "        bh = self.height_of_topo(bt)\n", "        bh = bt\n", 'Y4 F4: one() checks a Rollover with the topoheight (pre-fix)'),
    ('close', "'bh': bh, 'topoheight': bt,", "'bh': bt, 'topoheight': bt,", "Y4 F4: the record's bh is the topoheight"),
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
    print(f'r34g pool audit-a1 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
