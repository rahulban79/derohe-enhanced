#!/usr/bin/env python3
"""test_gt_pool_r34h.py — R34h closure round 3 (contracts/pool): KATs for the independent audit finding R34g-A3-F1 on
the pool tooling (gt_pool_v4.bas and every deployed contract unchanged). The operator boost changes who the 30 % cap
binds, so it also changes the leftover Rollover spreads into e + 6 .. e + 13; the direct make-whole (neutrality) left
the outsiders short in those later pots. In-memory only; nothing is sent, no RPC.
  Y1 pool_v4.rollover_neutrality on the DVM PoC figures (dvm/r34g_audit_pool_r3_test.go: P0 100,300, W o 1000 / x 700 /
     y 800, w 5 / 7 / 8, cap 30) gives L_act 12,036 = the boosted contract leftover, L_cf 15,045 = the unboosted one,
     need_net 3,009, Fund 3,761; fund_gross is the least deposit whose net after the burn covers the need (0..3,000);
     need_net restores EVERY one of the M pots to at least its counterfactual part (2,000 random leftovers), where
     need_net = D alone leaves a later pot short
  Y2 pool_v4.check_exercise on a v4 record with our boost next to an external whose claim window closed: no
     rollover_makewhole part FAILs; one with paid 0 FAILs 'rollover make-whole not paid' and its short counts in
     net_external_transfer_atomic; paid = amount with its txid PASSes; a Fund into another pot, a claimer set storage
     contradicts, a wrong 'required' FAIL; an external only registered (not credited in e) still requires it, and
     (R34h-A1-F1) so does none registered yet; a Fund into a later pot names the unreachable pots
  Y3 gt_pool_cycle.PoolCycle.rollover_makewhole_pass (a fake cycle over an in-memory chain; R34h-A1-F5: a Fund is
     confirmed by its own block's inS / Fs<f> delta): sends Fund(e + 6) of the amount once
     from the boosted wallet, never twice; a reverted Fund (inS unchanged) is resent on the next pass; the epoch's
     net_external_transfer_atomic counts the short once over repeated passes; a Rollover by someone else seen only
     after (e + 7) L + grace with the chain unreadable leaves the target unknown (pending, nothing sent); the record it builds PASSes
     check_exercise
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34h.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import copy, importlib.util, json, os, random, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'pv4': 'harness/gametheory/pool_v4.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34h_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
O, X, Y = 'aa11bb22cc33dd44', 'bb22cc33dd44ee55', 'cc33dd44ee55ff66'
E, L, G = 10, 400, 100


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external', 'gt_gate'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34h_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def storage(registered_only=False):
    """pool storage of the DVM PoC epoch (boosted run, all three claimed, rolled at (e + 5) L + grace)."""
    sv = {'ver': 4, 'epochlen': L, 'grace': G, 'cap': 30, 'M': 8, 'beta': 20, 'K': 8, 'inS': 1000000, 'inM': 0, 'outM': 0,
          f'P0_{E}': 100300, f'TW{E}': 2500, f'P{E}': 0, f'Fo{E}': 12036, 's_' + O: 100000, 'since_' + O: 3600, 'ul_' + O: 4400,
          f'mw{E}_{X}': 2006, f'mp{E}_{X}': 0}
    for t, W, w, c in ((O, 1000, 5, 30090), (X, 700, 7, 28084), (Y, 800, 8, 30090)):
        sv['tag_' + t] = 'registered'
        if registered_only and t != O:
            continue
        sv[f'W{E}_{t}'], sv[f'w{E}_{t}'], sv[f'c{E}_{t}'] = W, w, c
    if registered_only:
        sv[f'W{E}_{O}'], sv[f'w{E}_{O}'], sv[f'TW{E}'] = 1000, 5, 1000
    return sv


def parts(Lv, M=8):
    return [Lv // M + (Lv % M if i == 0 else 0) for i in range(M)]


def y1(root):
    PV = mod(root, 'pv4')
    r = PV.rollover_neutrality({O: 1000, X: 700, Y: 800}, {O: 5, X: 7, Y: 8}, [O], 100300, [O, X, Y])
    det = {k: r[k] for k in ('L_act', 'L_cf', 'D', 'need_net', 'amount')}
    gross_ok = all((F := PV.fund_gross(n)) - F * 20 // 100 >= n and (n == 0 or (F - 1) - (F - 1) * 20 // 100 < n)
                   for n in range(0, 3001))
    rng = random.Random(34)
    pot_ok, d_only_short = True, 0
    for _ in range(2000):
        La = rng.randrange(0, 10 ** 6)
        Lc = La + rng.randrange(1, 5000)
        r2 = PV.rollover_neutrality({}, {}, [], 0, [])        # shape only; the need rule itself:
        need = max(Lc - La, 8 * (Lc // 8 - La // 8))
        a, c = parts(La), parts(Lc)
        got = PV.rollover_neutrality({'t': 1}, {'t': 1}, [], Lc, [])   # no claimer: L_act = L_cf = P0 (D 0)
        if got['need_net'] != 0 or r2['need_net'] != 0:
            pot_ok = False
        n = [x + y for x, y in zip(a, parts(need))]
        if any(n[i] < c[i] for i in range(8)):
            pot_ok = False
        nd = [x + y for x, y in zip(a, parts(Lc - La))]
        d_only_short += any(nd[i] < c[i] for i in range(8))
    # the module's own need rule on a case where D alone leaves pot 1..7 short: La % 8 = 7, Lc % 8 = 0
    rr = PV.rollover_neutrality({'o': 2, 'x': 1}, {'o': 1, 'x': 1}, ['o'], 0, [])
    det.update(gross_ok=gross_ok, pot_ok=pot_ok, d_only_short=d_only_short)
    # direct check of the module's need on synthetic L values through a monkey-free path: P0 / claims chosen so that
    # L_act = 15 (15 % 8 = 7) and L_cf = 16 (16 % 8 = 0): o boosted 2x, x external, both claim, no cap
    r3 = PV.rollover_neutrality({'o': 200, 'x': 100}, {'o': 1, 'x': 1}, ['o'], 1000, ['o'], cap=100)
    det['r3'] = {k: r3[k] for k in ('L_act', 'L_cf', 'D', 'need_net')}
    lc, la = r3['L_cf'], r3['L_act']
    ok3 = r3['need_net'] == max(lc - la, 8 * (lc // 8 - la // 8)) and all(
        x + y >= z for x, y, z in zip(parts(la), parts(r3['need_net']), parts(lc))) if lc > la else r3['need_net'] == 0
    det['ok3'] = ok3
    ok = (det['L_act'] == 12036 and det['L_cf'] == 15045 and det['D'] == 3009 and det['need_net'] == 3009
          and det['amount'] == 3761 and gross_ok and pot_ok and d_only_short > 0 and ok3 and rr['need_net'] == 0)
    return ok, det


def lockex(PV, sv, rm=None, checked_h=None, depth=8):
    ep = PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})
    if rm is not None:
        ep['rollover_makewhole'] = rm
        ep['net_external_transfer_atomic'] += rm.get('short_atomic', 0)
    lx = {'pool_version': 4, 'who': None, 'locks': [], 'epochs': [ep], 'periods': 1, 'r4': None, 'source': 'storage',
          'held': [{'who': 'm1', 'label': 'ours', 'amount': 100000, 'tier': None, 'h': 3600, 'unlock_from': 4400,
                    'source': 'storage'}]}
    lx['window'] = {'epochlen': L, 'grace': G, 'checked_h': checked_h if checked_h is not None else (E + 5) * L + G + depth + 10,
                    'depth': depth, 'epochs': [E]}
    lx['neutrality'] = PV.summarize(lx['epochs'])
    return {'run': 'kat', 'network': 'sim', 'lock_exercise': lx}


def y2(root):
    PV = mod(root, 'pv4')
    sv = storage()
    mk = lambda **kw: {**PV.exercise_rollover(sv, E, [O], (E + 5) * L + G, 0, None, L, G), **kw}

    def probs(rec):
        return [p for p in PV.check_exercise(rec) if 'epoch' in p and ('rollover' in p or 'net_external' in p or 'claimer' in p
                                                                         or 'leftover' in p)]
    base = mk()
    full = PV.exercise_rollover(sv, E, [O], (E + 5) * L + G, base['amount'], 'ab' * 32, L, G)
    det = {'amount': base['amount'], 'short0': base['short_atomic'], 'required': base['required']}
    det['missing'] = probs(lockex(PV, sv))
    det['unpaid'] = probs(lockex(PV, sv, base))
    det['paid'] = probs(lockex(PV, sv, full))
    det['paid_all'] = PV.check_exercise(lockex(PV, sv, full))
    det['other_pot'] = probs(lockex(PV, sv, {**full, 'fund_epoch': E + 7}))
    det['claimers'] = probs(lockex(PV, sv, {**full, 'claimed': [X[:8], Y[:8]]}))
    det['L_storage'] = probs(lockex(PV, sv, {**full, 'L_storage': 15045}))
    det['req_flip'] = probs(lockex(PV, sv, {**full, 'required': False, 'short_atomic': 0}))
    lh = (E + 7) * L + G
    det['targets'] = (PV.rollover_target(E, lh - 1, L, G), PV.rollover_target(E, lh, L, G), PV.rollover_target(E, None, L, G))
    det['late_pot'] = probs(lockex(PV, sv, {**full, 'rollover_h': lh}))
    det['open'] = probs(lockex(PV, sv, checked_h=(E + 5) * L + G))       # claim window not closed + depth: no duty yet
    sr = storage(registered_only=True)
    # registered-only external: o alone credited, so the leftover is the same in both worlds (W / TW = 1) -> 0 owed;
    # shown on the module: required needs amount > 0, and an external registered makes a > 0 amount required
    rq = PV.rollover_required({'amount': 5, 'operator_boost_weight': 500, 'externals': [], 'externals_registered': 1})
    # R34h-A1-F1: required with no external registered too (an outsider may register after the Fund window)
    rn = PV.rollover_required({'amount': 5, 'operator_boost_weight': 500, 'externals': [], 'externals_registered': 0})
    det['reg_only'] = (rq, rn, PV.epoch_rollover_neutrality(sr, E, [O])['externals_registered'])
    ok = (det['amount'] == 3761 and det['short0'] == 3761 and det['required'] is True
          and any('no rollover make-whole record' in p for p in det['missing'])
          and any('rollover make-whole not paid' in p for p in det['unpaid'])
          and not any('net_external_transfer_atomic' in p for p in det['unpaid'])
          and det['paid'] == [] and det['paid_all'] == []
          and any('unreachable' in p for p in det['other_pot']) and any('fund_amount' in p for p in det['other_pot'])
          and any('claimer' in p for p in det['claimers'])
          and any('leftover storage holds' in p for p in det['L_storage'])
          and any('required False != recomputed True' in p for p in det['req_flip'])
          and det['targets'] == (E + 6, lh // L + 1, E + 6) and any('is not the pot Rollover' in p for p in det['late_pot'])
          and det['open'] == [] and det['reg_only'] == (True, True, 2))
    return ok, det


class FakeRun:
    def __init__(self):
        self.state = {}

    def save(self):
        pass


def fund_apply(sv, f, dero):
    """gt_pool_v4.bas Fund(f) as storage sees it: inS += dero; the net after the 20 % burn spread over the 8 pots
    from f (pot f also net % 8), into P<f + i> and Fs<f + i>."""
    sv = dict(sv, inS=int(sv.get('inS', 0)) + dero)
    net = dero - dero * 20 // 100
    for i in range(8):
        a = net // 8 + (net % 8 if i == 0 else 0)
        sv[f'P{f + i}'] = int(sv.get(f'P{f + i}', 0)) + a
        sv[f'Fs{f + i}'] = int(sv.get(f'Fs{f + i}', 0)) + a
    return sv


def fake_cycle(P, sv, h, revert=False):
    """a PoolCycle over an in-memory chain: every call is one block (topoheights: the state before it, then after it);
    DERO.GetTransaction / GetSC(topoheight) / GetBlockHeaderByTopoHeight answer from that history (R34h-A1-F5: the
    playbook confirms a Fund by its own block's state delta). R34h-A1-F2: the fake call runs gt_cycle.send's
    _on_txid hook right after the wallet answers, as the real send does."""
    c = P.PoolCycle.__new__(P.PoolCycle)
    c.pool_version, c.tags, c.run, c.events, c.calls = 4, {'m1': O}, FakeRun(), [], []
    c.run.state['scids'] = {'pool': 'ee' * 32}
    c.lockex = {'pool_version': 4, 'who': None, 'locks': [], 'epochs': [], 'periods': 1, 'r4': None, 'source': 'storage'}
    c._sv, c._h, c._revert = sv, h, revert
    c._hist, c._txtopo, c._txcount = [dict(sv)], {}, {}
    c.vars = lambda key: (c._sv, 0)
    c.height = lambda: c._h
    c.ev = lambda name, **kw: c.events.append((name, kw))

    def call(n, key, entry, args=(), dero=0, asset=None):
        vals = [a.get('value') if isinstance(a, dict) else a for a in args]
        c.calls.append((n, entry, vals, dero))
        txid = f'{len(c.calls):02d}' * 32
        hook = getattr(c, '_on_txid', None)
        if hook is not None:
            hook(txid)
        c._hist.append(dict(c._sv))                       # the state the including block executed on
        if not c._revert and entry == 'Fund':
            c._sv = fund_apply(c._sv, int(vals[0]), dero)
        c._hist.append(dict(c._sv))                       # the state after it
        c._txtopo[txid] = len(c._hist) - 1
        return txid
    c.call = call

    def daemon(m, p=None):
        p = p or {}
        if m == 'DERO.GetTransaction':
            t = c._txtopo.get(p['txs_hashes'][0])
            return {'txs': [{'in_pool': False, 'block_height': t, 'valid_block': 'x'} if t is not None else {}]}
        if m == 'DERO.GetSC':
            t = int(p['topoheight'])
            if t >= len(c._hist) and c._chain_unreadable:
                raise RuntimeError('fake node: state at topoheight unreadable')
            st = c._hist[t] if 0 <= t < len(c._hist) else chain_view(t)
            return {'valuesstring': [str(st[k]) if k in st else 'NOT AVAILABLE err: leaf not found' for k in p['keysstring']]}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': {'txcount': c._txcount.get(int(p['topoheight']), 1), 'height': int(p['topoheight'])}}
        return {}
    c.daemon = daemon
    c.topoheight = lambda: 10 ** 6
    # R34h-A2-F1/F2: the chain at a LARGE topoheight t (fake: topoheight = height) for the Rollover search: the current
    # storage, except that before roll[e] = (height, left) Fo<e> is absent and P<e> still holds left
    c._roll = {int(k[2:]): ((int(k[2:]) + 5) * L + G, int(v)) for k, v in sv.items() if k[:2] == 'Fo' and k[2:].isdigit()}
    c._chain_unreadable = False

    def chain_view(t):
        st = dict(c._sv)
        for e_, (at, left) in c._roll.items():
            if t < at:
                st.pop(f'Fo{e_}', None)
                st[f'P{e_}'] = left
        return st
    c.wallet = lambda n, m, p=None: {'entries': []}
    return c


def y3(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    sv = storage()
    h = (E + 5) * L + G + P.MW_FINAL_DEPTH + 10
    det = {}
    c = fake_cycle(P, sv, h)
    c.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    c.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    a1 = P.PoolCycle.rollover_makewhole_pass(c)
    a2 = P.PoolCycle.rollover_makewhole_pass(c)
    ep = c.lockex['epochs'][0]
    det.update(attached=(a1, a2), calls=[(n, en, args, d) for n, en, args, d in c.calls], net=ep['net_external_transfer_atomic'],
               rm={k: ep['rollover_makewhole'].get(k) for k in ('amount', 'paid', 'fund_epoch', 'short_atomic')})
    rec = {'run': 'kat', 'network': 'sim', 'lock_exercise': dict(c.lockex, held=[{'who': 'm1', 'label': 'ours', 'amount': 100000,
           'tier': None, 'h': 3600, 'unlock_from': 4400, 'source': 'storage'}],
           window={'epochlen': L, 'grace': G, 'checked_h': h, 'depth': P.MW_FINAL_DEPTH, 'epochs': [E]})}
    rec['lock_exercise']['neutrality'] = PV.summarize(rec['lock_exercise']['epochs'])
    det['check'] = [p for p in PV.check_exercise(rec) if 'epoch' in p]
    # a reverted Fund: inS unchanged -> not paid, resent next pass; the short counted once over the passes
    r = fake_cycle(P, sv, h, revert=True)
    r.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    r.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    P.PoolCycle.rollover_makewhole_pass(r)
    n1 = r.lockex['epochs'][0]['net_external_transfer_atomic']
    P.PoolCycle.rollover_makewhole_pass(r)
    n2 = r.lockex['epochs'][0]['net_external_transfer_atomic']
    det['revert'] = (len(r.calls), n1, n2, r.lockex['epochs'][0]['rollover_makewhole']['paid'])
    # rolled by someone else, seen only after (e + 7) L + grace, the chain UNREADABLE: the target is not known ->
    # pending, nothing sent (R34h-A2-F2: with the chain readable the height comes from it: test_gt_pool_r34h_a2 C2)
    late = (E + 7) * L + G + 5
    u = fake_cycle(P, sv, late)
    u._chain_unreadable = True
    u.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    P.PoolCycle.rollover_makewhole_pass(u)
    det['late_unknown'] = (len(u.calls), 'rollover_makewhole' in u.lockex['epochs'][0],
                           [n for n, _ in u.events if n == 'rollover_makewhole_pending'][:1])
    # rolled by someone else, seen before (e + 7) L + grace: the target is e + 6 for certain
    k = fake_cycle(P, sv, h)
    k.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    P.PoolCycle.rollover_makewhole_pass(k)
    det['seen_early'] = [(en, args, d) for _, en, args, d in k.calls]
    # the claim path: makewhole_window (after a claim) runs the pass too
    w = fake_cycle(P, sv, h)
    w.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    w.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    P.PoolCycle.makewhole_window(w)
    det['window_pass'] = [(en, args, d) for _, en, args, d in w.calls]
    # a Fund recorded before its send, fresh (no txid yet, < MW_SEND_STALE blocks): in flight, never sent twice
    q = fake_cycle(P, sv, h)
    q.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    q.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    q.run.state['rollover_mw'] = {str(E): {'txid': None, 'h': h - 5, 'amount': 0, 'fund_amount': 3761,
                                           'rollover_h': (E + 5) * L + G, 'fund_epoch': E + 6, 'payer': 'm1'}}
    P.PoolCycle.rollover_makewhole_pass(q)
    det['in_flight'] = len(q.calls)
    import inspect
    det['main_calls'] = 'PoolCycle.rollover_makewhole_pass(c)' in inspect.getsource(P.main)
    ok = (det['window_pass'] == [('Fund', [E + 6], 3761)] and det['main_calls'] and det['attached'] == ([E], [E]) and det['calls'] == [('m1', 'Fund', [E + 6], 3761)] and det['net'] == 0
          and det['rm'] == {'amount': 3761, 'paid': 3761, 'fund_epoch': E + 6, 'short_atomic': 0} and det['check'] == []
          and det['revert'] == (2, 3761, 3761, 0) and det['late_unknown'] == (0, False, ['rollover_makewhole_pending'])
          and det['seen_early'] == [('Fund', [E + 6], 3761)] and det['in_flight'] == 0)
    return ok, det


KATS = [('Y1', y1), ('Y2', y2), ('Y3', y3)]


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
    ('pv4', "    need = max(D, M * (Lc // M - La // M)) if D > 0 and M > 0 else 0\n",
     "    need = D if D > 0 and M > 0 else 0\n", 'Y1: need_net = D alone (a later pot stays short)'),
    ('pv4', "    F = -(-need * 100 // (100 - beta))\n    while F - F * beta // 100 < need:\n",
     "    F = need\n    while False:\n", 'Y1: the Fund is not grossed up for the burn'),
    ('pv4', "    while F > 1 and (F - 1) - (F - 1) * beta // 100 >= need:\n", "    while False:\n",
     'Y1: the Fund is not the least deposit that covers the need'),
    ('pv4', "    cl = sorted(t for t in W if t in set(claimed or ()))\n", "    cl = sorted(W)\n",
     'Y2: every credited tag counted as a claimer'),
    ('pv4', "            P += rp\n            net += rs\n", "            P += rp\n", 'Y2: the rollover short is not counted in net'),
    ('pv4', "            P.append(f'{tag}: claim window closed by height", "            pass  # P.append(f'{tag}: claim window closed by height",
     'Y2: a closed epoch without its rollover record passes'),
    ('pv4', "        if f < s:\n", "        if False:\n", 'Y2: a Fund into an earlier pot counts as paid'),
    ('pv4', "    if iv(rm.get('L_storage'), -1) != r['L_act']:\n", "    if False:\n",
     'Y2: a claimer set storage contradicts passes'),
    ('pv4', "    if rollover_h is None or iv(rollover_h) < (iv(e) + 7) * L + g:\n", "    if True:\n",
     'Y3/Y2: a late Rollover still targeted at e + 6'),
    ('pool', "    return 'landed' if ok else 'reverted'\n", "    return 'landed'\n", 'Y3: a reverted Fund counted as paid'),
    ('pool', "        if state in ('pending', 'unknown'):\n", "        if False:\n", 'Y3: a Fund in flight is sent again'),
    ('pool', "            base = int(x.get('net_external_transfer_atomic') or 0) - int(old.get('short_atomic') or 0)\n",
     "            base = int(x.get('net_external_transfer_atomic') or 0)\n", 'Y3: the short accumulates over passes'),
    ('pool', "        return int(h) if int(h) < (e + 7) * L + g else None\n", "        return int(h)\n",
     'Y3: a Rollover seen late is assumed to have fed e + 6'),
    ('pool', "                PoolCycle.rollover_makewhole_pass(c)\n", "                pass\n",
     'Y3: the main loop never runs the rollover make-whole pass'),
    ('pool', "        PoolCycle.rollover_makewhole_pass(self)        # R34g-A3-F1", "        pass  # R34g-A3-F1",
     'Y3: makewhole_window (the claim path) never runs the rollover make-whole pass'),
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
    print(f'r34h pool rollover make-whole KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
