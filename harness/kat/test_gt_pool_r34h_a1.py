#!/usr/bin/env python3
"""test_gt_pool_r34h_a1.py — R34h closure round 3 fix 1 (contracts/pool): regressions for the independent audit
R34h-A1-F1..F5 on the pool tooling's rollover make-whole (gt_pool_v4.bas and every deployed contract unchanged).
In-memory only (the fake chain of test_gt_pool_r34h.fake_cycle: one block per call, GetSC by topoheight); nothing is
sent, no RPC.
  B1 (F1) the auditor's A1: an epoch holding only our tags (o1 boosted, o2 not), no external registered: the pass
     right after the claim window sends Fund(e + 6) of 12,499 (required although externals_registered 0); after an
     outsider registers at (e + 8) L + 10 nothing more is sent, short 0, and the record PASSes check_exercise; the
     outsider's 25 % share of pots e + 8 .. e + 13 is restored (each pot >= its counterfactual part)
  B2 (F3) the auditor's A2: the first pass at (e + 7) L - 10 (after the Fund(e + 6) window) sends Fund(e + 7) of
     fund_gross(8 x 376) = 3,759 and names pot e + 6 unreachable (377 net) in the record; every pot e + 7 .. e + 13 gets
     at least its counterfactual gap; at (e + 7) L - 21 (the last height inside the window) Fund(e + 6) of the full
     3,761 goes; past (e + 14) L nothing is reachable (no Fund, the whole gap named); check_exercise FAILs the
     partial record naming the unreachable pots (the loss stays visible); deposit_precheck refuses a Fund whose
     spread would pass the 10^13 pot cap
  B3 (F4) gt_pool_close.Close.rollover_makewhole_pass (the auditor's A3 storage: direct escrow full, makewhole_due
     empty, rollover 3,761 owed): without --cycle-run it sends nothing and reports the epoch due, and open_duties
     (main's exit-3 predicate) is non-empty; with --cycle-run none it sends Fund(e + 6) 3,761 once (a second pass
     sends nothing) and nothing stays due; a cycle run state with the Fund confirmed -> nothing sent, nothing due; a
     cycle run state with an unconfirmed Fund -> nothing sent, due
  B4 (F2) the auditor's A4 through the REAL gt_cycle.Cycle.call / send: the Fund lands, then confirm_wait raises; the
     txid was persisted by send's _on_txid hook, so MW_SEND_STALE blocks later the pass finds it landed: exactly one
     Fund, paid 3,761. A wallet transfer RPC that fails after the wallet sent the tx (txid never returned): the
     MW_SEND_STALE-late pass finds the tx in the payer wallet's own outgoing entries -> still exactly one Fund
  B5 (F5) our Fund reverts while a sponsor's Fund of >= amount lands in another block during our call: not counted
     (the pass checks our own block's inS / Fs<f> delta), resent on the next pass, paid only once ours lands; a
     same-block foreign Fund into other pots (inS raised, Fs<f> not by our part) is not counted either; the
     same-block limit (ACCEPTED R34h-A1-F5-SB) is bounded: it needs txcount > 1 in our block and the record says so
     (confirm 'block-shared:<n>')
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34h_a1.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, os, shutil, sys, tempfile, uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent.parent
_sp = importlib.util.spec_from_file_location('k34h_base', ROOT / 'harness/kat/test_gt_pool_r34h.py')
K = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(K)          # sets GT_HOME / GT_WALLETS / DERO_RECORD_OUTBOX under its own temp dir
E, L, G, O, X, Y = K.E, K.L, K.G, K.O, K.X, K.Y
O2 = 'dd44ee55ff660011'
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'pv4': 'harness/gametheory/pool_v4.py', 'close': 'playbooks/gt_pool_close.py',
         'cycle': 'playbooks/gt_cycle.py'}
TMP = K.TMP


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external', 'gt_gate'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34ha1_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def ours_only_storage():
    """the auditor's A1 epoch: o1 boosted (w 2, W 400 = weight 200), o2 unboosted (w 8, W 800); P0 100,000; both
    claim; rolled at (E + 5) L + G."""
    P0 = 100000
    sv = {'ver': 4, 'epochlen': L, 'grace': G, 'cap': 30, 'M': 8, 'beta': 20, 'K': 8, 'inS': 1000000, 'inM': 0, 'outM': 0,
          f'P0_{E}': P0, f'TW{E}': 1200, 's_' + O: 100000, 'since_' + O: 3600, 'ul_' + O: 4400}
    for t, W, w in ((O, 400, 2), (O2, 800, 8)):
        sv['tag_' + t] = 'registered'
        sv[f'W{E}_{t}'], sv[f'w{E}_{t}'] = W, w
        sv[f'c{E}_{t}'] = min(P0 * W // 1200, P0 * 30 // 100)
    sv[f'Fo{E}'] = P0 - sv[f'c{E}_{O}'] - sv[f'c{E}_{O2}']
    sv[f'P{E}'] = 0
    return sv


def roll_into(sv, e, s, left):
    """Rollover(e) spreads `left` into the 8 pots from s (spread 30-75, Fr counters): the pots' content."""
    sv = dict(sv)
    for i in range(8):
        a = left // 8 + (left % 8 if i == 0 else 0)
        sv[f'P{s + i}'] = int(sv.get(f'P{s + i}', 0)) + a
    return sv


def record_of(P, PV, c, h):
    rec = {'run': 'kat', 'network': 'sim', 'lock_exercise': dict(c.lockex, held=[{'who': 'm1', 'label': 'ours', 'amount': 100000,
           'tier': None, 'h': 3600, 'unlock_from': 4400, 'source': 'storage'}],
           window={'epochlen': L, 'grace': G, 'checked_h': h, 'depth': P.MW_FINAL_DEPTH, 'epochs': [E]})}
    rec['lock_exercise']['neutrality'] = PV.summarize(rec['lock_exercise']['epochs'])
    return rec


def cyc(P, PV, sv, h, epoch_rec=True, **kw):
    c = K.fake_cycle(P, sv, h, **kw)
    if epoch_rec:
        c.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    c.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    return c


def b1(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    sv = ours_only_storage()
    r = PV.epoch_rollover_neutrality(sv, E, [O, O2])
    h1 = (E + 5) * L + G + P.MW_FINAL_DEPTH + 10
    c = K.fake_cycle(P, sv, h1)
    c.tags = {'m1': O, 'm2': O2}
    c.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O, O2], [O])]
    c.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    P.PoolCycle.rollover_makewhole_pass(c)
    det = {'externals_registered': r['externals_registered'], 'amount': r['amount'], 'required': PV.rollover_required(r),
           'calls_h1': [(en, a, d) for _, en, a, d in c.calls]}
    rm = c.lockex['epochs'][0]['rollover_makewhole']
    det['rm_h1'] = {k: rm.get(k) for k in ('required', 'paid', 'short_atomic', 'fund_epoch', 'confirm')}
    det['check_h1'] = [p for p in PV.check_exercise(record_of(P, PV, c, h1)) if 'epoch' in p]
    h2 = (E + 8) * L + 10                               # an outsider registers late (Register has no window)
    c._sv = dict(c._sv, **{'tag_' + X: 'registered', 'rh_' + X: h2})
    c._h = h2
    P.PoolCycle.rollover_makewhole_pass(c)
    rm2 = c.lockex['epochs'][0]['rollover_makewhole']
    det['calls_h2'] = len(c.calls)
    det['rm_h2'] = {k: rm2.get(k) for k in ('required', 'paid', 'short_atomic')}
    det['check_h2'] = [p for p in PV.check_exercise(record_of(P, PV, c, h2)) if 'epoch' in p]
    # every pot e + 6 .. e + 13 holds at least its counterfactual part: rolled L_act + the Fund's net spread vs L_cf
    act = roll_into({}, E, E + 6, r['L_act'])
    got = K.fund_apply(act, E + 6, det['amount'])
    cf = roll_into({}, E, E + 6, r['L_cf'])
    det['pots_ok'] = all(got[f'P{E + 6 + i}'] >= cf[f'P{E + 6 + i}'] for i in range(8))
    ok = (det['externals_registered'] == 0 and det['required'] is True and det['calls_h1'] == [('Fund', [E + 6], 12499)]
          and det['rm_h1'] == {'required': True, 'paid': 12499, 'short_atomic': 0, 'fund_epoch': E + 6, 'confirm': 'block'}
          and det['check_h1'] == [] and det['calls_h2'] == 1 and det['rm_h2'] == {'required': True, 'paid': 12499, 'short_atomic': 0}
          and det['check_h2'] == [] and det['pots_ok'])
    return ok, det


def b2(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    sv = K.storage()
    r = PV.epoch_rollover_neutrality(sv, E, [O])
    h = (E + 7) * L - 10
    c = cyc(P, PV, sv, h)
    P.PoolCycle.rollover_makewhole_pass(c)
    rm = c.lockex['epochs'][0]['rollover_makewhole']
    det = {'calls': [(en, a, d) for _, en, a, d in c.calls],
           'rm': {k: rm.get(k) for k in ('target_epoch', 'fund_epoch', 'fund_amount', 'paid', 'unreachable_net', 'lost_pots',
                                         'short_atomic')}}
    gaps = PV.rollover_pot_gaps(r)
    added = {i: c._sv.get(f'Fs{E + 7 + i}', 0) for i in range(7)}           # pots e + 7 .. e + 13 (gap index 1..7)
    det['gaps'], det['open_ok'] = gaps, all(added[i] >= gaps[i + 1] for i in range(7))
    det['check'] = [p for p in PV.check_exercise(record_of(P, PV, c, h)) if 'epoch' in p]
    c._h = (E + 9) * L                                   # a later pass: confirmed, never sent again
    P.PoolCycle.rollover_makewhole_pass(c)
    det['later_calls'] = len(c.calls)
    w = cyc(P, PV, sv, (E + 7) * L - 21)                 # the last height inside the Fund(e + 6) window
    P.PoolCycle.rollover_makewhole_pass(w)
    det['edge'] = [(en, a, d) for _, en, a, d in w.calls]
    z = cyc(P, PV, sv, (E + 14) * L)                     # every pot e + 6 .. e + 13 closed
    P.PoolCycle.rollover_makewhole_pass(z)
    zr = z.lockex['epochs'][0]['rollover_makewhole']
    det['none_reachable'] = (len(z.calls), zr.get('fund_amount'), zr.get('unreachable_net'), zr.get('short_atomic'))
    capsv = dict(sv, **{f'P{E + 7 + 3}': 10 ** 13 - 10})
    det['potcap'] = PV.deposit_precheck(capsv, 'Fund', h, E + 7, amount=3759)
    ok = (det['calls'] == [('Fund', [E + 7], 3759)]
          and det['rm'] == {'target_epoch': E + 6, 'fund_epoch': E + 7, 'fund_amount': 3759, 'paid': 3759, 'unreachable_net': 377,
                            'lost_pots': [E + 6], 'short_atomic': 377}
          and det['open_ok'] and any('unreachable' in p and str(E + 6) in p for p in det['check'])
          and not any('fund_amount' in p or 'short_atomic' in p for p in det['check'])
          and det['later_calls'] == 1 and det['edge'] == [('Fund', [E + 6], 3761)]
          and det['none_reachable'] == (0, 0, sum(gaps), sum(gaps)) and any('10^13' in p for p in det['potcap']))
    return ok, det


def fake_close(C, P, sv, h, cycle_run=None):
    base = K.fake_cycle(P, sv, h)
    c = C.Close.__new__(C.Close)
    for k in ('run', 'events', 'calls', '_sv', '_h', '_revert', '_hist', '_txtopo', '_txcount', 'vars', 'height', 'ev', 'call',
              'daemon', 'topoheight', 'wallet'):
        setattr(c, k, getattr(base, k))
    c._base = base
    c.a = SimpleNamespace(cycle_run=cycle_run)
    c.owners = lambda: {O: 'm1'}
    c.done_calls, c.refused, c.fee_recs = [], [], []
    c.wait_height = lambda hh, timeout=0: None
    c.run.state['rolled'] = {str(E): {'h': (E + 5) * L + G, 'approx': False, 'txid': 'cd' * 32}}
    return c


def b3(root):
    C, P, PV = mod(root, 'close'), mod(root, 'pool'), mod(root, 'pv4')
    sv = K.storage()
    h = (E + 5) * L + G + P.MW_FINAL_DEPTH + 10
    det = {'makewhole_due': PV.makewhole_due(sv, [O], h)}
    a = fake_close(C, P, sv, h)
    out, due = C.Close.rollover_makewhole_pass(a)
    det['no_flag'] = (len(a._base.calls), [d['epoch'] for d in due], bool(C.open_duties(a._sv, {O: 'm1'}, h, due)))
    b = fake_close(C, P, sv, h, 'none')
    out, due = C.Close.rollover_makewhole_pass(b)
    out2, due2 = C.Close.rollover_makewhole_pass(b)
    det['none'] = ([(en, x, d) for _, en, x, d in b._base.calls], [(o['fund_epoch'], o['paid'], o['short_atomic']) for o in out],
                   due, due2, C.open_duties(b._sv, {O: 'm1'}, h, due2))
    home = Path(os.environ['GT_HOME']) / 'runs'
    for run, ent in (('cyc-paid', {'confirmed': True, 'amount': 3761, 'fund_amount': 3761, 'fund_epoch': E + 6, 'txid': 'ab' * 32}),
                     ('cyc-open', {'txid': 'ac' * 32, 'h': h - 3, 'fund_amount': 3761, 'fund_epoch': E + 6})):
        (home / run).mkdir(parents=True, exist_ok=True)
        (home / run / 'state.json').write_text(json.dumps({'scids': {'pool': 'ee' * 32}, 'rollover_mw': {str(E): ent}}))
    d = fake_close(C, P, sv, h, 'cyc-paid')
    _, dd = C.Close.rollover_makewhole_pass(d)
    det['cycle_paid'] = (len(d._base.calls), dd)
    u = fake_close(C, P, sv, h, 'cyc-open')
    _, du = C.Close.rollover_makewhole_pass(u)
    det['cycle_open'] = (len(u._base.calls), [x['epoch'] for x in du])
    import inspect
    src = inspect.getsource(C.main)
    det['main_runs'] = ('rmw, rdue = c.rollover_makewhole_pass()' in src and 'od = open_duties(sv, c.owners(), h1, rdue, bscan)' in src
                        and "'rollover_makewhole_due_after': rdue" in src)
    ok = (det['main_runs'] and det['makewhole_due'] == [] and det['no_flag'] == (0, [E], True)
          and det['none'][0] == [('Fund', [E + 6], 3761)] and det['none'][1] == [(E + 6, 3761, 0)] and det['none'][2] == []
          and det['none'][3] == [] and det['none'][4] == {}
          and det['cycle_paid'] == (0, []) and det['cycle_open'] == (0, [E]))
    return ok, det


def real_call_cycle(P, sv, h, transfer_fails=False):
    """a fake-chain PoolCycle whose call / send are the REAL gt_cycle.Cycle.call / send: the wallet's transfer lands
    the Fund on the fake chain, wait_tx answers, confirm_wait raises (the auditor's A4); with transfer_fails the
    wallet RPC raises on every attempt after it sent the tx once (the txid never comes back). The fake wallet keeps
    the r34 INF-G5 idempotency_key contract: a retry under the same key is never a second tx."""
    c = cyc(P, None, sv, h, epoch_rec=False)
    del c.call                                            # the class's (gt_cycle.Cycle) call
    c.gas_cache, c.bh_of, c.fees, c._unresolved = {}, {}, [], []
    c.gas_estimate = lambda n, scid, p: None
    c.balance = lambda n, scid=None: 0
    c.addr, c.names = {'m1': 'addr-one', 'm2': 'addr-two'}, ['m1', 'm2']
    c.a, c.t0 = SimpleNamespace(run_id='kat'), 0
    c.fee_of = lambda n, t: 100
    c.out_entries = []
    c.sent_txs = []

    keys = {}

    def wallet(n, m, p=None):
        if m == 'transfer' and p.get('idempotency_key') in keys:
            if transfer_fails:
                raise RuntimeError('wallet transfer: connection reset')
            return {'txid': keys[p['idempotency_key']]}
        if m == 'transfer':
            args = {a['name']: a['value'] for a in p['sc_rpc']}
            dero = int(p['transfers'][0]['burn'])
            txid = f'{len(c.sent_txs) + 1:02d}' * 32
            c.sent_txs.append((args.get('entrypoint'), int(args.get('e')), dero))
            c._hist.append(dict(c._sv))
            c._sv = K.fund_apply(c._sv, int(args['e']), dero)
            c._hist.append(dict(c._sv))
            c._txtopo[txid] = len(c._hist) - 1
            c.out_entries.append({'txid': txid, 'burn': dero, 'incoming': False, 'topoheight': len(c._hist) - 1})
            keys[p.get('idempotency_key')] = txid
            if transfer_fails:
                raise RuntimeError('wallet transfer: connection reset')
            return {'txid': txid}
        if m == 'GetTransfers':
            return {'entries': list(c.out_entries)}
        return {}
    c.wallet = wallet
    c.wait_tx = lambda txid, timeout=0: {'block_height': c._txtopo.get(txid)}

    def confirm_wait(n, txid):
        raise RuntimeError('wait_height timeout in confirm_wait')
    c.confirm_wait = confirm_wait
    return c


def b4(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    import time as _t
    P.gt_cycle.time = SimpleNamespace(sleep=lambda s: None, time=_t.time)     # send's retry pauses, not their logic
    sv = K.storage()
    h = (E + 5) * L + G + P.MW_FINAL_DEPTH + 10
    det = {}
    for name, fails in (('confirm_wait', False), ('transfer_rpc', True)):
        c = real_call_cycle(P, sv, h, transfer_fails=fails)
        c.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
        errs = []
        for i, hh in enumerate((h, h + P.MW_SEND_STALE + 1, h + 3 * P.MW_SEND_STALE)):
            c._h = hh
            try:
                P.PoolCycle.rollover_makewhole_pass(c)
            except RuntimeError as ex:
                errs.append(str(ex)[:60])
            if i == 0:
                st1 = dict(c.run.state['rollover_mw'][str(E)])
        err = errs[0] if errs else None
        rm = c.lockex['epochs'][0].get('rollover_makewhole') or {}
        det[name] = {'err': err, 'errors': len(errs), 'txid_after_crash': bool(st1.get('txid')), 'sent': c.sent_txs, 'inS_delta': c._sv['inS'] - sv['inS'],
                     'rm': {k: rm.get(k) for k in ('paid', 'short_atomic')}}
    one = [('Fund', E + 6, 3761)]
    ok = (det['confirm_wait']['errors'] == 1 and det['transfer_rpc']['errors'] == 1 and det['confirm_wait']['err'] is not None and det['confirm_wait']['txid_after_crash'] is True
          and det['confirm_wait']['sent'] == one and det['confirm_wait']['inS_delta'] == 3761
          and det['confirm_wait']['rm'] == {'paid': 3761, 'short_atomic': 0}
          and det['transfer_rpc']['err'] is not None and det['transfer_rpc']['txid_after_crash'] is False
          and det['transfer_rpc']['sent'] == one and det['transfer_rpc']['rm'] == {'paid': 3761, 'short_atomic': 0})
    return ok, det


def b5(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    sv = K.storage()
    h = (E + 5) * L + G + P.MW_FINAL_DEPTH + 10
    det = {}
    # ours reverts; a sponsor's Fund(e + 6) of 5,000 lands in ANOTHER block while our call waits
    c = cyc(P, PV, sv, h, revert=True)
    real = c.call

    def call(n, key, entry, args=(), dero=0, asset=None):
        tx = real(n, key, entry, args, dero, asset)
        c._sv = K.fund_apply(c._sv, E + 6, 5000)          # the sponsor's block, after ours
        c._hist.append(dict(c._sv))
        return tx
    c.call = call
    P.PoolCycle.rollover_makewhole_pass(c)
    rm = c.lockex['epochs'][0]['rollover_makewhole']
    det['foreign_other_block'] = (len(c.calls), rm['paid'], rm['short_atomic'], str(E) in c.run.state.get('rollover_mw', {}))
    c._revert, c.call = False, real
    P.PoolCycle.rollover_makewhole_pass(c)
    rm = c.lockex['epochs'][0]['rollover_makewhole']
    det['resent'] = (len(c.calls), rm['paid'], rm['short_atomic'], rm['confirm'])
    # ours reverts; in the SAME block a foreign Fund(e + 8) of 5,000 raises inS but not Fs<e + 6> by our part
    s2 = cyc(P, PV, sv, h, revert=True)
    r2 = s2.call

    def call2(n, key, entry, args=(), dero=0, asset=None):
        tx = r2(n, key, entry, args, dero, asset)
        s2._sv = K.fund_apply(s2._sv, E + 8, 5000)
        s2._hist[-1] = dict(s2._sv)                     # in our block
        s2._txcount[s2._txtopo[tx]] = 2
        return tx
    s2.call = call2
    P.PoolCycle.rollover_makewhole_pass(s2)
    det['foreign_same_block_other_pots'] = (s2.lockex['epochs'][0]['rollover_makewhole']['paid'],
                                            str(E) in s2.run.state.get('rollover_mw', {}))
    # the ACCEPTED same-block limit: a foreign Fund(e + 6) >= ours in our block is taken as ours, and the record says so
    s3 = cyc(P, PV, sv, h, revert=True)
    r3 = s3.call

    def call3(n, key, entry, args=(), dero=0, asset=None):
        tx = r3(n, key, entry, args, dero, asset)
        s3._sv = K.fund_apply(s3._sv, E + 6, 5000)
        s3._hist[-1] = dict(s3._sv)
        s3._txcount[s3._txtopo[tx]] = 2
        return tx
    s3.call = call3
    P.PoolCycle.rollover_makewhole_pass(s3)
    rm3 = s3.lockex['epochs'][0]['rollover_makewhole']
    det['same_block_limit'] = (rm3['paid'], rm3['confirm'])
    ok = (det['foreign_other_block'] == (1, 0, 3761, False) and det['resent'] == (2, 3761, 0, 'block')
          and det['foreign_same_block_other_pots'] == (0, False) and det['same_block_limit'] == (3761, 'block-shared:2'))
    return ok, det


KATS = [('B1', b1), ('B2', b2), ('B3', b3), ('B4', b4), ('B5', b5)]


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
    ('pv4', "    return iv(r.get('amount')) > 0 and iv(r.get('operator_boost_weight')) > 0\n",
     "    return iv(r.get('amount')) > 0 and iv(r.get('operator_boost_weight')) > 0 and \\\n"
     "        bool(r.get('externals') or r.get('external_credited') or iv(r.get('externals_registered')))\n",
     'B1: the make-whole gated on an outsider registered at pass time (R34h-A1-F1)'),
    ('pool', "    f = max(int(part['target_epoch']), (h + PV.FUND_MARGIN) // L)\n", "    f = int(part['target_epoch'])\n",
     'B2: only the pot Rollover fed is ever targeted (R34h-A1-F3)'),
    ('pv4', "    return {'fund_epoch': f, 'need_net': need, 'amount': fund_gross(need, beta), 'unreachable_net': sum(q[:k]),\n",
     "    return {'fund_epoch': f, 'need_net': need, 'amount': fund_gross(need, beta), 'unreachable_net': 0,\n",
     'B2: the unreachable pots are not named (a partial reads as paid)'),
    ('pv4', "    need = M * max(q[k:] or [0])\n", "    need = sum(q[k:])\n", 'B2: the late Fund is sized at the open gaps\' sum (pots short)'),
    ('pv4', "        if M > 0 and any(iv(sv.get(f'P{e + i}')) + net // M + (net % M if i == 0 else 0) > POT_CAP for i in range(M)):\n",
     "        if False:\n", 'B2: a Fund past the 10^13 pot cap is sent (it reverts)'),
    ('close', "            if cyc is None:\n", "            if False:\n", 'B3: close pays without knowing whether the cycle paid'),
    ('close', "            rmw, rdue = c.rollover_makewhole_pass()   # R34h-A1-F4", "            pass  # R34h-A1-F4",
     'B3: close never runs the rollover make-whole'),
    ('close', "    if rollover_due:\n        out['rollover_due']", "    if False:\n        out['rollover_due']",
     'B3: close exits 0 while a rollover make-whole is owed'),
    ('close', "            if (own.get(k) or {}).get('confirmed') or any(x.get('confirmed') for x in theirs):\n",
     "            if (own.get(k) or {}).get('confirmed'):\n", 'B3: a Fund the cycle confirmed is paid again by close'),
    ('cycle', "            if hook is not None:        # R34h-A1-F2", "            if False:        # R34h-A1-F2",
     'B4: gt_cycle.send does not hand the txid out before its waits'),
    ('pool', "    c._on_txid = keep\n", "    c._on_txid = None\n", 'B4: the rollover Fund does not persist its txid before the waits'),
    ('pool', "        found = wallet_fund_txid(c, sent, excl)\n", "        found = None\n",
     'B4: an unreturned txid is taken as never sent (a second Fund)'),
    ('pool', "    ok = a1['inS'] - a0['inS'] >= int(sent['fund_amount']) and \\\n"
             "        a1[f'Fs{f}'] - a0[f'Fs{f}'] >= fund_pot_part(sent['fund_amount'], sv)\n",
     "    ok = int(c.vars('pool')[0].get('inS', 0)) - int(sent.get('in0') or 0) >= int(sent['fund_amount'])\n",
     'B5: the pool-wide inS increase since the send confirms our Fund (the R34h-A1-F5 logic)'),
    ('pool', "        a1[f'Fs{f}'] - a0[f'Fs{f}'] >= fund_pot_part(sent['fund_amount'], sv)\n", "        True\n",
     'B5: the target pot counter is not checked'),
    ('pool', "    sent['confirm'] = 'block' if n <= 1 else f'block-shared:{n}'\n", "    sent['confirm'] = 'block'\n",
     'B5: a shared block is not named in the record (the accepted limit unbounded)'),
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
        for d in K.COPY:
            shutil.copytree(ROOT / d, mroot / d, ignore=shutil.ignore_patterns('__pycache__', '*.html', 'research'))
        for f in K.COPY_FILES:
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
    print(f'r34h-A1 pool rollover make-whole KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
