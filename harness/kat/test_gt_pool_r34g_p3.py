#!/usr/bin/env python3
"""test_gt_pool_r34g_p3.py — R34g closure round 3 (contracts/pool): KATs for the independent audit findings
R34f-P3-F1..F4 on the pool tooling (the contract gt_pool_v4.bas is unchanged). They are the auditor PoCs X1..X3
(r34f_auditor_pool_r3_poc.py, not committed) turned into regressions, plus F4. Inputs: in-memory fakes and the committed
harness/runtime/gt_pool_* records; nothing is fetched, nothing is sent.
  T1 (F1) a relaunch whose stake an earlier process locked (lockex locks [], s_ > 0 in storage): makewhole_window adds the
     storage make-whole epoch 100 (PoC X1: [] before), rebuilds `held` from storage (h = since_, unlock_from = ul_) and
     with it the lock-window epochs 98..100 a fresh Lock covers; setup() on a relaunch fills `held`, sends no Lock;
     check_exercise on a relaunch record (no r4, held) names the missing window epochs instead of stopping at
     'no lock_exercise.r4 field', passes the fully covered record (real makewhole, escrow paid), and still flags a
     record that sent a Lock without r4
  T2 (F2) PoC X2: an outside tag ground to our 8-hex prefix: the record keys both tags by 12-hex labels (two W keys),
     a paid epoch passes check_exercise, an unpaid one is reported 'outside miners short 10000'; a record written the
     old way (merged 8-hex keys) is named ('two tags merged'), a forged 8-hex + 12-hex key pair is a 'tag prefix
     collision'; two tags sharing 12 hex digits get ranked labels '<12-hex>~1' / '~2' (R34g-A1-F2, was ValueError); is_ours keeps AUD-P3 (full tags compared in
     full, distinct 12-hex labels are distinct)
  T3 (F3) PoC X3 on a fake node with topoheight = height + 1 (one side block): anchor_h, inclusion_height (bh_of and
     GetTransaction), proof_h after our proof (prove_call) and setup's lock_h are block HEIGHTS; makewhole_tx_state and
     Cycle.wait_tx measure the confirmation depth topoheight against topoheight
  T4 (F4) labeled_record: 12-hex SCIDs, tag labels joined consistently (tags map == credits keys), a local path refused;
     every committed LABELED harness/runtime/gt_pool_* record passes pool_v4.record_problems; recordfence ingest writes
     a legacy outbox record into the tree with labels (pending then empty), another record byte for byte; pool_ids.resolve
     maps labels back to the private run state's full values (unknown or ambiguous -> unresolved); gt_cycle.pool_scids
     and gt_external.our_tags give full values with the private home and never a label without it; pool_audit
     write_out labels a re-audit record
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34g_p3.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, os, re, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'cycle': 'playbooks/gt_cycle.py', 'audit': 'harness/gametheory/pool_audit.py',
         'pv4': 'harness/gametheory/pool_v4.py', 'ids': 'harness/gametheory/pool_ids.py', 'rf': 'harness/kit/recordfence.py',
         'gx': 'harness/gametheory/gt_external.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts', 'harness/runtime']
COPY_FILES = ['harness/round.json']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34gp3_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
H64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
H16 = re.compile(r'(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])')
NOSC = {'valuesstring': ['NOT AVAILABLE err: key not found']}
OURS, EXT = 'aa11bb22cc33dd44', 'ee55ff6600770088'
L, G, E = 400, 100, 100


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34gp3_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def storage(ext=EXT, P0=100000, since=None, ul=None):
    """epoch E: ours 20 credits boosted (W 4000), external 10 credits unboosted (W 1000), claims open (PoC X1/X2)"""
    sv = {'ver': '4', 'epochlen': str(L), 'grace': str(G), 'cap': '30', f'P{E}': str(P0),
          f'tag_{OURS}': '00' * 33, f'tag_{ext}': '00' * 33, f's_{OURS}': '50000',
          f'W{E}_{OURS}': '4000', f'w{E}_{OURS}': '20', f'W{E}_{ext}': '1000', f'w{E}_{ext}': '10', f'TW{E}': '5000'}
    if since is not None:
        sv[f'since_{OURS}'], sv[f'ul_{OURS}'] = str(since), str(ul)
    return sv


def cycle(p, sv, H, lockex):
    c = p.PoolCycle.__new__(p.PoolCycle)
    c.pool_version, c.ver, c.tags = 4, 4, {'m1': OURS}
    c.vars = lambda key: (sv, 0)
    c.height = lambda: H
    c.evs = []
    c.ev = lambda kind, **k: c.evs.append(kind)
    c.lockex = lockex
    return c


# ───────────────────────────── T1 (F1) ─────────────────────────────
def t1(root):
    p, PV = mod(root, 'pool'), mod(root, 'pv4')
    H = (E + 1) * L + G + 5 + p.MW_FINAL_DEPTH      # R34g-A1-F3: an epoch is final MW_FINAL_DEPTH past its deadline
    det = {}
    # relaunch, no since_/ul_ in storage: the storage make-whole epoch alone (PoC X1: [] before the fix)
    c = cycle(p, storage(), H, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    called = []
    c.makewhole = lambda e: (called.append(e), {'epoch': e})[1]
    det['relaunch_added'] = p.PoolCycle.makewhole_window(c)
    det['relaunch_called'] = list(called)
    # relaunch with since_ / ul_: the held lock rebuilds the lock window 98..100
    since, ul = E * L - 900, E * L + 1100
    c2 = cycle(p, storage(since=since, ul=ul), H, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    c2.makewhole = lambda e: {'epoch': e}
    det['held_added'] = p.PoolCycle.makewhole_window(c2)
    det['held'] = c2.lockex.get('held')
    det['window'] = c2.lockex.get('window')
    # a fresh Lock of this process (unchanged behaviour)
    c3 = cycle(p, storage(), H, {'pool_version': 4, 'who': 'm1', 'epochs': [], 'r4': None,
                                 'locks': [{'who': 'm1', 'h': since, 'tier': 2000, 'unlock_from': ul}]})
    c3.makewhole = lambda e: {'epoch': e}
    det['fresh_added'] = p.PoolCycle.makewhole_window(c3)
    # nothing of ours locked, nothing owed: no window, no record
    sv0 = {k: v for k, v in storage().items() if not k.startswith('s_') and not k.startswith(f'W{E}_{OURS}')}
    sv0[f'W{E}_{OURS}'] = '2000'          # unboosted: W = 100 w
    c4 = cycle(p, sv0, H, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    c4.makewhole = lambda e: {'epoch': e}
    det['idle_added'] = p.PoolCycle.makewhole_window(c4)
    det['idle_window'] = c4.lockex.get('window')
    # check_exercise: a relaunch record with only epoch 100 names 98 and 99; the old code stopped at 'no r4'
    ep100 = PV.exercise_epoch(storage(since=since, ul=ul), E, [OURS], [OURS])
    lx = {'lock_exercise': {'pool_version': 4, 'locks': [], 'held': det['held'], 'epochs': [ep100], 'neutrality': PV.summarize([ep100]),
                            'window': {'epochlen': L, 'grace': G, 'checked_h': H}, 'r4': None}}
    det['relaunch_probs'] = PV.check_exercise(lx)
    lx_sent = json.loads(json.dumps(lx))
    lx_sent['lock_exercise']['locks'] = [{'who': 'm1', 'h': since, 'tier': 2000, 'unlock_from': ul, 'amount': 50000}]
    lx_sent['lock_exercise']['held'] = []
    det['sent_no_r4_probs'] = PV.check_exercise(lx_sent)
    # the full relaunch path with the REAL makewhole: escrow already deposited (mw = owed), so nothing is sent
    svp = storage(since=since, ul=ul)
    owed = PV.epoch_neutrality(svp, E, [OURS])['owed'][EXT]['owed']
    svp[f'mw{E}_{EXT}'], svp['inM'] = str(owed), str(owed)
    c5 = cycle(p, svp, H, {'pool_version': 4, 'who': 'm1', 'locks': [], 'epochs': [], 'r4': None})
    c5.run = types.SimpleNamespace(state={}, save=lambda: None)
    c5.a = types.SimpleNamespace(network='sim')
    c5.call = lambda *a, **k: (_ for _ in ()).throw(AssertionError('nothing may be sent'))
    p.PoolCycle.makewhole_window(c5)
    full = {'lock_exercise': c5.lockex}
    det['full_epochs'] = [x['epoch'] for x in c5.lockex['epochs']]
    det['full_probs'] = PV.check_exercise(full)
    det['owed'] = owed
    # setup() on a relaunch: s_ > 0 -> no Lock sent, held filled from storage
    c6 = cycle(p, storage(since=since, ul=ul), H, {'pool_version': 3, 'who': None, 'locks': [], 'epochs': [], 'periods': 1, 'r4': None})
    c6.pool_version, c6.members, c6.locks = 3, [], {'m1': (50000, None)}
    c6.a = types.SimpleNamespace(network='mainnet', lock_exercise=None, lock_amount=None)
    c6.sent = []
    c6.call = lambda *a, **k: c6.sent.append(a)
    c6.r4 = lambda *a, **k: (_ for _ in ()).throw(AssertionError('no gate for a held stake'))
    c6.note_unlocks = lambda v: []
    p.PoolCycle.setup(c6)
    det['setup_sent'], det['setup_held'] = len(c6.sent), c6.lockex.get('held')
    ok = (det['relaunch_added'] == [E] and det['relaunch_called'] == [E]
          and det['held_added'] == [98, 99, 100] and det['held'] and det['held'][0]['h'] == since
          and det['held'][0]['unlock_from'] == ul and det['held'][0]['source'] == 'storage'
          and det['window']['epochs'] == [98, 99, 100, 101, 102]
          and det['fresh_added'] == [98, 99, 100] and det['idle_added'] == [] and det['idle_window'] is None
          and any('lock window epochs [98, 99]' in x for x in det['relaunch_probs'])
          and not any('r4' in x for x in det['relaunch_probs'])
          and 'no lock_exercise.r4 field' in det['sent_no_r4_probs']
          and any('lock window epochs' in x for x in det['sent_no_r4_probs'])     # the checks go on after 'no r4'
          and det['full_epochs'] == [98, 99, 100] and det['full_probs'] == [] and owed == 10000
          and det['setup_sent'] == 0 and det['setup_held'] and det['setup_held'][0]['h'] == since)
    return ok, det


# ───────────────────────────── T2 (F2) ─────────────────────────────
def t2(root):
    PV = mod(root, 'pv4')
    det = {}
    for name, ext in (('distinct', EXT), ('collision', OURS[:8] + 'ffffffff')):
        for state in ('unpaid', 'paid'):
            sv = storage(ext)
            owed = PV.epoch_neutrality(sv, E, [OURS])['owed'].get(ext, {}).get('owed', 0)     # 0 when ext reads as ours
            paid = {}
            if state == 'paid':
                sv[f'mw{E}_{ext}'], sv['inM'] = str(owed), str(owed)
                paid = {ext: owed}
            ep = PV.exercise_epoch(sv, E, [OURS], [OURS], paid=paid, txids={ext: 'f0' * 32} if paid else {})
            lx = {'lock_exercise': {'pool_version': 4, 'locks': [], 'epochs': [ep], 'neutrality': PV.summarize([ep]),
                                    'r4': {'operator_stake_with_external': 0, 'externals_registered': 0, 'externals_credited': 0,
                                           'label': 'ours', 'ok': True, 'surplus_cap': 10 ** 9, 'amount': 50000,
                                           'externals_in_pool_contracts': 0, 'tier': 2000}}}
            det[f'{name}/{state}'] = {'owed': owed, 'W': ep['W'], 'ours': ep['ours'], 'probs': PV.check_exercise(lx)}
    # a record written the OLD way (8-hex keys: our W overwritten by the external's) and a forged 8 + 12 key pair
    sv = storage(OURS[:8] + 'ffffffff')
    old = PV.exercise_epoch(sv, E, [OURS], [OURS])
    old['W'], old['w'] = {OURS[:8]: 1000}, {OURS[:8]: 10}
    old['ours'], old['external_credited'], old['owed'], old['paid'] = [OURS[:8]], [], {}, {}
    det['old_merged'] = PV.check_exercise({'lock_exercise': {'pool_version': 4, 'locks': [], 'held': [{'who': 'm1'}], 'epochs': [old],
                                                             'neutrality': PV.summarize([old]), 'r4': None}})
    forged = dict(old, W={OURS[:8]: 4000, OURS[:8] + 'ffff': 1000}, w={OURS[:8]: 20, OURS[:8] + 'ffff': 10}, TW=5000)
    det['forged'] = PV.check_exercise({'lock_exercise': {'pool_version': 4, 'locks': [], 'held': [{'who': 'm1'}], 'epochs': [forged],
                                                         'neutrality': PV.summarize([forged]), 'r4': None}})
    try:          # R34g-A1-F2: two tags sharing 12 hex digits get distinct ranked labels (was: ValueError, refused)
        lb = PV.tag_label_map([OURS, OURS[:12] + 'ffff'])
        det['12hex'] = [lb(OURS), lb(OURS[:12] + 'ffff')]
    except ValueError as ex:
        det['12hex'] = str(ex)
    det['is_ours'] = [PV.is_ours(OURS[:8] + 'ffffffff', [OURS]), PV.is_ours(OURS, [OURS]),
                      PV.is_ours(OURS[:8] + 'ffff', [OURS[:12]]), PV.is_ours(OURS[:12], [OURS[:12]]), PV.is_ours(OURS, [OURS[:8]]),
                      PV.is_ours('o1', ['o1']), PV.is_ours('o1', ['o2'])]     # a drill's short names: exact
    D, C = det['distinct/paid'], det['collision/paid']
    ok = (D['probs'] == [] and any('short 10000' in x for x in det['distinct/unpaid']['probs'])
          and C['owed'] == D['owed'] == 10000 and C['probs'] == []
          and sorted(C['W']) == [OURS[:12], OURS[:8] + 'ffff'] and C['ours'] == [OURS[:12]]
          and any('short 10000' in x for x in det['collision/unpaid']['probs'])
          and any('two tags merged' in x for x in det['old_merged'])
          and any('tag prefix collision' in x for x in det['forged'])
          and det['12hex'] == [OURS[:12] + '~1', OURS[:12] + '~2']
          and det['is_ours'] == [False, True, False, True, True, True, False])
    return ok, det


# ───────────────────────────── T3 (F3) ─────────────────────────────
D = 1          # topoheight = height + D (one side block below)


def topo_daemon(info=None, txs=None, sc=None):
    def daemon(m, q=None):
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            t = int(q['topoheight'])
            return {'block_header': {'height': t - D, 'topoheight': t, 'hash': f'{t - D:064x}'}}
        if m == 'DERO.GetTransaction':
            return {'txs': [dict(txs or {})]}
        if m == 'DERO.GetInfo':
            return dict(info or {})
        if m == 'DERO.GetGasEstimate':
            return {'gascompute': 90000, 'gasstorage': 1500}
        if m == 'DERO.GetSC' and sc is not None:
            return sc(q)
        raise KeyError(m)
    return daemon


def t3(root):
    p, cy = mod(root, 'pool'), mod(root, 'cycle')
    det = {}
    c = p.PoolCycle.__new__(p.PoolCycle)
    c.bh_of, c.last_bh = {'tx': 1001}, 1001
    c.daemon = topo_daemon(txs={'block_height': 1001, 'valid_block': 'ab'})
    det['anchor_h'] = p.PoolCycle.anchor_h(c, 'tx')
    det['anchor_last'] = p.PoolCycle.anchor_h(c, 'other')
    det['incl_bh'] = p.PoolCycle.inclusion_height(c, 'tx')
    c.bh_of = {}
    det['incl_gettx'] = p.PoolCycle.inclusion_height(c, 'tx')
    # prove_call: our proof of HP lands at HEIGHT our (topoheight our + D)
    HP, our = 40010, 40013
    st = {'ver': '4', 'epochlen': str(L), 'grace': str(G), f'pr{HP}': '1', f'b{HP}': 'ab' * 32}
    pre = {k: x for k, x in st.items() if k != f'pr{HP}'}
    q = p.PoolCycle.__new__(p.PoolCycle)
    q.evs, q.sent = [], []
    q.daemon = topo_daemon(info={'height': our + 5, 'topoheight': our + 5 + D},
                           sc=lambda a: {'valuesstring': ['1']} if int(a['topoheight']) >= our + D else NOSC)

    def send(n, x, what):
        q.sent.append(what)
        q.bh_of['cd' * 32] = our + D            # GetTransaction block_height: the TOPOHEIGHT
        return 'cd' * 32
    q.send = send
    q.vars = lambda key: ((st if q.sent else pre), 0)
    q.ev = lambda kind, **kw: q.evs.append(kind)
    q.balance, q.fee_of, q.height = (lambda n: 0), (lambda n, t: 1700), (lambda: our + 5)
    q.pool_version, q.ver = 4, 4
    q.a = types.SimpleNamespace(chunks=False)
    q.addr, q.tags = {'m1': 'a'}, {'m1': '00' * 8}
    q.run = types.SimpleNamespace(state={'scids': {'pool': '00' * 32}})
    q.fees, q.proofs, q.proven, q.proof_h, q.bh_of, q.reverted_copies, q.stage_abandoned = [], [], set(), {}, {}, [], []
    p.block_of = lambda c_, hh, ids=(): {'block_header': {'txcount': 1}, 'blob': '00' * 200}
    p.entry_ids_of = lambda c_, hh, en: set()
    p.PoolCycle.prove_call(q, 'm1', 'ProveBlock', HP)
    det['proofs'], det['proof_h'] = len(q.proofs), q.proof_h.get(HP)
    # setup(): a v3 Lock lands at topoheight 3001 = height 3000
    sv = {'ver': '3', 'epochlen': str(L), 'grace': str(G), 'lockh': '400', 'nm': '1'}
    s = p.PoolCycle.__new__(p.PoolCycle)
    s.pool_version, s.ver, s.members, s.tags = 3, 3, [], {'m1': OURS}
    s.locks = {'m1': (50000, None)}
    s.lockex = {'pool_version': 3, 'who': None, 'locks': [], 'epochs': [], 'periods': 1, 'r4': None}
    s.a = types.SimpleNamespace(network='mainnet', lock_exercise=None, lock_amount=None)
    s.vars = lambda key: (sv, 0)
    s.height = lambda: 3010
    s.ev = lambda *a, **k: None
    s.daemon = topo_daemon()
    s.r4 = lambda *a, **k: {'ok': True, 'reasons': [], 'amount': 50000, 'surplus_cap': 10 ** 9}
    s.note_unlocks = lambda v: []

    def call(n, sc_, entry, args=None, dero=0):
        s.last_bh = 3001
        sv[f's_{OURS}'], sv[f'since_{OURS}'] = '50000', '3000'
        return 'ab' * 32
    s.call = call
    p.PoolCycle.setup(s)
    det['lock_h'] = s.lock_h
    # the confirmation depth: tx at topoheight 105, tip height 106 / topoheight 108 (two side blocks): depth 3 = final
    m = p.PoolCycle.__new__(p.PoolCycle)
    m.daemon = topo_daemon(info={'height': 106, 'topoheight': 108}, txs={'block_height': 105, 'valid_block': 'ab'})
    m.height = lambda: 106
    det['mw_state'] = p.PoolCycle.makewhole_tx_state(m, {'txid': 'ab' * 32, 'h': 100})
    w = cy.Cycle.__new__(cy.Cycle)
    w.daemon = m.daemon
    w.height = lambda: 106
    try:
        det['wait_tx'] = (cy.Cycle.wait_tx(w, 'ab' * 32, timeout=1) or {}).get('block_height')
    except RuntimeError as ex:      # 'not final' within the timeout: the depth was misread
        det['wait_tx'] = f'raised: {ex}'
    ok = (det['anchor_h'] == 1000 and det['anchor_last'] == 1000 and det['incl_bh'] == 1000 and det['incl_gettx'] == 1000
          and det['proofs'] == 1 and det['proof_h'] == our and det['lock_h'] == 3000
          and det['mw_state'] == 'final' and det['wait_tx'] == 105)
    return ok, det


# ───────────────────────────── T4 (F4) ─────────────────────────────
SC_POOL, SC_BEACON = '1f' * 32, '2e' * 32
T1_, T2_ = '3d4c5b6a79881706', '3d4c5b6a00000001'      # two of our tags sharing 8 hex digits -> 12-hex labels


def t4(root):
    p, PV, PI, rf = mod(root, 'pool'), mod(root, 'pv4'), mod(root, 'ids'), mod(root, 'rf')
    det = {}
    rec = {'run': 'r', 'network': 'mainnet', 'epoch': 7, 'scids': {'pool': SC_POOL, 'beacon': SC_BEACON},
           'tags': {'m1': OURS, 'm2': T1_, 'm3': T2_}, 'audit': {'credits': {OURS: 3, T1_: 1}, 'problems': [f'tag {OURS}: w 4 vs 2']},
           'calls': [{'txid': 'ab' * 32}]}
    try:
        lab = p.labeled_record(rec)
        det['labeled'] = lab
        det['label_ok'] = (lab['scids'] == {'pool': SC_POOL[:12], 'beacon': SC_BEACON[:12]}
                           and lab['tags'] == {'m1': OURS[:8], 'm2': T1_[:12], 'm3': T2_[:12]}
                           and set(lab['audit']['credits']) == {lab['tags']['m1'], lab['tags']['m2']}
                           and lab['audit']['problems'] == [f'tag {OURS[:8]}: w 4 vs 2'] and lab['calls'][0]['txid'] == 'ab' * 6
                           and not H64.search(json.dumps(lab)) and not H16.search(json.dumps(lab)) and rec['tags']['m1'] == OURS)
    except Exception as ex:  # noqa: BLE001 — a refusal here is a failed KAT, not a crash
        det['label_ok'], det['label_err'] = False, str(ex)[:200]
    try:
        p.labeled_record(dict(rec, note='/' + 'Users/someone/x'))     # a planted local path
        det['path_refused'] = False
    except RuntimeError as ex:
        det['path_refused'] = 'refused' in str(ex)
    # every committed pool record the tooling writes passes the label rule
    bad = {}
    for f in sorted((Path(root) / 'harness/runtime').glob('gt_pool_*.json')):
        if PI.labeled_name(f.name):
            pr = PV.record_problems(json.loads(f.read_text()))
            if pr:
                bad[f.name] = pr
    det['committed_bad'] = bad
    det['committed_n'] = sum(PI.labeled_name(f.name) for f in (Path(root) / 'harness/runtime').glob('gt_pool_*.json'))
    # recordfence: a legacy outbox record with full ids lands in the tree labeled; another record byte for byte
    tree, box = Path(tempfile.mkdtemp(dir=TMP)), Path(tempfile.mkdtemp(dir=TMP))
    raw = json.dumps(rec, indent=1).encode()
    (box / 'harness/runtime').mkdir(parents=True)
    (box / 'harness/runtime/gt_pool_mainnet_20261201T000000.json').write_bytes(raw)
    (box / 'harness/runtime/gt_cycle_mainnet_20261201T000000.json').write_bytes(raw)
    done, _ = rf.ingest(tree, box)
    got = (tree / 'harness/runtime/gt_pool_mainnet_20261201T000000.json').read_text()
    det['ingest'] = {'done': len(done), 'labeled': not H64.search(got) and not H16.search(got),
                     'other_bytes': (tree / 'harness/runtime/gt_cycle_mainnet_20261201T000000.json').read_bytes() == raw,
                     'pending_after': rf.pending(tree, box)}
    # resolve: the private run state knows the full values
    home = Path(tempfile.mkdtemp(dir=TMP))
    (home / 'runs/r1').mkdir(parents=True)
    (home / 'runs/r1/state.json').write_text(json.dumps({'network': 'mainnet', 'scids': {'pool': SC_POOL, 'beacon': SC_BEACON},
                                                         'tags': {'m1': OURS, 'm2': T1_, 'm3': T2_}}))
    lab = PI.label_record(rec)
    r = PI.resolve(lab, 'mainnet', home=home)
    det['resolve'] = {'scids': r['scids'] == rec['scids'], 'tags': r['tags'] == rec['tags'], 'un': r['_unresolved']}
    r0 = PI.resolve(lab, 'mainnet', home=TMP / 'nohome')
    det['resolve_none'] = sorted(r0['_unresolved'])
    (home / 'runs/r2').mkdir(parents=True)
    (home / 'runs/r2/state.json').write_text(json.dumps({'network': 'mainnet', 'scids': {'pool': SC_POOL[:12] + 'ff' * 26}}))
    det['resolve_ambiguous'] = PI.resolve(lab, 'mainnet', home=home)['_unresolved']
    (home / 'runs/r2/state.json').unlink()
    # gt_cycle.pool_scids and gt_external.our_tags over a labeled runtime dir
    cy, gx = mod(root, 'cycle'), mod(root, 'gx')
    rt = Path(tempfile.mkdtemp(dir=TMP))
    (rt / 'gt_pool_mainnet_20261201T000000.json').write_text(json.dumps(lab))
    det['pool_scids_home'] = cy.pool_scids('mainnet', rt, home=home) == sorted([SC_POOL, SC_BEACON])
    det['pool_scids_nohome'] = cy.pool_scids('mainnet', rt, home=TMP / 'nohome')
    det['our_tags_home'] = gx.our_tags([rt], home) == rec['tags']
    # pool_audit write_out: a re-audit record lands in the outbox labeled
    PA = mod(root, 'audit')
    try:
        out = PA.write_out(str(Path(root) / 'harness/runtime/gt_pool_reaudit_kat_e7.json'), json.dumps({'credits': {OURS: 3}, 'scid': SC_POOL}))
        txt = Path(out).read_text()
        det['reaudit'] = {'labeled': not H64.search(txt) and not H16.search(txt), 'credits': json.loads(txt).get('credits')}
    except ValueError as ex:        # refused instead of written labeled
        det['reaudit'] = {'labeled': False, 'credits': None, 'refused': str(ex)[:120]}
    ok = (det['label_ok'] and det['path_refused'] and not det['committed_bad'] and det['committed_n'] >= 25
          and det['ingest']['done'] == 2 and det['ingest']['labeled'] and det['ingest']['other_bytes']
          and det['ingest']['pending_after'] == []
          and det['resolve']['scids'] and det['resolve']['tags'] and det['resolve']['un'] == []
          and det['resolve_none'] == ['scids.beacon', 'scids.pool', 'tags.m1', 'tags.m2', 'tags.m3']
          and det['resolve_ambiguous'] == ['scids.pool']
          and det['pool_scids_home'] and det['pool_scids_nohome'] == [] and det['our_tags_home']
          and det['reaudit']['labeled'] and det['reaudit']['credits'] == {OURS[:8]: 3})
    return ok, {k: v for k, v in det.items() if k != 'labeled'}


KATS = [('T1', t1), ('T2', t2), ('T3', t3), ('T4', t4)]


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
    ('pool', "        wl = list(self.lockex.get('locks') or []) + list(PoolCycle.note_held(self, sv))\n",
     "        wl = list(self.lockex.get('locks') or [])\n", 'T1 F1: a relaunch ignores the stake storage holds (no held window)'),
    ('pool', "        if not wl and not mwe:\n            return []\n", "        if not self.lockex.get('locks'):\n            return []\n",
     'T1 F1: makewhole_window returns [] without a Lock of this process (pre-fix)'),
    ('pool', "        if self.lockex is not None:          # R34f-P3-F1: the stakes an earlier process locked, from storage\n            PoolCycle.note_held(self, sv)\n",
     "", 'T1 F1: setup() on a relaunch leaves held empty'),
    ('pv4', "        if locked or not (held or lx.get('source') == 'storage'):\n", "        if True:\n", "T1 F1: a relaunch record is flagged 'no r4'"),
    ('pv4', "    wl = [x for x in list(locked) + held if", "    wl = [x for x in list(locked) if",
     'T1 F1: check_exercise ignores the held lock window'),
    ('pv4', "        r4 = None\n    else:\n", "        return P\n    else:\n", "T1 F1: check_exercise stops at 'no r4' (pre-fix)"),
    # F2
    ('pv4', "    lb = tag_label_map(set(W)", "    lb = (lambda t: str(t)[:8]) or tag_label_map(set(W)",
     'T2 F2: the record keys tags by 8-hex prefix (pre-fix)'),
    ('pv4', "        if coll:\n            P.append(f'{tag}: tag prefix collision", "        if False:\n            P.append(f'{tag}: tag prefix collision",
     'T2 F2: a label collision is not named'),
    ('pv4', "        if t == o or (n >= 8 and t[:n] == o[:n]):", "        if t[:8] == o[:8]:", 'T2 F2: is_ours compares 8-hex prefixes (AUD-P3 regression)'),
    ('ids', "        out[t] = t[:12] if len(same12) == 1 else f'{t[:12]}~{same12.index(t) + 1}'", "        out[t] = t[:12]",
     'T2 F2: two tags sharing 12 hex digits are merged under one label (R34g-A1-F2)'),
    # F3
    ('pool', "        return PoolCycle.height_of_topo(self, bh.get(txid) or self.last_bh or 0)", "        return int(bh.get(txid) or self.last_bh or 0)",
     'T3 F3: anchor_h is the topoheight (pre-fix)'),
    ('pool', "            return PoolCycle.height_of_topo(self, bh)\n", "            return int(bh)\n",
     'T3 F3: inclusion_height from bh_of is the topoheight'),
    ('pool', "            return PoolCycle.height_of_topo(self, tx['block_height'])", "            return int(tx['block_height'])",
     'T3 F3: inclusion_height from GetTransaction is the topoheight'),
    ('pool', "            self.proof_h[h] = PoolCycle.height_of_topo(self, bh)", "            self.proof_h[h] = bh",
     'T3 F3: exec_h of our proof is the topoheight'),
    ('pool', "                self.lock_h = PoolCycle.height_of_topo(self, getattr(self, 'last_bh', 0)) or self.height()",
     "                self.lock_h = int(getattr(self, 'last_bh', 0) or 0) or self.height()", 'T3 F3: lock_h is the topoheight'),
    ('pool', "            return gt_cycle.tx_state(tx, self.topoheight())", "            return gt_cycle.tx_state(tx, self.height())",
     'T3 F3: a make-whole depth compares a height with a topoheight'),
    ('cycle', "                topo = self.topoheight()\n", "                topo = self.height()\n",      # R34f: wait_tx reads the topoheight once (stall rule)
     'T3 F3: wait_tx compares a height with a topoheight'),
    # F4
    ('pool', "    out = _pool_ids().label_record(rec)\n", "    out = rec\n", 'T4 F4: records are written with full ids (pre-fix)'),
    ('rf', "    return _PI[0].label_bytes(raw) if _PI[0].labeled_name(rel) else raw", "    return raw",
     'T4 F4: ingest copies a legacy outbox record with full ids into the tree'),
    ('cycle', "if v and _re.fullmatch(r'[0-9a-f]{64}', str(v))}", "if v}", 'T4 F4: pool_scids lists 12-hex prefixes'),
    ('gx', "        tags.update(PI.resolve(r, 'mainnet', home=gt_home, records=recs).get('tags') or {})",
     "        tags.update(r.get('tags') or {})", 'T4 F4: our_tags returns labels (no private resolution)'),
    ('audit', "        text = PI.label_text(text)\n", "", 'T4 F4: a re-audit record is written with full tags'),
    ('ids', "        full = str(v) if re.fullmatch(r'[0-9a-f]{64}', str(v)) else _one(v, sc)",
     "        full = str(v) if re.fullmatch(r'[0-9a-f]{64}', str(v)) else next(iter(x for x in sc if x.startswith(str(v))), None)",
     'T4 F4: an ambiguous SCID prefix resolves to a guess'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:1200]}")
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
    print(f'r34g pool audit-p3 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
