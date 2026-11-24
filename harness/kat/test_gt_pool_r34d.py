#!/usr/bin/env python3
"""test_gt_pool_r34d.py — R34d closure round 2 fix 1 (contracts/pool): KATs for the tooling side of the R34d independent
audit round 1 findings on gt_pool v4 (AUD-P1..P7; the contract side is dvm/r34d_pool_r1_test.go). Planted source
mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  PD1 AUD-P1: STAGE_PROVABLE_TX is the every-shape minimum 5,043 (dvm TestR34dPoolR1StagedEveryShape): stage_calls
      stages a 5,043-tx block and refuses 5,044 before any Stage is paid
  PD2 AUD-P2: the playbook's epoch audit (PoolCycle.audit) on the committed DVM sim pre-flight state with a registered
      outsider that was credited, locked and unlocked (tag ..01, its events NOT in our history) PASSes: every tag is
      audited, our history is scoped to our tags, the outsider is weighed from storage with the snapshot rule; the
      pre-fix call (our members only, unscoped history) FAILs on the same state; a tampered outsider W still FAILs;
      an outsider with an open lock (..04) PASSes and an lkb 1 atomic short of our replayed sum + its lock FAILs
  PD3 AUD-P3: is_ours compares 16-hex tags in full: an outsider whose tag shares our 8-hex prefix is external
      (external_registered, operator_stake, neutrality); an 8-hex record prefix still matches (record recomputation)
  PD4 AUD-P4: ('pool', 'Late') and ('pool', 'Stage') are estimated per call (estimate_key None): a Late estimated at
      129 then 296 storage gas is sent with storage_fee(296) = 600, never the cached first estimate
  PD5 AUD-P5: a staged proof is priced as its Stage parts at storage_fee(18,094) = 20,000 each plus the ProveS
      (proof_price); proof_spent adds the Stage fees prove_call records in the proof (stage_fees); both follow modes
      budget with them, so a 6,048-tx staged proof (33 parts) is refused by the GT-B34 fees-per-credit cap
  PD6 AUD-P7: deposit_precheck covers Register (fee, not registered, tag rule) and Lock (tier, registered, 10^13), an
      anonymous Register / Lock is always refused (SIGNER() zero: it always reverts and keeps the deposit, L12), and
      gt_pool_cycle / gt_pool_close run the check before every v4 Register and Lock
R34d closure round 2 fix 2: the tooling side of the independent audit round 2 (R2-A, R2-C, R2-D, R2-E; the contract side
is dvm/r34d_pool_r2_test.go):
  PD7  R2-A: stage_stop stops a staged proof before any call once pr<h> exists ('proven') or the calls left cannot
       land in the proof window ('window'); prove_call re-reads storage before EVERY Stage and the ProveS: another
       member's proof after part 1 of 3 leaves 1 Stage sent, 1 DropStage, no ProveS, h proven, no exception; a window
       that cannot be met sends nothing and raises; the normal path sends 3 Stage + ProveS; proof_spent counts the
       abandoned Stage fees
  PD8  R2-E: PoolCycle.prove walks back to the epoch's first block e * L (anchor at offset 7, depth 50: offsets 0..7)
  PD9  R2-D: late() on v4 sends no Late for a tag registered after h + grace (rh_ = h + 300, grace 100): late_refused,
       nothing reported done; a tag registered at h + 50 is sent and reported
  PD10 R2-C: lock_window / window_due cover every epoch the lock boosts ((h + L) // L .. (unlock_from - 1) // L); claim() of the measured epoch
       runs makewhole_window, which pays the outsider of an UNMEASURED epoch (11: owed 10,000) and only owed - mw where
       a deposit exists (13: 6,000), once; check_exercise PASSes the covering record and FAILs it without epoch 11 or
       without the window
  PD11 R2-C: gt_pool_close.makewhole_pass deposits owed - mw for every owed epoch of storage (makewhole_due) before the
       Unlocks, confirms mw grew, and main() runs it; the v4 decomposition counts the escrow inM - outM
All inputs are forged in memory or read from the committed records; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_pool_r34d.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import ast, copy, importlib.util, json, os, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'cycle': 'playbooks/gt_cycle.py', 'pool': 'playbooks/gt_pool_cycle.py', 'close': 'playbooks/gt_pool_close.py',
         'pv4': 'harness/gametheory/pool_v4.py', 'audit': 'harness/gametheory/pool_audit.py', 'status': 'harness/gametheory/gt_status.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json', 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34d_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
PREFLIGHT = 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json'


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'pool_v4', 'pool_audit', 'gt_pool_close', 'sizing', 'gt_status'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pd34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _fn_src(path, cls, name):
    t = Path(path).read_text()
    for n in ast.walk(ast.parse(t)):
        if cls is None and isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(t, n)
        if isinstance(n, ast.ClassDef) and n.name == cls:
            for f in n.body:
                if isinstance(f, ast.FunctionDef) and f.name == name:
                    return ast.get_source_segment(t, f)
    return ''


def pd1(root):
    p = mod(root, 'pool')
    n = p.STAGE_PROVABLE_TX
    raw = (b'\x01' * (32 * 5044 + 700)).hex()
    okn = p.stage_calls(5000, 5043, raw, 'ProveBlock')
    try:
        p.stage_calls(5000, 5044, raw, 'ProveBlock')
        refused = False
    except ValueError:
        refused = True
    ok = n == 5043 and okn[-1][0] == 'ProveS' and refused
    return ok, {'bound': n, 'refused_5044': refused}


def _preflight(root):
    d = json.loads((Path(root) / PREFLIGHT).read_text())
    ai = d['audit_input']
    blocks = {int(h): b for h, b in ai['blocks'].items()}
    gb = lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}}   # noqa: E731
    tags = sorted(k[4:] for k in ai['storage'] if k.startswith('tag_'))
    return ai, gb, tags


def pd2(root):
    p, PA = mod(root, 'pool'), mod(root, 'audit')
    ai, gb, tags = _preflight(root)
    out = tags[0]                     # ..01: credited in the epoch, locked at 40000, unlocked at 42000 (an outsider here)
    ours = tags[1:]
    names = {f'm{i}': t for i, t in enumerate(ours)}
    by_tag = {t: n for n, t in names.items()}
    locks = [{'who': by_tag[x['member']], 'h': x['h'], 'amount': x['value'], 'tier': x['T']}
             for x in ai['history']['events'] if x['member'] in by_tag and x['kind'] == 'lock']

    class F:
        pool_version = 4
        tags = names
        members = sorted(names)
        lockex = {'locks': locks}
        proven = set()

        def __init__(self, storage):
            self.storage = storage

        def vars(self, key):
            return self.storage, int(ai['balance'])

        def daemon(self, m, q=None):
            return gb(int(q['height']))

    F.lock_history = p.PoolCycle.lock_history
    st = ai['storage']
    au = p.PoolCycle.audit(F(st), int(ai['epoch']), 0)
    hist = p.PoolCycle.lock_history(F(st), st)
    # the pre-fix call: our members only, the unscoped history of our Locks
    pre = PA.audit_state(st, int(ai['balance']), int(ai['epoch']), set(ours), gb,
                         history={'events': (hist or {}).get('events') or [], 'exec_h': {}})
    bad = copy.deepcopy(st)
    bad[f"W{ai['epoch']}_{out}"] = int(bad[f"W{ai['epoch']}_{out}"]) + 72
    bad[f"TW{ai['epoch']}"] = int(bad[f"TW{ai['epoch']}"]) + 72
    au_bad = p.PoolCycle.audit(F(bad), int(ai['epoch']), 0)
    # R34e-A2: TW is always over every tag, so an outsider's W alone off (TW kept) must FAIL in the cycle audit too
    bad1 = copy.deepcopy(st)
    bad1[f"W{ai['epoch']}_{out}"] = int(bad1[f"W{ai['epoch']}_{out}"]) + 72
    au_bad1 = p.PoolCycle.audit(F(bad1), int(ai['epoch']), 0)
    out_credited = int(st.get(f"W{ai['epoch']}_{out}", 0)) > 0 and int(st.get(f'psince_{out}', 0)) > 0
    # an outsider with an OPEN lock (..04, 100,000 until 168,000, its Lock not in the scoped history): PASS, and an lkb
    # one atomic below the replayed sum + the outsider's open lock FAILs
    o4 = tags[3]
    sh = {'events': [x for x in ai['history']['events'] if x['member'] != o4], 'exec_h': ai['history']['exec_h'],
          'scope': [t for t in tags if t != o4]}
    a4 = PA.audit_state(st, int(ai['balance']), int(ai['epoch']), None, gb, history=sh)
    low = dict(st, lkb=int(st['lkb']) - 1)
    a4_low = PA.audit_state(low, int(ai['balance']), int(ai['epoch']), None, gb, history=sh)
    ok = (au['ok'] and not pre['ok'] and not au_bad['ok'] and not au_bad1['ok'] and au.get('tags_checked') == 'all' and out_credited and a4['ok'] and not a4_low['ok'] and (au.get('v4') or {}).get('history') == 'replayed+storage'
          and au.get('outside_tags') == [out[:8]] and set(au.get('our_credits') or {}) == set(ours)
          and sorted((hist or {}).get('scope') or []) == sorted({by_tag and x['member'] for x in ai['history']['events']
                                                                 if x['member'] in by_tag and x['kind'] == 'lock'}))   # R34e-A1: tags with events
    return ok, {'audit': au['ok'], 'problems': au['problems'][:3], 'pre_fix': pre['ok'], 'pre_problems': pre['problems'][:2],
                'tampered': au_bad['ok'], 'tampered_w_only': au_bad1['ok'], 'tags_checked': au.get('tags_checked'), 'open_outsider': a4['ok'], 'lkb_low': a4_low['problems'][:1], 'history': (au.get('v4') or {}).get('history'), 'outside': au.get('outside_tags')}


def pd3(root):
    PV = mod(root, 'pv4')
    ours = ['a1b2c3d400112233', 'deadbeef44556677']
    ground = 'a1b2c3d499999999'      # an outsider key ground to share our 8-hex prefix
    sv = {'tag_' + ours[0]: 'x', 'tag_' + ours[1]: 'x', 'tag_' + ground: 'x', 's_' + ours[0]: 0, 's_' + ground: 500000}
    ext = PV.external_registered(sv, ours)
    st = PV.operator_stake(sv, ours)
    n = PV.neutrality({ours[0]: 400, ground: 200}, {ours[0]: 2, ground: 1}, ours, 30000, 30)
    rec = PV.is_ours('a1b2c3d4', ours) and PV.is_ours(ours[0], ['a1b2c3d4'])     # written records hold 8-hex prefixes
    ok = (not PV.is_ours(ground, ours) and PV.is_ours(ours[0], ours) and ext == ['a1b2c3d4'] and st == 0
          and n['externals'] == [ground] and n['operator_boost_weight'] == 200 and rec)
    return ok, {'externals_registered': ext, 'operator_stake': st, 'externals': n['externals'], 'B': n['operator_boost_weight']}


def pd4(root):
    c = mod(root, 'cycle')
    keys = (c.estimate_key('pool', 'Late'), c.estimate_key('pool', 'Stage'))
    cache, seq = {}, iter([{'gasstorage': 129}, {'gasstorage': 296}])
    e1 = c.cached_estimate(cache, c.estimate_key('pool', 'Late'), lambda: next(seq))
    e2 = c.cached_estimate(cache, c.estimate_key('pool', 'Late'), lambda: next(seq))
    fee2 = c.storage_fee(e2['gasstorage']) if e2['gasstorage'] > c.STORAGE_GAS_FREE else None
    ok = keys == (None, None) and e1['gasstorage'] == 129 and e2['gasstorage'] == 296 and fee2 is not None and fee2 >= 296
    return ok, {'keys': keys, 'second_estimate': e2, 'fee': fee2}


def pd5(root):
    p = mod(root, 'pool')
    g = p.gtlib
    per = 1700
    big = p.proof_price(6048, 32 * 6048 + 700, per, 4)
    small = p.proof_price(200, 32 * 200 + 700, per, 4)
    v3 = p.proof_price(6048, 32 * 6048 + 700, per, 3)
    spent = p.proof_spent([{'fee': 1700}, {'fee': None, 'fees_set': 1900, 'stage_fees': 40000}])
    cap = g.proof_fee_cap() if hasattr(g, 'proof_fee_cap') else 8500
    refused = not g.proof_budget_ok(0, 0, big, 9, cap)[0]
    hexok = g.proof_budget_ok(0, 0, small, 9, cap)[0]
    # prove_call records the Stage fees of a staged proof in its proof record
    h, ntx = 41000, 400
    blob = '00' * (32 * ntx + 700)

    class F:
        pool_version, ver, a = 4, 4, types.SimpleNamespace(chunks=False)
        tags = {'m1': 'aa' * 8}
        run = types.SimpleNamespace(state={'scids': {'pool': 'ab' * 32}})

        def __init__(self):
            self.fees, self.proofs, self.proven, self.evs = [], [], set(), []

        bh_of = {'ef' * 32: h + 1}       # R34f-P1-F2: our tx's block (topoheight); pr<h> absent before it, stored by it

        def daemon(self, m, q=None):
            if m == 'DERO.GetSC':      # R34f-P2-F1: absent before our block (h + 1), stored by it
                return {'valuesstring': ['NOT AVAILABLE err: key not found' if int(q['topoheight']) <= h else '1']}
            return {'block_header': {'txcount': ntx}, 'blob': blob}

        def vars(self, key):
            return ({f'pr{h}': 1} if self.proofs else {}), 0

        def height(self):
            return h + 2

        def call(self, n, key, entry, args=(), dero=0):
            self.fees.append({'entry': entry, 'fee': None, 'fees_set': 20000})
            return 'cd' * 32

        def gas_estimate(self, who, scid, q):
            return {'gasstorage': 16000}

        def send(self, *x, **k):
            return 'ef' * 32

        def fee_of(self, n, txid):
            return 16200

        def balance(self, n):
            return 0

        def ev(self, kind, **k):
            self.evs.append(kind)
    f = F()
    p.PoolCycle.prove_call(f, 'm1', 'ProveBlock', h)
    nst = len([r for r in f.fees if r['entry'] == 'Stage'])
    rec_ok = f.proofs and f.proofs[-1].get('stage_fees') == 20000 * nst and nst == (32 * ntx + 700 + 5999) // 6000
    path = Path(root) / PATHS['pool']
    wired = all("proof_spent(self.proofs, getattr(self, 'stage_abandoned', ()), getattr(self, 'reverted_copies', ()))" in _fn_src(path, 'PoolCycle', fn) and 'self.proof_price_of(h, per)' in _fn_src(path, 'PoolCycle', fn)
                for fn in ('prove_follow', 'prove_follow_events'))
    ok = (big == 33 * 20000 + per and small == per and v3 == per and spent == 1700 + 1900 + 40000 and refused and hexok
          and rec_ok and wired)
    return ok, {'big': big, 'small': small, 'spent': spent, 'refused': refused, 'stage_parts': nst,
                'stage_fees': f.proofs[-1].get('stage_fees') if f.proofs else None, 'wired': wired}


def pd6(root):
    PV = mod(root, 'pv4')
    t = 'a1b2c3d400112233'
    sv = {'fee': 1000, 'epochlen': 400, 'K': 8}
    dp = PV.deposit_precheck
    r_ok = dp(sv, 'Register', 1000, 0, x=t, amount=1000)
    r_fee = dp(sv, 'Register', 1000, 0, x=t, amount=999)
    r_dup = dp(dict(sv, **{'tag_' + t: 'x'}), 'Register', 1000, 0, x=t, amount=1000)
    r_zero = dp(sv, 'Register', 1000, 0, x='0' * 16, amount=1000)
    r_anon = dp(sv, 'Register', 1000, 0, x=t, amount=1000, ringsize=16)
    reg = dict(sv, **{'tag_' + t: 'x', 's_' + t: 0})
    l_ok = dp(reg, 'Lock', 1000, 0, x=t, amount=25000, T=2000)
    l_tier = dp(reg, 'Lock', 1000, 0, x=t, amount=25000, T=3000)
    l_unreg = dp(sv, 'Lock', 1000, 0, x=t, amount=25000, T=2000)
    l_cap = dp(dict(reg, **{'s_' + t: PV.POT_CAP}), 'Lock', 1000, 0, x=t, amount=1, T=2000)
    l_anon = dp(reg, 'Lock', 1000, 0, x=t, amount=25000, T=2000, ringsize=8)
    setup = _fn_src(Path(root) / PATHS['pool'], 'PoolCycle', 'setup')
    close = (Path(root) / PATHS['close']).read_text()
    wired = ("deposit_precheck(self.vars('pool')[0], 'Register'" in setup and "deposit_precheck(self.vars('pool')[0], 'Lock'" in setup
             and "deposit_precheck(self.vars('pool')[0], 'Register'" in close and "deposit_precheck(self.vars('pool')[0], 'Lock'" in close)
    ok = (r_ok == [] and r_fee and r_dup and r_zero and r_anon and l_ok == [] and l_tier and l_unreg and l_cap and l_anon and wired)
    return ok, {'register': [r_ok, r_fee[:1], r_dup[:1], r_zero[:1], r_anon[-1:]], 'lock': [l_ok, l_tier[:1], l_unreg[:1], l_cap[:1], l_anon[-1:]],
                'wired': wired}


# ---------------------------------------------------------------- R34d audit round 2 (R2-A, R2-C, R2-D, R2-E)
def _pv4_of(p):
    """the pool_v4 module the playbook under test loads (its own tree: a mutated copy loads the mutated file)"""
    return p._pool_v4()


def pd7(root):
    p = mod(root, 'pool')
    h, ntx, tag = 41000, 400, 'aa' * 8
    blob = '00' * (32 * ntx + 700)            # 13,500 bytes: 3 Stage parts
    base = {'epochlen': 400, 'grace': 100}
    end = (h // 400 + 1) * 400 + 100          # 41,300: the proof window of h closes here

    class F:
        pool_version, ver, a = 4, 4, types.SimpleNamespace(chunks=False)
        tags = {'m1': tag}
        run = types.SimpleNamespace(state={'scids': {'pool': 'ab' * 32}})

        def __init__(self, tip, proven_after=None):
            self.fees, self.proofs, self.proven, self.evs, self.stage_abandoned = [], [], set(), [], []
            self.sv, self.tip, self.proven_after, self.sent = dict(base), tip, proven_after, 0

        bh_of = {'ef' * 32: h + 1}       # R34f-P1-F2: our tx's block (topoheight); pr<h> absent before it, stored by it

        def daemon(self, m, q=None):
            if m == 'DERO.GetSC':      # R34f-P2-F1: absent before our block (h + 1), stored by it
                return {'valuesstring': ['NOT AVAILABLE err: key not found' if int(q['topoheight']) <= h else '1']}
            return {'block_header': {'txcount': ntx}, 'blob': blob}

        def vars(self, key):
            return dict(self.sv), 0

        def height(self):
            return self.tip

        def call(self, n, key, entry, args=(), dero=0):
            a = {x['name']: x['value'] for x in args}
            self.fees.append({'entry': entry, 'fee': None, 'fees_set': 20000 if entry == 'Stage' else 994})
            if entry == 'Stage':
                self.sv[f"x{a['h']}_{tag}_{a['i']}"] = 'part'
                if self.proven_after is not None and sum(r['entry'] == 'Stage' for r in self.fees) >= self.proven_after:
                    self.sv[f'pr{h}'] = 1           # another member's ProveS lands after this part
            elif entry == 'DropStage':
                self.sv.pop(f"x{a['h']}_{tag}_{a['i']}", None)
            return 'cd' * 32

        def gas_estimate(self, who, scid, q):
            return {'gasstorage': 16000}

        def send(self, *x, **k):
            self.sent += 1
            self.sv[f'pr{h}'] = 1
            return 'ef' * 32

        def fee_of(self, n, txid):
            return 16200

        def balance(self, n):
            return 0

        def ev(self, kind, **k):
            self.evs.append((kind, k))
    st = [p.stage_stop({**base, f'pr{h}': 1}, h, h + 2, 4), p.stage_stop(base, h, end - 8, 4), p.stage_stop(base, h, end - 9, 4)]
    a = F(h + 2, proven_after=1)
    err_a = None
    try:
        p.PoolCycle.prove_call(a, 'm1', 'ProveBlock', h)
    except RuntimeError as ex:
        err_a = str(ex)
    ents_a = [r['entry'] for r in a.fees]
    ok_a = (err_a is None and ents_a == ['Stage', 'DropStage'] and a.sent == 0 and h in a.proven and not a.proofs
            and [x['reason'] for x in a.stage_abandoned] == ['proven'] and not any(k.startswith('x') for k in a.sv))
    b = F(end - 8)
    try:
        p.PoolCycle.prove_call(b, 'm1', 'ProveBlock', h)
        err_b = None
    except RuntimeError as ex:
        err_b = str(ex)
    ok_b = err_b is not None and not b.fees and b.sent == 0 and [x['reason'] for x in b.stage_abandoned] == ['window']
    c = F(h + 2)
    p.PoolCycle.prove_call(c, 'm1', 'ProveBlock', h)
    ok_c = [r['entry'] for r in c.fees if r['entry'] in ('Stage', 'DropStage')] == ['Stage'] * 3 and c.sent == 1 and h in c.proven and not c.stage_abandoned
    spent = p.proof_spent([{'fee': 1700}], [{'stage_fees': 20994}])
    ok = st == ['proven', 'window', None] and ok_a and ok_b and ok_c and spent == 1700 + 20994
    return ok, {'stage_stop': st, 'race': [ents_a, a.sent, err_a], 'window': [len(b.fees), b.sent, bool(err_b)],
                'normal': [len(c.fees), c.sent], 'spent': spent}


def pd8(root):
    p = mod(root, 'pool')
    L, e = 400, 19800
    lo = e * L
    H = lo + 7
    blid = 'ab' * 32
    v = {f'b{H}': blid}
    proved = []
    f = types.SimpleNamespace(a=types.SimpleNamespace(anchors=1, depth=50, gap=0), names=['m1'], members=['m1'], proven=set(),
                              pool_version=4, drop_stale_parts=lambda: 0, height=lambda: lo + 5, call=lambda *a, **k: 'tx',
                              anchor_h=lambda tx: H, vars=lambda k: (v, 0), daemon=lambda m, q: {'block_header': {'hash': blid}},
                              ev=lambda *a, **k: None, prover=lambda i: 'm1', wait_height=lambda h: None,
                              prove_call=lambda who, entry, h: proved.append((entry, h)))
    p.PoolCycle.prove(f, e, L)
    offs = sorted(h - lo for _, h in proved)
    return offs == list(range(0, 8)), {'proven_offsets': offs}


def pd9(root):
    p = mod(root, 'pool')
    t = 'aa' * 8
    L, e = 400, 19800
    h = e * L + 20
    out = {}
    for name, rh in (('late', h + 300), ('in_time', h + 50)):
        v = {f'u{h}': t, f'tag_{t}': '02' + '11' * 32, f'rh_{t}': str(rh), 'grace': '100', 'ver': '4'}
        calls, evs = [], []
        f = types.SimpleNamespace(ver=4, pool_version=4, members=['m1'], tags={'m1': t}, vars=lambda k, v=v: (v, 0),
                                  height=lambda: h + 310, call=lambda n, k, en, a=(), calls=calls: calls.append((n, en)),
                                  ev=lambda kind, evs=evs, **k: evs.append(kind))
        done = p.PoolCycle.late(f, e, L)
        out[name] = {'sent': calls, 'done': done, 'events': evs}
    ok = (out['late']['sent'] == [] and out['late']['done'] == [] and 'late_refused' in out['late']['events']
          and 'late_credit' not in out['late']['events'] and out['in_time']['sent'] == [('m1', 'Late')] and out['in_time']['done'] == [h])
    return ok, out


def _pd10_world():
    import hashlib
    key = bytes(range(1, 34))
    xt = hashlib.sha3_256(key).hexdigest()[:16]
    A, B = '1111aaaa2222bbbb', '3333cccc4444dddd'
    sv = {'ver': '4', 'epochlen': '400', 'grace': '100', 'cap': '30', 'fee': '1000', 'K': '8', f'tag_{xt}': key.hex(),
          f'tag_{A}': '02' + '22' * 32, f'tag_{B}': '02' + '33' * 32, f's_{A}': '100000', f'ul_{A}': '6002'}
    for e, mw in ((11, 0), (12, 0), (13, 4000)):    # 11 and 13 are NOT measured by the cycle (12 is)
        sv.update({f'W{e}_{A}': '2000', f'w{e}_{A}': '10', f'W{e}_{xt}': '500', f'w{e}_{xt}': '5', f'TW{e}': '2500', f'P{e}': '100000'})
        if mw:
            sv[f'mw{e}_{xt}'], sv[f'mp{e}_{xt}'] = str(mw), '0'
    locks = [{'who': 'm1', 'label': 'ours', 'amount': 100000, 'tier': 2000, 'h': 4002, 'unlock_from': 6002, 'declared_until': 6002}]
    return sv, xt, A, B, locks


def _ban_tmp():
    f = TMP / 'ban.json'
    f.write_text(json.dumps({'banned_sha256': ['0' * 64]}))
    os.environ['GT_BANNED_FILE'] = str(f)


def pd10(root):
    _ban_tmp()
    p = mod(root, 'pool')
    PV = _pv4_of(p)
    sv, xt, A, B, locks = _pd10_world()
    c = object.__new__(p.PoolCycle)
    c.pool_version, c.ver, c.calls, c.evs = 4, 4, [], []

    def call(n, key, entry, args=(), dero=0, asset=None):
        a = {x['name']: x['value'] for x in args}
        c.calls.append((n, entry, int(a.get('e', -1)), a.get('x'), dero))
        if entry == 'MakeWhole':
            k = f"{a['e']}_{a['x']}"
            sv[f'mw{k}'] = str(int(sv.get(f'mw{k}', 0)) + int(dero))
            sv.setdefault(f'mp{k}', '0')
        return f'{len(c.calls):064x}'
    c.call = call
    c.tags = {'m1': A, 'm2': B}
    c.members = []
    c.run = types.SimpleNamespace(state={}, save=lambda: None)
    c.lockex = {'pool_version': 4, 'who': 'm1', 'locks': locks, 'epochs': [], 'periods': 1, 'r4': {}}
    c.a = types.SimpleNamespace(network='sim')
    c.vars = lambda key: (dict(sv), 0)
    c.ev = lambda kind, **kw: c.evs.append((kind, kw))
    c.height = lambda: 6600
    c.wait_height = lambda *x, **k: None
    win = PV.lock_window(locks, 400)
    due = PV.window_due(locks, 400, 100, 6600)
    c.claim(12, 400, 100)
    mw = [(x[2], x[4]) for x in c.calls if x[1] == 'MakeWhole']
    c.makewhole_window()                                  # a second iteration: nothing paid twice
    mw2 = [(x[2], x[4]) for x in c.calls if x[1] == 'MakeWhole']
    eps = sorted(x['epoch'] for x in c.lockex['epochs'])
    rec = {'lock_exercise': c.lockex}
    cov = lambda r: [x for x in PV.check_exercise(r) if 'R2-C' in x]     # noqa: E731
    miss = copy.deepcopy(rec)
    miss['lock_exercise']['epochs'] = [x for x in miss['lock_exercise']['epochs'] if x['epoch'] != 11]
    nowin = copy.deepcopy(rec)
    nowin['lock_exercise'].pop('window', None)
    net = {x['epoch']: x['net_external_transfer_atomic'] for x in c.lockex['epochs']}
    # 12 is the measured epoch (claim), 11 and 13 are made whole only by makewhole_window
    ok = (win == list(range(11, 16)) and due == list(range(11, 16)) and mw == [(12, 10000), (11, 10000), (13, 6000)] and mw2 == mw
          and eps == list(range(11, 16)) and cov(rec) == [] and cov(miss) and cov(nowin) and all(v == 0 for v in net.values()))
    return ok, {'window': win, 'due': due, 'makewhole': mw, 'second': mw2, 'epochs': eps, 'covered': cov(rec),
                'missing_11': cov(miss)[:1], 'no_window': cov(nowin)[:1], 'net': net, 'calls': [x[:3] for x in c.calls]}


def pd11(root):
    _ban_tmp()
    cl, ST = mod(root, 'close'), mod(root, 'status')
    sv, xt, A, B, locks = _pd10_world()
    for k in [k for k in sv if k.startswith(('W12', 'w12', 'TW12', 'P12'))]:
        sv.pop(k)                                         # epoch 12 has no outsider here
    c = object.__new__(cl.Close)
    c.calls, c.evs, c.refused = [], [], []

    def call(n, key, entry, args=(), dero=0, asset=None):
        a = {x['name']: x['value'] for x in args}
        c.calls.append((n, entry, int(a.get('e', -1)), dero))
        if entry == 'MakeWhole':
            k = f"{a['e']}_{a['x']}"
            sv[f'mw{k}'] = str(int(sv.get(f'mw{k}', 0)) + int(dero))
        return f'{len(c.calls):064x}'
    c.call = call
    c.vars = lambda key: (dict(sv), 0)
    c.owners = lambda: {A: 'm1', B: 'm2'}
    c.height = lambda: 6600
    c.ev = lambda kind, **kw: c.evs.append(kind)
    out = c.makewhole_pass()
    sent = [(x[2], x[3]) for x in c.calls if x[1] == 'MakeWhole']
    again = c.makewhole_pass()
    src = (Path(root) / PATHS['close']).read_text()
    wired = 'mwp = c.makewhole_pass()' in _fn_src(Path(root) / PATHS['close'], None, 'main') and src.index('mwp = c.makewhole_pass()') < src.index('left = c.close()')
    # the v4 decomposition counts the escrow (inM - outM): 100,000 stake + 30,000 pot + 2,000 burned + 16,000 escrow
    dv = {'ver': '4', 'epochlen': '400', 'grace': '100', f'tag_{A}': 'k', f's_{A}': '100000', 'P30': '30000', 'burned': '2000',
          'inM': '20000', 'outM': '4000'}
    d4 = ST.pool_state(dv, 148000, 6600, {'m1': A})
    d3 = ST.pool_state({**dv, 'ver': '3'}, 148000, 6600, {'m1': A})
    ok = (sent == [(11, 10000), (13, 6000)] and all(r['effect_ok'] for r in out) and again == [] and wired
          and d4['decomposition_ok'] and d4['decomposition'].get('escrow_held') == 16000 and not d3['decomposition_ok'])
    return ok, {'sent': sent, 'again': again, 'wired': wired, 'v4': d4['decomposition'], 'v3_ok': d3['decomposition_ok']}


KATS = [('PD1', pd1), ('PD2', pd2), ('PD3', pd3), ('PD4', pd4), ('PD5', pd5), ('PD6', pd6), ('PD7', pd7), ('PD8', pd8),
        ('PD9', pd9), ('PD10', pd10), ('PD11', pd11)]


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
    ('pool', "STAGE_PROVABLE_TX = 5043 ", "STAGE_PROVABLE_TX = 6048 ", 'PD1 AUD-P1: the one-shape bound 6,048 is back'),
    ('pool', "        tagset = None\n", "        tagset = ours\n", 'PD2 AUD-P2: the epoch audit covers our members only'),
    ('pool', "                'scope': sorted({x['member'] for x in ev})}\n",       # R34e-A1: the lock_history form
     "                }\n", 'PD2 AUD-P2: our Lock history read as every tag\'s history'),
    ('audit', "    if g(f'since_{t}') < h:\n", "    if True:\n", 'PD2 AUD-P2: storage weighed without the snapshot rule'),
    ('audit', "        elif scope is not None and lkb - lkb_replayed < other:", "        elif False:",
     'PD2 AUD-P2: lkb no longer checked against the other tags\' open locks'),
    ('pv4', "        if t == o or (n >= 8 and t[:n] == o[:n]):",       # R34g-P3-F2: is_ours compares labels / full tags
     "        if t[:8] == o[:8]:", 'PD3 AUD-P3: tags compared by their 8-hex prefix'),
    ('cycle', "                    ('pool', 'Late'), ('pool', 'Stage'),\n", "                    ('pool', 'Stage'),\n",
     'PD4 AUD-P4: Late estimated once per cycle'),
    ('pool', "        return n * gt_cycle.storage_fee(STAGE_GAS_MEASURED) + int(per)", "        return int(per)",
     'PD5 AUD-P5: a staged proof priced as one hex proof'),
    ('pool', "    return sum(one(p) for p in proofs) +", "    return sum(one(p) for p in proofs if not p.get('stage_fees')) +",   # R34f-P1-F2: proof_spent rewritten
     'PD5 AUD-P5: staged proofs left out of the spent fees'),
    ('pool', "            stage_fees = sum(int(r.get('fee') if r.get('fee') is not None else (r.get('fees_set') or 0)) for r in self.fees[f0:])",
     "            stage_fees = 0", 'PD5 AUD-P5: the Stage fees not recorded in the proof'),
    ('pool', "            ok, why = gtlib.proof_budget_ok(spent, self.epoch_credits, sum(self.proof_price_of(h, per) for h in todo), mb, self.proof_cap())\n            self.ev('event_walk'",
     "            ok, why = gtlib.proof_budget_ok(spent, self.epoch_credits, per * len(todo), mb, self.proof_cap())\n            self.ev('event_walk'",
     'PD5 AUD-P5: prove_follow_events budgets a staged proof as one hex proof'),
    ('pv4', "    elif entry == 'Register':\n        if amt != iv(sv.get('fee'), 1000):", "    elif entry == 'Register':\n        if False:",
     'PD6 AUD-P7: a Register with the wrong fee is sent'),
    ('pv4', "    if iv(ringsize, 2) > 2 and entry in ('Register', 'Lock'):", "    if False:",
     'PD6 AUD-P7: an anonymous Register / Lock is sent'),
    ('pool', "                    bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Lock', self.height(), 0, x=self.tags[n],",
     "                    bad = [] or _pool_v4().deposit_precheck(self.vars('pool')[0], 'Fund', self.height(), 0, x=self.tags[n],",
     'PD6 AUD-P7: gt_pool_cycle sends a Lock without its pre-check'),
    # R34d audit round 2
    ('pool', "    if f'pr{int(h)}' in sv:\n        return 'proven'", "    if False:\n        return 'proven'",
     'PD7 R2-A: stage_stop ignores a proof by another member'),
    ('pool', "        return 'window'\n", "        return None\n", 'PD7 R2-A: stage_stop ignores the proof window'),
    ('pool', "                why = stage_stop(sv, h, self.height(), len(calls) - j)", "                why = None",
     'PD7 R2-A: prove_call sends every Stage without re-reading pr<h> (the pre-fix loop)'),
    ('pool', "                    drops = stage_leftovers(sv, self.tags.get(prover, ''), self.height(), failed=(h,))",
     "                    drops = []", 'PD7 R2-A: a stopped staged proof keeps its parts'),
    ('pool', " + sum(int(p.get('stage_fees') or 0) for p in abandoned)", "", 'PD7 R2-A: abandoned Stage fees left out of the spent fees'),
    ('pool', "max(lo - 1, H - 1 - self.a.depth)", "max(lo, H - 1 - self.a.depth)", 'PD8 R2-E: the walk stops before the epoch\'s first block'),
    ('pool', "            if n and PV is not None and f'tag_{t}' in v and not PV.registered_by(",
     "            if False and n and PV is not None and f'tag_{t}' in v and not PV.registered_by(",
     'PD9 R2-D: late() sends a Late for a tag registered after h + grace'),
    ('pool', "            self.makewhole_window()\n", "", 'PD10 R2-C: claim() makes whole only the measured epoch'),
    ('pool', "                rem = int(v['owed']) - mw ", "                rem = int(v['owed']) ",
     'PD10 R2-C: the cycle deposits the full owed beside an existing escrow'),
    ('pv4', "    return [e for e in lock_window(locks, L) if (e + 1) * L + g + iv(depth) <= iv(height)]", "    return []",
     'PD10 R2-C: the lock window is not walked'),
    ('pv4', "            if miss:\n", "            if False:\n", 'PD10 R2-C: check_exercise accepts a record that misses a lock-window epoch'),
    ('pv4', "        if n['operator_boost_weight'] > 0 and n['externals']:", "        if False:",
     'PD11 R2-C: storage epochs with our boost next to an external are not found'),
    ('pv4', "'amount': v['owed'] - mw,", "'amount': v['owed'],", 'PD11 R2-C: makewhole_due ignores the escrow already deposited'),
    ('close', "            mwp = c.makewhole_pass()", "            mwp = []", 'PD11 R2-C: gt_pool_close never makes whole'),
    ('status', "    if ver >= 4:\n        dec['escrow_held']", "    if False:\n        dec['escrow_held']",
     'PD11 R2-C: the v4 decomposition leaves the escrow out'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:300]}")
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
    print(f'r34d pool KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
