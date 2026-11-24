#!/usr/bin/env python3
"""test_gt_pool_r34f_p1.py — R34f closure round 3 fix 1 (contracts/pool): KATs for the independent audit findings
R34f-P1-F1..F4 on the pool tooling (the contract gt_pool_v4.bas is unchanged). Inputs: in-memory fakes and the
committed sim pre-flight record harness/runtime/gt_pool_v4_sim_preflight_20261120.json (written by dvm
TestR34PoolV4SimPreflight; pseudonymized tags a5a5...01..05, 6 proven heights, a block binding per proven height).
  Q1 (F1) Claim / Late inclusion margin: window_margin() is pool_v4.FUND_MARGIN; before_deadline(H, D) is H + M < D;
     late_deadline(h) = (h // L + 1) L + grace (Late line 90); claimable lists e at D - M - 1 and not at D - M or D - 1
     (D = (e + 5) L + grace, Claim line 45); late() at tip D_late - 1 sends nothing and logs late_window_closing, at
     D_late - M - 1 sends Late(h); claim_open and claim() at D - 1 send nothing and log claim_window_closing, at
     D - M - 1 send Claim(e)
  Q2 (F2) prove_call after a send that finds pr<h> in storage: pr<h> already in the state before our tx's block ->
     a reverted copy: not in proofs, its fee in reverted_copies and proof_spent, h proven, proof_h[h] = the block that
     first stored pr<h> (rpc_at_proof); pr<h> absent before our block -> our proof, proof_h[h] = our block; the state
     unreadable -> RuntimeError, not recorded as ours, its fee still counted. Bound of ACCEPTED R34f-P1-F2-SB: another
     proof of h in OUR block is recorded as ours with exec_h = that block (the block of the proof either way).
     R34f-P2-F1 'later': our call reverted in its block (pr<h> absent at our topoheight T too) and another proof
     stored pr<h> in a LATER block before our read -> a reverted copy, proof_h[h] = that later block, never ours;
     the state after our block unreadable -> RuntimeError, not recorded as ours
  Q3 (F3) pool_audit under UNVERIFIED: the committed record with one tag storage-ambiguous is UNVERIFIED with 0
     problems (no false FAIL); a TW defect (claims, P, outC and balance moved with it) FAILs (TW identity and the
     re-derived TW); TW alone off FAILs the identity; W of a non-checked tag and TW moved together (identity holds,
     --tags narrowed) FAIL the re-derived TW
  Q4 (F4) pool_v4.check_audit_input: the committed record has 0 problems and a binding per proven height; a nonce
     byte changed in an audited blob, a missing binding, an unknown kind and a pseudonymization that changed more than
     the Flags fields are each a problem
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
All inputs are in memory or committed; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_pool_r34f_p1.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import copy, hashlib, importlib.util, json, os, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'audit': 'harness/gametheory/pool_audit.py', 'pv4': 'harness/gametheory/pool_v4.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
REC = 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json'
COPY_FILES = ['harness/round.json', REC]
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34fp1_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
NOSC = {'valuesstring': ['NOT AVAILABLE err: key not found']}


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pa34fp1_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def rec_of(root):
    return json.loads((Path(root) / REC).read_text())


L, G = 400, 100


def q1(root):
    p, PV = mod(root, 'pool'), mod(root, 'pv4')
    M = p.window_margin()
    det = {'margin': M, 'fund_margin': PV.FUND_MARGIN}
    ok = M == PV.FUND_MARGIN and M >= 4         # >= 1 + gt_cycle.CONFIRM_DEPTH (3)
    ok = ok and p.before_deadline(100, 121, 20) and not p.before_deadline(101, 121, 20) and p.before_deadline(120, 121, 0)
    det['late_deadline'] = [p.late_deadline(7 * L + 5, L, G), p.late_deadline(8 * L - 1, L, G)]
    ok = ok and det['late_deadline'] == [8 * L + G, 8 * L + G]
    t = '11' * 8
    e = 7
    D = (e + 5) * L + G
    st = {f'W{e}_{t}': '900', f'TW{e}': '900'}
    det['claimable'] = {k: p.claimable(st, {'m1': t}, x, L, G) for k, x in
                        (('last', D - M - 1), ('margin', D - M), ('deadline_1', D - 1))}
    ok = ok and det['claimable'] == {'last': [(e, 'm1')], 'margin': [], 'deadline_1': []}

    def cyc(height, v):
        c = object.__new__(p.PoolCycle)
        c.sent, c.evs = [], []
        c.vars = lambda key: (v, 0)
        c.height = lambda: height
        c.ev = lambda kind, **kw: c.evs.append(kind)
        c.call = lambda n, key, entry, args=(), dero=0, asset=None: c.sent.append((n, entry, [a['value'] for a in args]))
        c.wait_height = lambda h, timeout=0: None
        c.members, c.tags, c.ver, c.pool_version, c.lockex = ['m1'], {'m1': t}, 4, 4, None
        return c
    # Late(h): h in epoch e, the member registered by h + grace, u<h> holds its tag
    h = e * L + 20
    DL = (h // L + 1) * L + G
    lv = {f'u{h}': t, f'tag_{t}': '02' + '11' * 32, f'rh_{t}': str(h + 10), 'grace': str(G), 'ver': '4', 'epochlen': str(L)}
    out = {}
    for k, x in (('deadline_1', DL - 1), ('margin', DL - M), ('last', DL - M - 1)):
        c = cyc(x, lv)
        done = p.PoolCycle.late(c, e, L)
        out[k] = {'sent': c.sent, 'done': done, 'evs': c.evs}
    det['late'] = out
    ok = ok and out['deadline_1']['sent'] == [] and 'late_window_closing' in out['deadline_1']['evs'] \
        and out['margin']['sent'] == [] and out['last']['sent'] == [('m1', 'Late', [h])] and out['last']['done'] == [h]
    # claim_open and claim() at D - 1 and at D - M - 1
    out = {}
    for k, x in (('deadline_1', D - 1), ('last', D - M - 1)):
        c = cyc(x, dict(st))
        p.PoolCycle.claim_open(c, L, G)
        c2 = cyc(x, dict(st))
        p.PoolCycle.claim(c2, e, L, G)
        out[k] = {'open_sent': c.sent, 'open_evs': c.evs, 'claim_sent': c2.sent, 'claim_evs': c2.evs}
    det['claim'] = out
    ok = ok and out['deadline_1']['open_sent'] == [] and 'claim_window_closing' in out['deadline_1']['open_evs'] \
        and out['deadline_1']['claim_sent'] == [] and 'claim_window_closing' in out['deadline_1']['claim_evs'] \
        and out['last']['open_sent'] == [('m1', 'Claim', [e])] and out['last']['claim_sent'] == [('m1', 'Claim', [e])]
    return ok, det


HP = 40810


def race(p, mode, first=None, our=None):
    """prove_call(ProveBlock, HP) on a fake node whose chain has topoheight == height. The proof of HP is stored first
    at block `first`; our tx lands at block `our` (bh_of = GetTransaction block_height = topoheight). mode 'unread':
    GetSC fails."""
    st = {'ver': '4', 'epochlen': str(L), 'grace': str(G), f'pr{HP}': '1', f'b{HP}': 'ab' * 32}
    pre = {k: x for k, x in st.items() if k != f'pr{HP}'}
    c = object.__new__(p.PoolCycle)
    c.evs, c.sent = [], []
    tip = our + 5

    def daemon(m, q=None):
        if m == 'DERO.GetGasEstimate':
            return {'gascompute': 90000, 'gasstorage': 1500}
        if m == 'DERO.GetSC':
            if mode == 'unread' or (mode == 'unread_after' and int(q['topoheight']) == our):
                raise RuntimeError('DERO.GetSC: node unreachable')
            return {'valuesstring': ['1']} if int(q['topoheight']) >= first else NOSC
        if m == 'DERO.GetBlock':
            hh = int(q['height'])
            return {'block_header': {'height': hh, 'topoheight': hh, 'hash': f'{hh:064x}', 'txcount': 1}, 'blob': '00' * 200}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            tt = int(q['topoheight'])
            return {'block_header': {'height': tt, 'topoheight': tt, 'hash': f'{tt:064x}'}}
        if m == 'DERO.GetInfo':
            return {'topoheight': tip, 'height': tip}
        raise KeyError(m)

    def send(n, q, what):
        c.sent.append(what)
        c.bh_of['cd' * 32] = our
        return 'cd' * 32
    c.daemon, c.send = daemon, send
    c.vars = lambda key: ((st if c.sent else pre), 0)
    c.ev = lambda kind, **kw: c.evs.append(kind)
    c.balance, c.fee_of, c.height = (lambda n: 0), (lambda n, t: 1700), (lambda: tip)
    c.pool_version, c.ver = 4, 4
    c.a = types.SimpleNamespace(chunks=False)
    c.addr, c.tags = {'m1': 'a'}, {'m1': '00' * 8}
    c.run = types.SimpleNamespace(state={'scids': {'pool': '00' * 32}})
    c.fees, c.proofs, c.proven, c.proof_h, c.bh_of, c.reverted_copies, c.stage_abandoned = [], [], set(), {}, {}, [], []
    p.block_of = lambda c_, hh, ids=(): {'block_header': {'txcount': 1}, 'blob': '00' * 200}
    p.entry_ids_of = lambda c_, hh, en: set()
    raised = None
    try:
        p.PoolCycle.prove_call(c, 'm1', 'ProveBlock', HP)
    except RuntimeError as ex:
        raised = str(ex)
    return {'raised': raised, 'sent': len(c.sent), 'proven': HP in c.proven, 'proofs': len(c.proofs),
            'reverted': [r.get('reverted_copy') for r in c.reverted_copies], 'proof_h': c.proof_h.get(HP), 'evs': c.evs,
            'spent': p.proof_spent(c.proofs, c.stage_abandoned, c.reverted_copies)}


def q2(root):
    p = mod(root, 'pool')
    det = {'earlier': race(p, 'ok', first=HP + 2, our=HP + 3), 'ours': race(p, 'ok', first=HP + 3, our=HP + 3),
           'unread': race(p, 'unread', first=HP + 2, our=HP + 3), 'same_block': race(p, 'ok', first=HP + 3, our=HP + 3),
           'later': race(p, 'ok', first=HP + 5, our=HP + 3),
           'unread_after': race(p, 'unread_after', first=HP + 5, our=HP + 3)}   # the state after our block unreadable       # R34f-P2-F1 (the auditor PoC's shape)
    e, o, u, s = det['earlier'], det['ours'], det['unread'], det['same_block']
    ok = (e['raised'] is None and e['sent'] == 1 and e['proofs'] == 0 and e['reverted'] == [True] and e['proven']
          and e['proof_h'] == HP + 2 and 'proof_reverted_copy' in e['evs'] and 'proof' not in e['evs'] and e['spent'] == 1700)
    ok = ok and (o['raised'] is None and o['proofs'] == 1 and o['reverted'] == [] and o['proven'] and o['proof_h'] == HP + 3
                 and 'proof' in o['evs'] and o['spent'] == 1700)
    ok = ok and (u['raised'] is not None and 'not recorded as ours' in u['raised'] and u['proofs'] == 0 and not u['proven']
                 and u['reverted'] == [None] and u['proof_h'] is None and u['spent'] == 1700)
    # ACCEPTED R34f-P1-F2-SB bound: a proof of HP by another prover in OUR block is not told apart from ours, and its
    # exec_h is that block, the block that first stored pr<HP>
    ok = ok and s['proofs'] == 1 and s['proof_h'] == HP + 3
    # R34f-P2-F1: pr<HP> absent at our block HP+3 and first stored at HP+5: not our proof, exec_h = HP+5
    lt = det['later']
    ok = ok and (lt['raised'] is None and lt['sent'] == 1 and lt['proofs'] == 0 and lt['reverted'] == [True] and lt['proven']
                 and lt['proof_h'] == HP + 5 and 'proof_reverted_copy' in lt['evs'] and 'proof' not in lt['evs']
                 and lt['spent'] == 1700)
    ua = det['unread_after']        # fails closed: never recorded as ours, its fee still counted
    ok = ok and (ua['raised'] is not None and 'not recorded as ours' in ua['raised'] and ua['proofs'] == 0
                 and not ua['proven'] and ua['reverted'] == [None] and ua['spent'] == 1700)
    return ok, det


def _run(PA, ai, E, tags=None):
    bl = {int(h): b for h, b in ai['blocks'].items()}
    return PA.audit_state(ai['storage'], int(ai['balance']), E, tags,
                          lambda h: {'blob': bl[h]['blob'], 'block_header': {'txcount': bl[h]['txcount']}}, history=None)


def _plant_tw(ai, E, d=100, w_tag=None):
    st = ai['storage']
    if w_tag:
        st[f'W{E}_{w_tag}'] = int(st[f'W{E}_{w_tag}']) + d
    TW = int(st[f'TW{E}']) + d
    P0, cap = int(st[f'P0_{E}']), int(st['cap'])
    diff = 0
    for k in [k for k in st if k.startswith(f'c{E}_')]:
        t = k.split('_', 1)[1]
        new = min(P0 * int(st[f'W{E}_{t}']) // TW, P0 * cap // 100)
        diff += int(st[k]) - new
        st[k] = new
    st[f'TW{E}'] = TW
    st[f'P{E}'] = int(st[f'P{E}']) + diff
    st['outC'] = int(st['outC']) - diff
    ai['balance'] = int(ai['balance']) + diff


def _ambiguous(ai):
    st = ai['storage']
    amb = next(k[6:] for k, x in sorted(st.items()) if k.startswith('since_') and int(x) >= 41010)
    st[f'psince_{amb}'] = 40900          # one tag storage-ambiguous for h <= 40900 (two lock changes after h)
    return amb


def q3(root):
    PA = mod(root, 'audit')
    rec = rec_of(root)
    E, base = int(rec['epoch']), rec['audit_input']
    det = {}
    a0 = copy.deepcopy(base)
    amb = _ambiguous(a0)
    r0 = _run(PA, a0, E)
    det['genuine_ambiguous'] = [r0['verdict'], r0['problems'], len(r0['unverified'])]
    a1 = copy.deepcopy(base)
    _plant_tw(a1, E)
    _ambiguous(a1)
    r1 = _run(PA, a1, E)
    det['tw_defect'] = [r1['verdict'], r1['problems'][:3]]
    a2 = copy.deepcopy(base)
    a2['storage'][f'TW{E}'] = int(a2['storage'][f'TW{E}']) + 100
    _ambiguous(a2)
    r2 = _run(PA, a2, E)
    det['tw_only'] = [r2['verdict'], r2['problems'][:3]]
    # W of a weighable, non-checked tag and TW moved together: the identity holds, the per-tag checks skip it
    tags = sorted(k[4:] for k in base['storage'] if k.startswith('tag_'))
    other = next(t for t in tags if t != amb and f'W{E}_{t}' in base['storage'])
    chk = next(t for t in tags if t not in (amb, other) and f'W{E}_{t}' in base['storage'])
    a3 = copy.deepcopy(base)
    _plant_tw(a3, E, w_tag=other)
    _ambiguous(a3)
    r3 = _run(PA, a3, E, tags={chk})
    det['w_and_tw'] = [r3['verdict'], r3['problems'][:3], other[-2:], chk[-2:]]
    ok = r0['verdict'] == 'UNVERIFIED' and r0['problems'] == [] and r0['unverified']
    ok = ok and r1['verdict'] == 'FAIL' and any(x.startswith('TW identity') for x in r1['problems'])
    ok = ok and r2['verdict'] == 'FAIL' and any(x.startswith('TW identity') for x in r2['problems'])
    ok = ok and r3['verdict'] == 'FAIL' and any(x.startswith('TW ') and not x.startswith('TW identity') for x in r3['problems']) \
        and not any(x.startswith('TW identity') for x in r3['problems'])
    return ok, det


def q4(root):
    PV = mod(root, 'pv4')
    rec = rec_of(root)
    base = rec['audit_input']
    det = {'committed': PV.check_audit_input(base, rec)}
    hs = sorted(base['blocks'], key=int)
    det['bound'] = sum(isinstance(base['blocks'][h].get('binding'), dict) for h in hs)
    ok = det['committed'] == [] and det['bound'] == len(hs) == 6
    c = copy.deepcopy(base)
    raw = bytearray(bytes.fromhex(c['blocks'][hs[0]]['blob']))
    m, ntx = int(c['storage']['mcount']), int(c['blocks'][hs[0]]['txcount'])
    q = len(raw) - 32 * ntx - 1 - 48 * m - 1
    raw[q + 1 + 40] ^= 0x01                     # first miniblock, a nonce byte (not read by pproc's credit rules)
    c['blocks'][hs[0]]['blob'] = raw.hex()
    det['nonce'] = PV.check_audit_input(c, rec)
    ok = ok and any('is not the bound' in x for x in det['nonce'])
    for name, f in (('missing', lambda b: b.pop('binding')), ('kind', lambda b: b['binding'].update(kind='x')),
                    ('changed', lambda b: b['binding'].update(pseudo_bytes_changed=8 * m + 1))):
        d = copy.deepcopy(base)
        f(d['blocks'][hs[1]])
        det[name] = PV.check_audit_input(d, rec)
    ok = ok and any('no binding' in x for x in det['missing']) and any('names no proven id' in x for x in det['kind']) \
        and any('pseudonymization changed' in x for x in det['changed'])
    return ok, det


KATS = [('Q1', q1), ('Q2', q2), ('Q3', q3), ('Q4', q4)]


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
    ('pool', "    return int(height) + m < int(deadline)", "    return int(height) < int(deadline)",
     'Q1 F1: no inclusion margin (a call sent at deadline - 1, the pre-fix bound)'),
    ('pool', "    return (int(h) // int(epochlen) + 1) * int(epochlen) + int(grace)", "    return (int(h) // int(epochlen) + 2) * int(epochlen) + int(grace)",
     'Q1 F1: late_deadline past Late line 90'),
    ('pool', "                if not before_deadline(H, dl):\n                    self.ev('late_window_closing'",
     "                if False:\n                    self.ev('late_window_closing'", 'Q1 F1: late() sends Late at deadline - 1'),
    ('pool', "        for e, n in due:\n", "        for e, n in claimable(v, tg, H, epochlen, grace, margin=0):\n",
     'Q1 F1: claim_open sends Claim inside the margin'),
    ('pool', "                if not before_deadline(H, dl):          # R34f-P1-F1", "                if False:          # R34f-P1-F1",
     'Q1 F1: claim() sends Claim at deadline - 1'),
    ('pool', "        if f'pr{h}' in self.vars('pool')[0]:\n            # R34f-P1-F2", "        if False:\n            # R34f-P1-F2",
     'Q2 F2: pr<h> after the send is read as our proof (pre-fix)'),
    ('pool', "        if not stored_at(topo - 1):\n", "        if True:\n", 'Q2 F2: reverted_copy_of never finds an earlier proof'),
    ('pool', "                    self.proof_h[h] = int(first['H'])", "                    self.proof_h[h] = int(self.bh_of.get(txid) or 0)",
     "Q2 F2: a reverted copy's exec_h is our tx's block"),
    ('pool', "            if stored_at(topo):\n                return None", "            if True:\n                return None",
     "Q2 P2-F1: pr<h> absent at our block is read as our proof (pre-fix: state after our block not read)"),
    ('pool', "            when, hi = 'earlier', topo - 1", "            when, hi = 'earlier', topo - 2",
     "Q2 F2: an earlier proof's search stops before the state our block executed on (exec_h left unset)"),
    ('pool', "                hi = int((self.daemon('DERO.GetInfo', {}) or {})['topoheight'])",
     "                hi = topo - 1", "Q2 P2-F1: a later proof's exec_h is searched before our block (left unset)"),
    ('pool', " + sum(one(p) for p in reverted)", "", 'Q2 F2: a reverted copy\'s fee is left out of proof_spent'),
    ('pool', "                self.reverted_copies.append(dict(rec, reverted_copy=None))\n                raise\n",
     "                first = None\n", 'Q2 F2: an unread state is recorded as our proof (fails open)'),
    ('audit', "    if int(v.get(f'TW{e}', 0) or 0) != sumW:", "    if False:", 'Q3 F3: no TW == sum W storage identity'),
    ('audit', "        TW = sum(W.values()) + sum(int(v.get(f'W{e}_{t}', 0) or 0) for t in utags)\n",
     "        TW = int(v.get(f'TW{e}', 0)) if unver else sum(W.values())\n", "Q3 F3: UNVERIFIED takes the contract's TW (pre-fix)"),
    ('pv4', "    P += block_binding_problems(blocks, pr, iv(st0.get('mcount'), 10))\n", "",
     'Q4 F4: the gate does not check the block binding (pre-fix)'),
    ('pv4', "        if len(want) != 12 or not got.startswith(want):", "        if len(want) != 12:",
     'Q4 F4: the audited bytes are not hashed against the binding'),
    ('pv4', "<= 8 * int(mcount):", "<= 10 ** 9:", 'Q4 F4: a pseudonymization beyond the Flags fields passes'),
    ('pv4', "        if bd.get('kind') not in ('b', 'tip')", "        if False", 'Q4 F4: a binding without a proven id kind passes'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:900]}")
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
    print(f'r34f pool audit-p1 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
