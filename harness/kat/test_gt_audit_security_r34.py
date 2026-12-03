#!/usr/bin/env python3
"""test_gt_audit_security_r34.py — r34 WS3 (D-GT-51/52, GT-B61, GT-B71..75): the audit bounty's integrity and detection
coverage, KATs with planted defects, then one mutation per defect class. A KAT that CRASHES under a mutant is
INVALID, never a catch: a mutation is proved only when an owner KAT fails by ASSERTION (returns ok False); a mutant
caught only by crashes reads INVALID and counts as missed (r34 WS3 fix B1). On the pristine tree a crash fails the run.

  AS1  C1 verdicts (audit_verify): four planted rounds read VERIFIED (junk dissent counted), COLLUDED-WRONG,
       DISPUTE-CORRECT and SPONSOR-WRONG (dissent correct), an unsettled one UNVERIFIABLE; contract_consistent; the
       per-round auditor-class ledger at the measured mainnet fees (Enter 600, Reveal 600, Withdraw 244; efee_r 1,875,
       bond 1,200, share 3,750 at nr 4) is correct +431 / junk -3,319 / silent -3,675; bounty_floor(4, 8, efee 1) =
       11,552 (nets >= 0 there, < 0 one below); --check refuses a full 64-hex value
  AS2  auditor_identity: tag = SHA3-256(signer)[:8]; a planted tag mismatch (tag_<t> holds another key) reads tag_ok
       False; a planted OUTSIDER with 10 credits and half of S locked >= 1 epoch weighs 15, a full lock 20 (= the 2x cap),
       a fresh lock 10; a round with only a zero-weight outsider is NOT independently audited (weight, never a count);
       the header-count fallback weighs a non-member by its miniblocks; clusters merge identities into one weight block
  AS3  audit_cluster: three identities entering and revealing in the same blocks over 4 rounds form one cluster
       (p < alpha / pairs); three entrants spread over the window do not; on the real mainnet records (when present)
       m2..m5 cluster (positive control)
  AS4  node diversity: two names of ONE node (same start time, pruned height, network) count as one node
       (nodes_distinct 1); two nodes count 2; a different hash at upto is chain_agree False; cycle_audit.detection
       requires nodes_distinct >= 2 for detection-capable
  AS5  task 4 (sentinel_tasks): an honest synthetic chain built with the tree's own difficulty rule reads bad 0; a
       planted wrong difficulty makes that line ok 0; the same chain under a mutated constant (diff_m + 1) gives a
       DIFFERENT digest; a block with 9 slots or two finals is ok 0
  AS6  task 5: a hand-serialised SC_TX (layout of transaction.go, SCDATA as CBOR) parses to its fee, DERO deposit,
       SCID and entrypoint; flow totals over two checkpoints equal the checkpoint differences (ok); a planted total
       mismatch (checkpoint fees + 1) is reported; a public sum above formula supply is FAIL, a single flow >= 100 ppm
       NOTABLE; aligned_range picks the newest settled checkpoint pair
  AS7  GT-B61 (cycle_audit): an outsider's deposit inside the cycle window is attributed as external, not kept by us
       (ours = all - external), an outflow without a height is not subtracted; contracts the record never called are
       not played (the audit-only cycle of 2026-11-20); a record without calls keeps the legacy rule
  AS8  sim drills through gt_cycle.audit_round (FakeAudit = gt_audit v3.3 restated, two fake nodes): D-ALL (contract
       blind, C1 COLLUDED-WRONG), D-PART k=1 (disp 1, C1 DISPUTE-CORRECT), D-SYB (4 rounds: one cluster, one weight
       block); every drill round labelled (drill_kind, drill_argv, beacon entry 'drill ...'); a mainnet drill is refused
       without a passed sim record of the same argv (drill_preflight_ws3, and main() exits 2 before starting anything)
  AS9  task 4/5 rounds on two nodes: both nodes agree (disp 0, C1 VERIFIED, nodes_distinct 2); a planted wrong
       difficulty on node B makes its auditor dissent (disp 1, nd 1) and C1 NODES-DISAGREE (R34 GT-B100: the truth is
       recomputed on every auditor node; node A alone reads VERIFIED)
  AS10 sentinel_respond (sim): a C1 alarm (not a drill) and a contract dispute trigger; a labelled drill does not; the
       response re-derives on a second node, captures consensus_intel + peer_intel, runs disclosure_track --live, writes
       a notify line and a MEASURED disclosure_track fact into a temporary track, and refuses any pop/rewind command
  AS12 the KIT gate (harness/kit/audit_security_gate.py): missing verify/identity records are MISSING; good records
       PASS; an alarm without a newer sentinel response FAILS; an identity record that calls a round independently
       audited with zero external weight FAILS; r34 fix B2: a newer QUIET response, a response to ANOTHER round, a dry
       run, a response timed before the verify record (whatever its file mtime) and one whose notify step failed do
       NOT answer an alarm; the matching response does; a failed drill (drill_failures) needs its own answer
  AS13 drill controls (r34 fix B3): a planted-wrong round in which every auditor repeats the planted answer (C1
       COLLUDED-WRONG) is a FAILED control: listed in drill_failures, exit-4 class, a sentinel 'drill' trigger, and
       --check refuses a record that omits it; the expected outcomes pass (planted-wrong -> SPONSOR-WRONG with the
       dissent correct, D-ALL -> COLLUDED-WRONG, D-PART -> DISPUTE-CORRECT); SPONSOR-WRONG with a WRONG dissent fails;
       a D-ALL round that reads SPONSOR-WRONG (the planted collusion did not happen) fails;
       a cycle drill.ok False fails even on the expected verdict and triggers the sentinel from the cycle record alone
  AS11 effects only and privacy: the new tools' texts pass the L5 exploit-pattern lint; the facts built from a task-5
       output resolve their anchors and are MEASURED
All inputs are forged in memory or in a temporary directory; the real records are only read; nothing is sent.
  python3 -I harness/kat/test_gt_audit_security_r34.py      # exit 0 · 3 KAT failed · 4 mutation missed
"""
import contextlib, glob, hashlib, importlib.util, io, json, os, shutil, subprocess, sys, tempfile, time, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REAL_ROOT = ROOT
PATHS = {'verify': 'harness/gametheory/audit_verify.py', 'ident': 'harness/gametheory/auditor_identity.py',
         'cluster': 'harness/gametheory/audit_cluster.py', 'st': 'harness/gametheory/sentinel_tasks.py',
         'at': 'harness/gametheory/audit_tasks.py', 'caudit': 'harness/gametheory/cycle_audit.py',
         'cycle': 'playbooks/gt_cycle.py', 'respond': 'playbooks/sentinel_respond.py', 'dt': 'harness/intel/disclosure_track.py',
         'r3': 'harness/kat/test_gt_r34r3.py', 'gate': 'harness/kit/audit_security_gate.py'}
COPY_DIRS = ['harness/gametheory', 'playbooks', 'harness/kit', 'harness/intel',
             'gametheory/contracts']   # r34c integrate: gt_cycle main reads the gt_audit file (GT-B16 drill generation)
COPY_FILES = ['harness/loop/disclosure_track.json', 'harness/kat/test_gt_r34r3.py']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtas34_'))
BAN = TMP / 'ban.json'
BAN.write_text(json.dumps({'banned_sha256': ['0' * 64]}))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), GT_BANNED_FILE=str(BAN),
                  DERO_RECORD_OUTBOX=str(TMP / 'outbox'))
MODS = ('gtlib', 'banguard', 'cycle_audit', 'reward_intel', 'gt_cycle', 'audit_tasks', 'sentinel_tasks', 'audit_verify',
        'auditor_identity', 'audit_cluster', 'gt_external')
ADDR_A = 'dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva'     # test key "A" of gtNew (test-only)
_REAL = {}


def _mod(root, key):
    for m in MODS:
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'gtas34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _root(over):
    return Path(over.get('root') or ROOT)


def real_rules_consts():
    """the consensus rules and reward constants read from the REAL tree once (a mutant copy has no Go sources)."""
    if not _REAL:
        st = _mod(REAL_ROOT, 'st')
        _REAL['rules'] = st.rules(REAL_ROOT)
        _REAL['consts'] = st.RI.constants(REAL_ROOT)[0]
    return _REAL['rules'], _REAL['consts']


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


# ───────────────────────────── AS1 C1 verdicts, ledger, floor ─────────────────────────────
def _round_vars(a, truth, sa, answers, st=1, nw=None, nd=None, win=None):
    """forged GetSC storage of one settled round (strings hex-encoded as GetSC returns them)."""
    v = {}
    p = f'a{a}_'
    m = sum(1 for x in answers if x == sa)
    v.update({p + 'task': 1, p + 'from': 100, p + 'upto': 129, p + 'st': st, p + 'mode': 1, p + 'n': len(answers),
              p + 'nr': len(answers), p + 'nd': len(answers) - m if nd is None else nd, p + 'nw': m if nw is None else nw,
              p + 'disp': int(m != len(answers)), p + 'share': 3750, p + 'efee': 1875, p + 'bounty': 15000,
              p + 'sa': sa.encode().hex(), p + 'win': ((sa if m else '') if win is None else win).encode().hex()})
    for j, x in enumerate(answers):
        v[f'{p}{j}_v'] = 1
        v[f'{p}{j}_ans'] = x.encode().hex()
    return v


def kat_as1(over):
    av = _mod(_root(over), 'verify')
    T, W = _sha('truth'), _sha('wrong')
    cases = {'VERIFIED': _round_vars(0, T, T, [T, T, T, W]), 'COLLUDED-WRONG': _round_vars(0, T, W, [W, W, W]),
             'DISPUTE-CORRECT': _round_vars(0, T, W, [W, T, T]), 'SPONSOR-WRONG': _round_vars(0, T, W, [T, T, T, T])}
    got = {k: av.classify(av.read_round(v, 0), T) for k, v in cases.items()}
    unset = av.classify(av.read_round(_round_vars(0, T, T, [T], st=0), 0), T)[0]
    norec = av.classify(av.read_round(_round_vars(0, T, T, [T]), 0), None)[0]
    incons = av.classify(av.read_round(_round_vars(0, T, T, [T, T], nw=1), 0), T)[1]['contract_consistent']
    verdicts_ok = (all(got[k][0] == k for k in cases) and got['VERIFIED'][1]['junk_dissent'] == 1
                   and got['SPONSOR-WRONG'][1]['dissent_correct'] is True and got['DISPUTE-CORRECT'][1]['dissent_correct'] is True
                   and got['COLLUDED-WRONG'][1]['dissent_correct'] is False and unset == 'UNVERIFIABLE' and norec == 'UNVERIFIABLE'
                   and incons is False and all(got[k][1]['contract_consistent'] for k in cases))
    fees = {'Enter': 600, 'Reveal': 600, 'Withdraw': 244}
    led = av.class_ledger(1875, 1200, 3750, fees)
    fl = av.bounty_floor(4, 8, 1, fees)
    net = lambda b: b // 4 - max(1, (b + 7) // 8) - 1444            # noqa: E731
    floor_ok = fl == 11552 and net(fl) >= 0 and net(fl - 1) < 0 and av.bounty_floor(8, 8, 1, fees) is None
    rec = {'calls': [{'sc': 'audit', 'entry': 'Enter', 'fee': 600}, {'sc': 'audit', 'entry': 'Reveal', 'fee': 600},
                     {'sc': 'audit', 'entry': 'Withdraw', 'fee': 244}, {'sc': 'prize', 'entry': 'Enter', 'fee': 9}]}
    meas = av.measured_fees([rec]) == fees
    # the record: verify() over all four, a drill label suppresses the alarm, --check refuses a full digest
    v = {}
    for i, k in enumerate(cases):
        v.update({kk.replace('a0_', f'a{i}_', 1): vv for kk, vv in cases[k].items()})

    class R:
        def __call__(self, m, p=None):
            return {'height': 10 ** 6}
    av.AT.compute = lambda task, lo, hi, rpc=None, floor=0, **kw: ({'answer': T}, None)
    doc = av.verify(v, [0, 1, 2, 3], R(), [dict(rec, results={'audits': [{'audit_round': 3, 'planted_wrong': True}]})], floor=0)
    alarm = doc['alarms_not_drill'] == [1, 2] and [r['verdict'] for r in doc['rounds']] == list(cases)
    leak = av.check(dict(doc, extra=T))
    ok = verdicts_ok and led == {'correct': 431, 'junk': -3319, 'silent': -3675} and floor_ok and meas and alarm \
        and av.check(doc) == [] and leak
    return ok, {k: g[0] for k, g in got.items()}, led, fl, doc['alarms_not_drill'], leak


# ───────────────────────────── AS2 identity ─────────────────────────────
def _key(i):
    return hashlib.sha256(f'key{i}'.encode()).hexdigest() + 'ab'           # a forged 33-byte key (66 hex)


def kat_as2(over):
    ai = _mod(_root(over), 'ident')
    ko, ka, kb, kx = _key(0), _key(1), _key(2), _key(3)
    to, ta, tb = ai.tag_of(ko), ai.tag_of(ka), ai.tag_of(kb)
    tag_ok = ai.tag_of(ko) == hashlib.sha3_256(bytes.fromhex(ko)).hexdigest()[:16]
    av = {'owner': ko, 'a0_n': 2, 'a0_0_who': ka, 'a0_1_who': kb, 'a0_start': 4000,
          'a1_n': 1, 'a1_0_who': kx, 'a1_start': 4000}
    S = 100000

    def pool(s_a, since_a):
        return {'S': S, 'epochlen': 400, f'tag_{to}': ko, f'tag_{ta}': ka, f'tag_{tb}': kx,     # tb planted: another key
                f's_{ta}': s_a, f'since_{ta}': since_a, f'w9_{ta}': 4, f'w8_{ta}': 6, f'W9_{ta}': 600, f'w6_{ta}': 0,
                f'w9_{tb}': 3}
    d_half = ai.identity(av, pool(S // 2, 3000), [0], {'m1': to})
    d_full = ai.identity(av, pool(3 * S, 3000), [0], {'m1': to})
    d_new = ai.identity(av, pool(S, 3900), [0], {'m1': to})
    rows = {r['label']: r for r in d_half['rounds'][0]['auditors']}
    ext = [r for r in d_half['rounds'][0]['auditors'] if r['role'] == 'auditor' and r['tag_ok']][0]
    bad = [r for r in d_half['rounds'][0]['auditors'] if r['role'] == 'auditor' and not r['tag_ok']]
    w_full = [r for r in d_full['rounds'][0]['auditors'] if r['tag_ok'] and r['role'] == 'auditor'][0]['weight']
    w_new = [r for r in d_new['rounds'][0]['auditors'] if r['tag_ok'] and r['role'] == 'auditor'][0]['weight']
    weights = ext['credits'] == 10 and ext['weight'] == 15.0 and w_full == 20.0 and w_new == 10.0 and ext['continuity'] == 2
    # a round whose only revealer is a zero-weight outsider is not independently audited (weight, not count)
    d_zero = ai.identity(av, {'S': S, 'epochlen': 400}, [1], {'m1': to})
    zero = d_zero['rounds'][0]['weight_external'] == 0 and d_zero['rounds'][0]['independently_audited'] is False
    indep = d_half['rounds'][0]['independently_audited'] is True and d_half['rounds'][0]['weight_external'] == 15.0
    # header fallback for a non-member: its miniblocks in the headers of the window
    hdrs = [{'miners': ['X', 'X', 'Y']}, {'miners': ['X']}]
    d_fb = ai.identity(av, {'S': S, 'epochlen': 400}, [1], {'m1': to}, headers_fn=lambda lo, hi: hdrs,
                       addr_key=lambda m: kx if m == 'X' else _key(9))
    fb = d_fb['rounds'][0]['auditors'][-1]
    fallback = fb['source'] == 'headers' and fb['credits'] == 3 and fb['weight'] == 3.0
    # clusters merge identities into one weight block
    lab = [r['label'] for r in d_half['rounds'][0]['auditors'] if r['role'] == 'auditor']
    d_cl = ai.identity(av, pool(S // 2, 3000), [0], {'m1': to}, clusters=[lab])
    blocks = d_cl['rounds'][0]['weight_blocks']
    grouped = len(blocks) == 1 and sorted(blocks[0]['members']) == sorted(lab) and blocks[0]['weight'] == 15.0
    chk = ai.check(d_half) == [] and ai.check(dict(d_half, leak=ko)) != []
    ok = tag_ok and len(bad) == 1 and weights and zero and indep and fallback and grouped and chk and rows['m1']['ours']
    return ok, {'bad_tags': len(bad), 'ext': (ext['credits'], ext['weight']), 'full': w_full, 'new': w_new, 'zero': zero,
                'fallback': fallback, 'grouped': grouped}


# ───────────────────────────── AS3 clustering ─────────────────────────────
def _rounds(entries, reveals, W=20, R=20):
    return [{'round': i, 'start': 1000 * i, 'W': W, 'R': R, 'enter': {w: (1000 * i + e, 600) for w, e in entries[i].items()},
             'reveal': dict(reveals[i]), 'salt': {}} for i in range(len(entries))]


def kat_as3(over):
    ac = _mod(_root(over), 'cluster')
    syb = _rounds([{'s1': 3, 's2': 3, 's3': 3}] * 4, [{'s1': 2, 's2': 2, 's3': 2}] * 4)
    ind = _rounds([{'h1': 1, 'h2': 7, 'h3': 15}, {'h1': 4, 'h2': 12, 'h3': 18}, {'h1': 9, 'h2': 2, 'h3': 13}, {'h1': 6, 'h2': 16, 'h3': 0}],
                  [{'h1': 1, 'h2': 9, 'h3': 17}, {'h1': 5, 'h2': 11, 'h3': 2}, {'h1': 14, 'h2': 3, 'h3': 8}, {'h1': 0, 'h2': 19, 'h3': 6}])
    ds, di = ac.score(syb), ac.score(ind)
    ent = ac.score(_rounds([{'s1': 3, 's2': 3, 's3': 3}] * 4, [{'s1': 1, 's2': 6, 's3': 12}, {'s1': 4, 's2': 9, 's3': 0},
                                                              {'s1': 15, 's2': 2, 's3': 7}, {'s1': 11, 's2': 17, 's3': 5}]))
    entry_only = [c['members'] for c in ent['clusters']] == [['s1', 's2', 's3']]          # same-block entry alone suffices
    one = ds['clusters'] == [{'members': ['s1', 's2', 's3'], 'size': 3}] and all(p['flagged'] for p in ds['pairs'])
    none = di['clusters'] == [] and not any(p['flagged'] for p in di['pairs'])
    real = None
    fs = [f for f in [REAL_ROOT / 'harness/runtime/gt_cycle_mainnet_20261119T191800.json',
                      Path.home() / 'derohe-persist/record-outbox/harness/runtime/gt_cycle_mainnet_20261120T021810.json'] if f.exists()]
    if fs:
        rs = []
        for f in fs:
            rs += ac.rounds_from_record(json.loads(f.read_text()))
        real = [c['members'] for c in ac.score(rs)['clusters']] == [['m2', 'm3', 'm4', 'm5']]
    tail = abs(ac.binom_tail(2, 4, 0.05) - (1 - 0.95 ** 4 - 4 * 0.05 * 0.95 ** 3)) < 1e-12
    ok = one and none and entry_only and real is not False and tail and ac.check(ds) == []
    return ok, {'syb': ds['clusters'], 'ind': di['clusters'], 'real_m2_m5': real, 'p_syb': ds['pairs'][0]['p']}


# ───────────────────────────── AS4 node diversity ─────────────────────────────
def kat_as4(over):
    at = _mod(_root(over), 'at')
    ca = _mod(_root(over), 'caudit')
    f = lambda st, pr=100, h='aaa', w=5: {'chain': {'hash_at_upto': h, 'version': 'v'}, 'ident': {'started_at': st, 'prunedheight': pr, 'network': 'Mainnet', 'white': w, 'grey': 1}}   # noqa: E731
    same = at.nodes_distinct([f(1000), f(1010, w=9)])              # one node read twice under two names
    two = at.nodes_distinct([f(1000), f(5000)])
    two_pr = at.nodes_distinct([f(1000), f(1000, pr=7)])
    agree = at.chain_agree([f(1000), f(5000)]) and not at.chain_agree([f(1000), f(5000, h='bbb')])
    rec = {'results': {'audits': [{'audit_round': 0, 'task': 1, 'nodes': {'m1': f(1000), 'm2': f(1005)}},
                                  {'audit_round': 1, 'task': 4, 'nodes': {'m1': f(1000), 'm2': f(9000)}},
                                  {'audit_round': 2, 'task': 1}]}}
    det = ca.detection(rec)
    cap = [d['detection_capable'] for d in det] == [False, True, False] and [d['nodes_distinct'] for d in det] == [1, 2, 0]

    class N:
        def __init__(self, up):
            self.up = up

        def __call__(self, m, p=None):
            if m == 'DERO.GetInfo':
                return {'version': '3.6.0', 'topoheight': 50, 'treehash': 'f' * 64, 'uptime': self.up, 'prunedheight': 0,
                        'white_peerlist_size': 3, 'grey_peerlist_size': 1, 'network': 'Simulator'}
            if m == 'DERO.GetBlockHeaderByTopoHeight':
                return {'block_header': {'timestamp': 1_000_000 * 1000 - 7000}}
            if m == 'DERO.GetBlock':
                return {'block_header': {'hash': 'c' * 64}}
            raise RuntimeError(f'{m}: no such method')
    fp = at.node_fingerprint(N(500), 30, now=1_000_000)
    fpok = (fp['chain']['tip_age_s'] == 7 and fp['ident']['started_at'] == 999_500 and len(fp['chain']['hash_at_upto']) == 12
            and len(fp['chain']['treehash']) == 12)
    ok = same == 1 and two == 2 and two_pr == 2 and agree and cap and fpok
    return ok, {'same': same, 'two': two, 'agree': agree, 'det': det, 'fp': fp}


# ───────────────────────────── a synthetic chain served by fake nodes ─────────────────────────────
def real_st():
    if 'st' not in _REAL:
        _REAL['st'] = _mod(REAL_ROOT, 'st')
    return _REAL['st']


def _chain(R, c, n=400, wrong_diff_at=None, slot9_at=None):
    """heights 0..n; difficulty by the tree's own rule (sentinel_tasks.expected_difficulty) from a varied timestamp
    series; a planted wrong difficulty / missing slot if asked."""
    st = real_st()
    blocks, ts, diff = {}, {}, {}
    for h in range(0, n + 1):
        ts[h] = 1_700_000_000_000 + h * 18000 + ((h * 7919) % 9000) - 4500
        if h < 2:
            diff[h] = 400000
        else:
            diff[h] = st.expected_difficulty(diff[h - 1], ts[h - 1] - ts[h - 2], R)
    for h in range(0, n + 1):
        d = diff[h] + (1 if h == wrong_diff_at else 0)
        miners = [f'mnr{h}_{i}' for i in range(9 if h == slot9_at else 10)]
        blocks[h] = {'height': h, 'topoheight': h, 'hash': _sha(f'blk{h}'), 'difficulty': str(d), 'timestamp': ts[h],
                     'tips': [_sha(f'blk{h - 1}')] if h else [], 'miners': miners, 'reward': st.RI.calc_block_reward(h, c),
                     'txcount': 0}
    return blocks


def _uv(x):
    out = b''
    while True:
        b = x & 0x7f
        x >>= 7
        if x:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def _cbor_map(d):
    def enc(v):
        if isinstance(v, int):
            return (bytes([0x18, v]) if 24 <= v < 256 else bytes([v])) if v < 256 else bytes([0x19]) + v.to_bytes(2, 'big')
        if isinstance(v, str):
            b = v.encode()
            return bytes([0x60 | len(b)]) + b if len(b) < 24 else bytes([0x78, len(b)]) + b
        if isinstance(v, bytes):
            return bytes([0x58, len(v)]) + v
        raise TypeError(v)
    out = bytes([0xa0 | len(d)])
    for k, v in d.items():
        out += enc(k) + enc(v)
    return out


def build_sc_tx(fee, burn, scid, entry, a=3, asset=b'\x00' * 32):
    """a serialised SC_TX in transaction.go's layout (version 1, one payload with ring 2), SCDATA CBOR {SC_ACTIONU 0,
    SC_IDH scid, entrypointS entry, aU a}; the proofs are not appended (parse_tx_flows does not read them)."""
    body = _uv(1) + _uv(100) + _uv(0) + _uv(5) + _uv(0)              # version, height, (reserved), type SC_TX, value
    body += _uv(0) + b'\x00' * 32 + _uv(1)                            # (reserved), blid, payloads
    body += _uv(burn) + asset + b'\x00' + b'\x00' * 145 + bytes([1]) + bytes([1]) + _uv(fee) + b'\x02' * 33
    body += b'\x00' * 2 + b'\x02' * 66 + b'\x00' * 32                 # pointers, C, roothash
    sd = _cbor_map({'SC_ACTIONU': 0, 'SC_IDH': scid, 'entrypointS': entry, 'aU': a})
    return body + _uv(len(sd)) + sd


class FakeNode:
    """a read-only node over a synthetic chain: GetInfo, GetBlock, the header calls, GetTransaction, GetSC (balance at a
    topoheight), GetEmissionAudit (checkpoints at 100, 200, 300 over the chain's own flows)."""

    def __init__(self, blocks, uptime, txs=None, sc_bal=None, cps=None, tip=None):
        self.b, self.up, self.txs, self.sc_bal, self.cps = blocks, uptime, txs or {}, sc_bal or {}, cps or []
        self._tip = tip if tip is not None else max(blocks)
        self.tipref = None              # the FakeAudit whose height is the chain tip (the sim cycle)
        self.calls = 0

    @property
    def tip(self):
        return self.tipref.h if self.tipref is not None else self._tip

    def __call__(self, m, p=None):
        self.calls += 1
        p = p or {}
        if m == 'DERO.GetInfo':
            return {'height': self.tip, 'topoheight': self.tip, 'version': '3.6.0-sim', 'uptime': self.up, 'prunedheight': 0,
                    'treehash': 'e' * 64, 'white_peerlist_size': 2, 'grey_peerlist_size': 0, 'network': 'Simulator'}
        if m == 'DERO.GetBlock':
            b = self.b[int(p['height'])]
            tx = [t for t, x in self.txs.items() if x[0] == b['height']]
            js = {'miniblocks': [{'Final': i == len(b['miners']) - 1} for i in range(len(b['miners']))], 'tx_hashes': tx}
            return {'block_header': b, 'json': json.dumps(js)}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': dict(self.b[min(int(p['topoheight']), self.tip)], timestamp=int(time.time() * 1000) - 4000)}
        if m == 'DERO.GetTransaction':
            return {'txs_as_hex': [self.txs[t][1].hex() for t in p['txs_hashes']], 'txs': [{} for _ in p['txs_hashes']]}
        if m == 'DERO.GetSC':
            t = int(p.get('topoheight', self.tip))
            return {'balance': sum(v for (s, h), v in self.sc_bal.items() if s == p['scid'] and h <= t)}
        if m == 'DERO.GetEmissionAudit':
            return {'series': {'last': self.cps}, 'formula_supply': 10 ** 15}
        raise RuntimeError(f'{m}: not served')


def _flows_fixture(c):
    """SC deposits and a payout at known heights, and checkpoints whose differences are the chain's true flows."""
    scid = bytes.fromhex(_sha('scid-x'))
    txs = {_sha('t1'): (150, build_sc_tx(600, 3075, scid, 'Enter')), _sha('t2'): (250, build_sc_tx(244, 0, scid, 'Withdraw')),
           _sha('t3'): (260, build_sc_tx(600, 15000, scid, 'Post'))}
    sc_bal = {(scid.hex(), 150): 3075, (scid.hex(), 250): -3000, (scid.hex(), 260): 15000}
    st = real_st()
    cum = {'fees': 0, 'sc_deposits': 0, 'sc_payouts': 0, 'formula_emission': 0}
    cps = []
    for h in range(1, 301):
        cum['formula_emission'] += st.RI.calc_block_reward(h, c)
        if h == 150:
            cum['fees'] += 600
            cum['sc_deposits'] += 3075
        if h == 250:
            cum['fees'] += 244
            cum['sc_payouts'] += 3000
        if h == 260:
            cum['fees'] += 600
            cum['sc_deposits'] += 15000
        if h % 100 == 0:
            cps.append(dict(cum, kind='checkpoint', height=h, segment_from=1, segment_to=h))
    return txs, sc_bal, cps


# ───────────────────────────── AS5 task 4 ─────────────────────────────
def kat_as5(over):
    st = _mod(_root(over), 'st')
    R, c = real_rules_consts()
    good = _chain(R, c, 60)
    blocks = [dict(b, finals=1) for b in [good[h] for h in range(8, 41)]]
    lines, s = st.consensus_lines(blocks, R)
    ans = st.consensus_answer(blocks, R)[0]
    honest = s['bad'] == 0 and s['difficulty_checked'] == 31 and lines[-1] == 'total:31:0:31'
    bad_d = [dict(b, finals=1) for b in [_chain(R, c, 60, wrong_diff_at=20)[h] for h in range(8, 41)]]
    l2, s2 = st.consensus_lines(bad_d, R)
    R2 = json.loads(json.dumps(R))
    R2['diff_m']['value'] = int(R2['diff_m']['value']) + 1
    mutated = st.consensus_answer(blocks, R2)[0] != ans and st.consensus_lines(blocks, R2)[1]['bad'] > 0
    slot = [dict(b, finals=1) for b in [_chain(R, c, 60, slot9_at=30)[h] for h in range(8, 41)]]
    two_f = [dict(b, finals=2 if b['height'] == 25 else 1) for b in blocks]
    ok = honest and s2['bad'] >= 1 and any(x.startswith('20:') and x.endswith(':0') for x in l2) and mutated and st.consensus_lines(slot, R)[1]['bad'] == 1 \
        and st.consensus_lines(two_f, R)[1]['bad'] == 1
    return ok, {'honest': s, 'wrong': s2, 'mutated_differs': mutated}


# ───────────────────────────── AS6 task 5 ─────────────────────────────
def kat_as6(over):
    st = _mod(_root(over), 'st')
    R, c = real_rules_consts()
    scid = bytes.fromhex(_sha('scid-x'))
    p = st.parse_tx_flows(build_sc_tx(612, 3075, scid, 'Enter', a=7))
    parsed = (p['type'] == 'SC_TX' and p['fees'] == 612 and p['dero_burn'] == 3075 and p['sc']['scid'] == scid
              and p['sc']['entrypoint'] == 'Enter' and p['sc']['args'].get('aU') == 7 and p['sc']['action'] == 'call')
    tok = st.parse_tx_flows(build_sc_tx(600, 50, scid, 'Enter', asset=bytes.fromhex(_sha('token'))))
    parsed = parsed and tok['dero_burn'] == 0 and tok['fees'] == 600      # a token burn is not a DERO deposit
    txs, sc_bal, cps = _flows_fixture(c)
    node = FakeNode(_chain(R, c, 330), 100, txs, sc_bal, cps)
    rows = st.fetch_flows(node, 101, 300, c)
    ans, summ = st.flows_answer(rows)
    cc = st.cross_check(rows, cps)
    good = cc['ok'] and cc['pairs'] == 2 and summ['fees'] == 1444 and summ['deposits'] == 18075 and summ['payouts'] == 3000
    bad_cps = json.loads(json.dumps(cps))
    bad_cps[2]['fees'] += 1
    cb = st.cross_check(rows, bad_cps)
    mism = (not cb['ok']) and len(cb['mismatches']) == 1 and cb['mismatches'][0]['field'] == 'fees'
    fl = st.flag({'max_flow': 100, 'fees': 5, 'deposits': 0, 'payouts': 0, 'base': 0}, 1_000_000)
    fl2 = st.flag({'max_flow': 1, 'fees': 2_000_000, 'deposits': 0, 'payouts': 0, 'base': 0}, 1_000_000)
    flags = [g for g, _ in fl] == ['NOTABLE'] and [g for g, _ in fl2] == ['FAIL']
    al = st.aligned_range(cps, 330) == (201, 300) and st.aligned_range(cps, 310) == (101, 200)
    ok = parsed and good and mism and flags and al
    return ok, {'parsed': parsed, 'summ': summ, 'cc': cc, 'mismatch': cb['mismatches'], 'flags': (fl, fl2)}


# ───────────────────────────── AS7 GT-B61 ─────────────────────────────
def kat_as7(over):
    ca = _mod(_root(over), 'caudit')
    rec = {'start_height': 100, 'end_height': 200, 'sc_balances_start_atomic': {'attest': 0, 'audit': 0},
           'sc_balances_atomic': {'attest': 12300 + 500, 'audit': 3000},
           'calls': [{'sc': 'attest', 'entry': 'Claim'}, {'sc': 'audit', 'entry': 'Post'}]}
    flows = [{'contract': 'attest', 'height': 150, 'dero_in': 12300, 'dero_out': 12300, 'out_height': None},
             {'contract': 'attest', 'height': 90, 'dero_in': 7000, 'dero_out': None, 'out_height': None},
             {'contract': 'prize', 'height': 150, 'dero_in': 999, 'dero_out': None}]
    ours, allk, ext, np_ = ca.kept_split(rec, flows)
    third = ours == 3500 and allk == 15800 and ext == 12300 and np_ == []
    out_in = ca.external_net(rec, [{'contract': 'attest', 'height': 150, 'dero_in': 12300, 'dero_out': 12300, 'out_height': 180}]) == 0
    rec2 = {'start_height': 1, 'end_height': 9, 'sc_balances_start_atomic': {'attest': 0, 'audit': 30000, 'prize': 0},
            'sc_balances_atomic': {'attest': 7380, 'audit': 45000, 'prize': 25000}, 'calls': [{'sc': 'audit', 'entry': 'Post'}]}
    k2 = ca.kept_split(rec2, [])
    audit_only = k2 == (15000, 15000, 0, ['attest', 'prize'])
    legacy = ca.kept_split({'sc_balances_start_atomic': {'prize': 0}, 'sc_balances_atomic': {'prize': 2000, 'service': 1000}}, [])[0] == 3000
    ok = third and out_in and audit_only and legacy
    return ok, {'split': (ours, allk, ext, np_), 'audit_only': k2, 'legacy': legacy, 'out_in': out_in}


# ───────────────────────────── the in-process sim cycle (AS8/AS9) ─────────────────────────────
def _sim(root, nodes, names=('m1', 'm2', 'm3', 'm4'), daemons=None, drill_k=None):
    """a gt_cycle.Cycle over FakeAudit (gt_audit v3.3 restated, harness/kat/test_gt_r34r3.py) and fake nodes."""
    r3 = _mod(root, 'r3')
    gc = _mod(root, 'cycle')
    import reward_intel as RI
    import sentinel_tasks as STm
    R, c = real_rules_consts()
    RI.constants = lambda root=None: (c, {})
    STm.rules = lambda root=None: R
    RI.Rpc = lambda url=None, **k: nodes[url]
    P = {'bond': 1200, 'commitw': 20, 'revealw': 20, 'maxn': 8, 'efee': 1}
    class FA(r3.FakeAudit):
        def Post(self, who, a, dero, addr):          # + the round's task, from, upto (gt_audit.bas Post:110-130)
            n = self.g['na']
            ok = super().Post(who, a, dero, addr)
            if ok:
                self.s.update({f'a{n}_task': a['task'], f'a{n}_from': a['from'], f'a{n}_upto': a['upto']})
            return ok
    sc = FA(**P)
    sc.h = 400
    for nd in nodes.values():
        nd.tipref = sc
    cy = object.__new__(gc.Cycle)
    cy.a = types.SimpleNamespace(network='sim', audit_scids=None, allow_zero=False, fast_confirm=False, auditor_daemons=daemons or {},
                                 verifier_daemon=None, drill_k=drill_k, publish_beacon=None)
    cy.run = types.SimpleNamespace(state={'scids': {'audit': 'f' * 64}}, event=lambda *a, **k: None, save=lambda: None)
    cy.names, cy.addr = list(names), {n: ADDR_A for n in names}
    cy.ev = lambda kind, **kw: None
    cy.P = {'audit': dict(P)}
    cy.net = {'daemon': 'nodeA:1'}
    cy.height = lambda: sc.h
    cy.wait_height = lambda h, timeout=0: setattr(sc, 'h', max(sc.h, h))
    cy.vars = lambda key: (sc.vars(), 0)
    cy.par = lambda jobs: [f() for f in jobs]
    cy.fees = []

    def call(who, key, entry, args=None, dero=0, **kw):
        a = {x['name']: x['value'] for x in args or []}
        cy.fees.append({'who': who, 'sc': key, 'entry': entry, 'bh': sc.h, 'fee': 600})
        return sc.call(who, entry, a, dero, cy.addr[who])
    cy.call = call
    return gc, cy, sc


def _nodes(R, c, b_kw=None):
    txs, sc_bal, cps = _flows_fixture(c)
    a = FakeNode(_chain(R, c, 800), 1000, txs, sc_bal, cps)
    b = FakeNode(_chain(R, c, 800, **(b_kw or {})), 9000, txs, sc_bal, cps)
    return {'http://nodeA:1/json_rpc': a, 'http://nodeB:2/json_rpc': b}


def kat_as8(over):
    root = _root(over)
    R, c = real_rules_consts()
    nodes = _nodes(R, c)
    gc, cy, sc = _sim(root, nodes)
    d_all = cy.audit_round(1, 15000, drill='D-ALL')
    gc, cy, sc = _sim(root, nodes, drill_k=1)
    d_part = cy.audit_round(1, 15000, drill='D-PART')
    gc, cy, sc = _sim(root, nodes)
    rounds = []
    for _ in range(4):
        rounds.append(cy.audit_round(1, 15000))
        sc.h += 5
    sys.path.insert(0, str(root / 'harness/gametheory'))
    ai = _mod(root, 'ident')
    tags = {n: ai.tag_of(n.encode().hex()) for n in cy.names}
    syb_ok, syb_checks = gc.syb_verdict(rounds, cy.fees, cy.P, sc.vars(), tags)
    labels = d_all.get('drill_kind') == 'D-ALL' and d_part.get('drill_kind') == 'D-PART' and 'drill D-ALL' in gc.beacon_entry(d_all)[1]
    k, val, fr, up = gc.beacon_entry(d_part)
    ids = ['%064x' % i for i in range(16, 0, -1)]
    ents = gc.beacon_scid_entries({'audit_round': 2, 'from': 9, 'upto': 9}, ids)
    back = sorted(x for e in ents for x in e[1].split(','))
    lists = (len(ents) == 3 and all(len(e[1]) <= 512 and len(e[0]) <= 32 for e in ents) and back == sorted(ids)
             and _sha('\n'.join(back)) == gc.turnstile_record(ids)['scids_sha256'])
    try:
        gc.beacon_entries_of({'beacon': ['k' * 33, 'v', 1, 2]})
        limits = False
    except ValueError:
        limits = gc.beacon_entries_of({'beacon': [['a', 'b', 1, 1], ['c', 'd', 2, 3]]}) == [('a', 'b', 1, 1), ('c', 'd', 2, 3)]
    beacon = len(k) <= 32 and len(val) <= 512 and fr <= up and 'C1 DISPUTE-CORRECT' in val and lists and limits
    pre_rec = {'network': 'sim', 'results': {'audits': [d_all]}}
    argv = gc.drill_argv('D-ALL', None, 1, 3)
    pre = (gc.drill_preflight_ws3(pre_rec, 'D-ALL', argv) and not gc.drill_preflight_ws3(pre_rec, 'D-ALL', dict(argv, auditors=4))
           and not gc.drill_preflight_ws3(dict(pre_rec, network='mainnet'), 'D-ALL', argv)
           and not gc.drill_preflight_ws3(pre_rec, 'D-PART', gc.drill_argv('D-PART', 1, 1, 3)))
    with contextlib.redirect_stdout(io.StringIO()):
        rc = gc.main(['--network', 'mainnet', '--mainnet-confirm', '--drill', 'D-ALL', '--wallets', 'm1,m2,m3,m4'])
    ok = (d_all['drill']['ok'] and d_all['verify']['verdict'] == 'COLLUDED-WRONG' and int(d_all['verdict']['disp']) == 0
          and d_part['drill']['ok'] and d_part['verify']['verdict'] == 'DISPUTE-CORRECT' and int(d_part['verdict']['disp']) == 1
          and syb_ok and labels and beacon and pre and rc == 2 and all(r['verify']['verdict'] == 'VERIFIED' for r in rounds))
    return ok, {'d_all': (d_all['verify']['verdict'], d_all['drill']), 'd_part': (d_part['verify']['verdict'], d_part['drill']),
                'syb': syb_checks, 'labels': labels, 'beacon': beacon, 'pre': pre, 'rc': rc}


def kat_as9(over):
    root = _root(over)
    R, c = real_rules_consts()
    nodes = _nodes(R, c)
    dm = {'m1': 'nodeA:1', 'm2': 'nodeA:1', 'm3': 'nodeB:2'}
    gc, cy, sc = _sim(root, nodes, names=('m1', 'm2', 'm3'), daemons=dm)
    t4 = cy.audit_round(4, 15000)
    t5 = cy.audit_round(5, 15000)
    both = all(int(x['verdict']['disp']) == 0 and x['verify']['verdict'] == 'VERIFIED' and x['nodes_distinct'] == 2
               and x['chain_agree'] for x in (t4, t5))
    bad = _nodes(R, c, {'wrong_diff_at': 365})
    gc, cy, sc = _sim(root, bad, names=('m1', 'm2', 'm3'), daemons=dm)
    w4 = cy.audit_round(4, 15000)
    # R34 GT-B100: the truth is recomputed on BOTH auditor nodes; node B's differs, so C1 reads NODES-DISAGREE (was
    # VERIFIED with junk dissent 1 while the verifier read node A only); node A's own reading stays VERIFIED
    planted = int(w4['verdict']['disp']) == 1 and int(w4['verdict']['nd']) == 1 and w4['verify']['verdict'] == 'NODES-DISAGREE' \
        and (w4['verify']['facts'].get('node_verdicts') or {}).get('node of m2') == 'VERIFIED'
    ok = both and planted and t4['summary']['bad'] == 0
    return ok, {'t4': (t4['verdict'], t4['verify'], t4.get('nodes_distinct')), 't5': t5['summary'], 'w4': w4['verdict']}


# ───────────────────────────── AS10 sentinel response ─────────────────────────────
def kat_as10(over):
    root = _root(over)
    sr = _mod(root, 'respond')
    verify = {'rounds': [{'round': 1, 'task': 1, 'from': 10, 'upto': 39, 'verdict': 'COLLUDED-WRONG', 'drill': None},
                         {'round': 2, 'task': 1, 'from': 10, 'upto': 39, 'verdict': 'SPONSOR-WRONG', 'drill': 'planted-wrong'}]}
    cycle = {'results': {'audits': [{'audit_round': 3, 'task': 4, 'from': 1, 'upto': 30, 'verdict': {'disp': 1, 'nd': 1}},
                                    {'audit_round': 4, 'task': 1, 'from': 1, 'upto': 30, 'planted_wrong': True, 'verdict': {'disp': 1, 'nd': 4}}]}}
    task5 = {'task': 5, 'from': 1, 'upto': 100, 'summary': {'cross_check': {'mismatches': [{'field': 'fees'}]}, 'flags': []}}
    trig = sr.triggers(verify, cycle, task5)
    want = [('C1', 1), ('contract', 3), ('task 5', None)]
    trig_ok = [(t['source'], t.get('round')) for t in trig] == want
    ran = []
    track = TMP / f'track_{uuid.uuid4().hex[:6]}.json'
    shutil.copy(REAL_ROOT / 'harness/loop/disclosure_track.json', track)
    a = types.SimpleNamespace(daemon=['nodeA:1'], second_daemon='nodeB:2', network='sim', window=600, track=str(track),
                              round_id='R34', height=500)
    r = sr.Responder(a, runner=lambda argv: (ran.append(sr.refuse_forbidden(argv)), (0, 'disclosure track PASS (x)'))[1],
                     compute=lambda hp, t: _sha(f'{hp}-{t["from"]}' if hp == 'nodeB:2' else f'nodeA:1-{t["from"]}'),
                     notify_dir=TMP / 'notify', now=lambda: 1_795_000_000)
    with contextlib.redirect_stdout(io.StringIO()) as so:
        doc, rel = r.respond(trig)
    steps = {s['step']: s for s in doc['steps']}
    for need in ('capture consensus_intel + peer_intel', 'disclosure_track --live', 'notify', 'disclosure_track fact'):
        steps.setdefault(need, {'ok': False, 'verdict': None})     # a skipped step is an assertion failure, not a KeyError
    pf = TMP / 'notify/pending.jsonl'
    note = pf.read_text().splitlines() if pf.exists() else []          # r34 fix B1: a missing file is an assertion, not a crash
    facts = json.loads(track.read_text())['facts']
    fact = [f for f in facts if f['id'].startswith('WS3-SR-')]
    re_d = [s for s in doc['steps'] if s['step'].startswith('rederive')]
    resp = (len(re_d) == 3 and all(s['ok'] and s.get('agree') is False for s in re_d if s.get('first_prefix'))
            and steps['capture consensus_intel + peer_intel']['ok'] and steps['disclosure_track --live']['verdict'] == 'PASS'
            and steps['notify']['ok'] and len(note) == 1 and 'PUSH-NOTIFY' in so.getvalue()
            and steps['disclosure_track fact']['ok'] and len(fact) == 1 and fact[0]['status'] == 'MEASURED'
            and any('consensus_intel.py' in x[0] for x in ran) and any('peer_intel.py' in x[0] for x in ran)
            and any('disclosure_track.py' in x[0] and '--live' in x for x in ran) and sr.check(doc) == [])
    refused = []
    for bad in (['harness/x.py', 'pop', '10'], ['x', '--pop-blocks'], ['rewind'], ['resync']):
        try:
            sr.refuse_forbidden(bad)
            refused.append(False)
        except PermissionError:
            refused.append(True)
    quiet, _ = sr.Responder(a, runner=lambda argv: (0, ''), notify_dir=TMP / 'notify2').respond([])
    intel = sr.intel_status({'captured': '2026-11-20T10:00:00+00:00', 'detectors': [{'id': 'D12-fork-fingerprint', 'grade': 'OBSERVED'}]},
                            {'captured': '2026-11-20T10:10:00+00:00', 'detectors': [{'id': 'D2', 'grade': 'ANOMALY'}]},
                            datetime_ts('2026-11-20T10:20:00+00:00'))
    intel_ok = intel['fresh'] and intel['alarm'] and intel['context']['peer D2'] == 'ANOMALY'
    ok = trig_ok and resp and all(refused) and quiet['status']['state'] == 'quiet' and sr.check(quiet) == [] and intel_ok
    return ok, {'trig': [(t['source'], t.get('round')) for t in trig], 'steps': {k: v['ok'] for k, v in steps.items()},
                'refused': refused, 'fact': [f['id'] for f in fact], 'intel': intel}


def datetime_ts(s):
    import datetime
    return datetime.datetime.fromisoformat(s).timestamp()


# ───────────────────────────── AS11 effects only, facts ─────────────────────────────
def kat_as11(over):
    root = _root(over)
    dt = _mod(root, 'dt')
    hits = {}
    for key in ('verify', 'ident', 'cluster', 'st', 'respond'):
        txt = (root / PATHS[key]).read_text()
        h = dt.lint_text(txt)
        if h:
            hits[key] = h
    t5 = {'task': 5, 'from': 7928701, 'upto': 7928800, 'summary': {'blocks': 100, 'base': 3075000, 'fees': 1576, 'deposits': 0,
          'payouts': 19800, 'registrations': 0, 'max_flow': 19800, 'flags': [],
          'cross_check': {'pairs': 1, 'overlap_heights': 100, 'mismatches': [], 'ok': True}}}
    f = dt.flows_fact(t5, 'R34', root=root)
    f2 = dt.flows_fact(dict(t5, summary=dict(t5['summary'], cross_check={'pairs': 1, 'mismatches': [{'field': 'fees'}]})), 'R34', root=root)
    anchors = all(dt.resolve(a, root=root)['status'] == 'OK' for a in f['anchors'])
    ok = not hits and f['status'] == 'MEASURED' and anchors and 'match' in f['title'] and 'FAILED' in f2['title'] \
        and dt.lint(f, 'f') == [] and 'X-SUPPLY' in f['claims']
    return ok, {'lint': hits, 'fact': f['id'], 'anchors': anchors}


# ───────────────────────────── AS12 the KIT gate ─────────────────────────────
def kat_as12(over):
    root = _root(over)
    spec = importlib.util.spec_from_file_location(f'asg_{uuid.uuid4().hex[:6]}', root / 'harness/kit/audit_security_gate.py')
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    av, ai = _mod(root, 'verify'), _mod(root, 'ident')
    box = TMP / f'gbox_{uuid.uuid4().hex[:6]}'
    rt = box / 'harness/runtime'
    rt.mkdir(parents=True)
    g.ROOT = TMP / 'empty_root'
    (g.ROOT / 'harness/runtime').mkdir(parents=True, exist_ok=True)
    for rel in ('harness/gametheory', 'playbooks', 'harness/kit'):
        if not (g.ROOT / rel).exists():
            shutil.copytree(root / rel, g.ROOT / rel, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    missing = g.gate('mainnet', box)['missing'] == ['V1', 'V2']
    vrow = {'round': 0, 'verdict': 'VERIFIED', 'drill': None}
    # R35 GT-B126: a mainnet verify record carries its one-seal verifier node count (V1 fails below 2)
    vdoc = {'schema': av.SCHEMA, 'rounds': [vrow], 'summary': {'VERIFIED': 1}, 'alarms_not_drill': [], 'verifier_nodes_distinct': 2,
            'verifier_chain_agree': True}
    idoc = {'schema': ai.SCHEMA, 'rounds': [{'round': 0, 'auditors': [], 'weight_external': 0, 'independently_audited': False}],
            'summary': {'tags_ok': True, 'weight_ours': 0, 'weight_external': 0, 'rounds_independently_audited': 0}}
    (rt / 'gt_audit_verify_mainnet.json').write_text(json.dumps(vdoc))
    (rt / 'gt_auditor_identity_mainnet.json').write_text(json.dumps(idoc))
    good = g.gate('mainnet', box)['ok'] is True
    alarm = dict(vdoc, rounds=[dict(vrow, verdict='COLLUDED-WRONG')], alarms_not_drill=[0])
    (rt / 'gt_audit_verify_mainnet.json').write_text(json.dumps(alarm))
    unanswered = g.gate('mainnet', box)['ok'] is False
    lie = dict(idoc, rounds=[dict(idoc['rounds'][0], independently_audited=True)])
    (rt / 'gt_audit_verify_mainnet.json').write_text(json.dumps(vdoc))
    (rt / 'gt_auditor_identity_mainnet.json').write_text(json.dumps(lie))
    count_lie = g.gate('mainnet', box)['ok'] is False
    # r34 fix B2: what answers an alarm, by record content and record time, never by file mtime
    (rt / 'gt_auditor_identity_mainnet.json').write_text(json.dumps(idoc))
    alarm_t = dict(alarm, measured_at='2026-11-20T03:30:55-0800')        # = 11:30:55 UTC
    (rt / 'gt_audit_verify_mainnet.json').write_text(json.dumps(alarm_t))
    old = time.time() - 86400
    os.utime(rt / 'gt_audit_verify_mainnet.json', (old, old))           # every response file below is mtime-newer

    def resp(name, at='2026-11-20T11:40:00+00:00', trig=(('C1', 0),), dry=False, notify=True, state=None):
        d = {'schema': 'sentinel_response/1 (r34 WS3)', 'at': at, 'network': 'mainnet',
             'status': {'state': state or ('alarm' if trig else 'quiet'), 'dry_run': dry,
                        'triggers': [{'source': s, 'round': r, 'why': 'x'} for s, r in trig]},
             'steps': ([{'step': n, 'ok': True} for n in ('capture consensus_intel + peer_intel', 'disclosure_track --live',
                                                         'disclosure_track fact')] if trig else [])
             + ([{'step': 'notify', 'ok': notify}] if trig else []) + [{'step': 'never pop', 'ok': True}]}
        for f in rt.glob('sentinel_response_*.json'):
            f.unlink()
        (rt / f'sentinel_response_{name}.json').write_text(json.dumps(d))
        return g.gate('mainnet', box)['ok']
    b2 = {'quiet': resp('q', trig=()), 'other_round': resp('o', trig=(('C1', 5),)), 'dry_run': resp('d', dry=True),
          'before': resp('b', at='2026-11-20T11:00:00+00:00'), 'notify_failed': resp('n', notify=False),
          'drill_source_for_c1': resp('s', trig=(('drill', 0),))}
    b2_ok = not any(b2.values())
    b2['matching'] = resp('m')
    df = dict(alarm_t, alarms_not_drill=[], drill_failures=[0], rounds=[dict(vrow, verdict='COLLUDED-WRONG', drill='planted-wrong',
                                                                            drill_failed='drill planted-wrong: COLLUDED-WRONG')])
    (rt / 'gt_audit_verify_mainnet.json').write_text(json.dumps(df))
    b2['drill_by_c1_response'] = resp('m2')
    b2['drill_answered'] = resp('m3', trig=(('drill', 0),))
    b2_ok = b2_ok and b2['matching'] is True and b2['drill_by_c1_response'] is False and b2['drill_answered'] is True
    for f in rt.glob('sentinel_response_*.json'):
        f.unlink()
    ok = missing and good and unanswered and count_lie and b2_ok
    return ok, {'missing': missing, 'good': good, 'unanswered': unanswered, 'count_lie': count_lie, 'b2': b2}


# ───────────────────────────── AS13 drill controls ─────────────────────────────
def kat_as13(over):
    root = _root(over)
    av, sr = _mod(root, 'verify'), _mod(root, 'respond')
    T, W, X = _sha('truth'), _sha('wrong'), _sha('other')

    class R:
        def __call__(self, m, p=None):
            return {'height': 10 ** 6}
    av.AT.compute = lambda task, lo, hi, rpc=None, floor=0, **kw: ({'answer': T}, None)

    def run(vars_, kind=None, cycle_ok=None):
        x = {'audit_round': 0, 'task': 1, 'planted_wrong': True, 'verdict': {'disp': 0, 'nd': 0}}
        if kind:
            x['drill_kind'] = kind
        if cycle_ok is not None:
            x['drill'] = {'ok': cycle_ok, 'checks': {}}
        rec = {'results': {'audits': [x]}}
        return av.verify(vars_, [0], R(), [rec], floor=0), rec
    colluded, crec = run(_round_vars(0, T, W, [W, W, W, W]))              # every auditor repeats the planted answer
    good_pw, _ = run(_round_vars(0, T, W, [T, T, T, T]))                   # the expected planted-wrong outcome
    good_all, _ = run(_round_vars(0, T, W, [W, W, W]), 'D-ALL')
    good_part, _ = run(_round_vars(0, T, W, [W, T, T]), 'D-PART')
    bad_dis, _ = run(_round_vars(0, T, W, [X, X, X]))                     # SPONSOR-WRONG but the dissent is wrong too
    bad_all, _ = run(_round_vars(0, T, W, [T, T, T]), 'D-ALL')            # D-ALL whose auditors did not collude: SPONSOR-WRONG
    cyc_bad, cbrec = run(_round_vars(0, T, W, [T, T, T, T]), None, False)  # the expected verdict, but drill.ok False
    trig = sr.triggers(verify=colluded, cycle=crec)
    trig_cycle_only = sr.triggers(cycle=cbrec)
    trig_good = sr.triggers(verify=good_pw)
    omitted = av.check(dict(colluded, drill_failures=[]))
    no_ctl = av.check(dict(good_pw, rounds=[{k: v for k, v in good_pw['rounds'][0].items() if k != 'drill_failed'}]))
    res = {'colluded': (colluded['rounds'][0]['verdict'], colluded['drill_failures']), 'good_pw': good_pw['drill_failures'],
           'good_all': good_all['drill_failures'], 'good_part': good_part['drill_failures'], 'bad_dissent': bad_dis['drill_failures'],
           'cycle_bad': cyc_bad['drill_failures'], 'bad_all': bad_all['drill_failures'], 'trig': [(t['source'], t.get('round')) for t in trig],
           'trig_cycle_only': [(t['source'], t.get('round')) for t in trig_cycle_only], 'trig_good': trig_good,
           'check_omitted': omitted, 'check_no_control': no_ctl}
    ok = (colluded['rounds'][0]['verdict'] == 'COLLUDED-WRONG' and colluded['drill_failures'] == [0]
          and colluded['alarms_not_drill'] == [] and av.check(colluded) == []
          and good_pw['drill_failures'] == [] and good_pw['rounds'][0]['verdict'] == 'SPONSOR-WRONG'
          and good_all['drill_failures'] == [] and good_part['drill_failures'] == []
          and bad_dis['drill_failures'] == [0] and cyc_bad['drill_failures'] == [0] and bad_all['drill_failures'] == [0]
          and res['trig'] == [('drill', 0)] and res['trig_cycle_only'] == [('drill', 0)] and trig_good == []
          and bool(omitted) and bool(no_ctl))
    return ok, res


# R36 B372 (katmut.by_design): the couplings of this file, measured 2026-11-28, each with why it is by design
COUPLED_BY_DESIGN = [
    {'kats': ['AS1', 'AS8', 'AS13'], 'reason': 'AS8 (the sim drills) and AS13 (the drill controls) classify their rounds with the same c1verdict function AS1 pins, so a c1verdict mutant changes every drill verdict as well (a shared classifier, not a weak owner)'},
    {'kats': ['AS5', 'AS9'], 'reason': 'AS9 runs the task-4 rounds on two nodes through the same difficulty recomputation AS5 pins, so a mutated difficulty constant moves both digests by construction'},
]
KATS = [('AS1', kat_as1), ('AS2', kat_as2), ('AS3', kat_as3), ('AS4', kat_as4), ('AS5', kat_as5), ('AS6', kat_as6),
        ('AS7', kat_as7), ('AS8', kat_as8), ('AS9', kat_as9), ('AS10', kat_as10), ('AS11', kat_as11), ('AS12', kat_as12),
        ('AS13', kat_as13)]
OWNERS = {'r34 c1verdict': ['AS1'], 'r34 c1ledger': ['AS1'], 'r34 identity': ['AS2'], 'r34 cluster': ['AS3'],
          'r34 nodes': ['AS4'], 'r34 task4': ['AS5'], 'r34 task5': ['AS6'], 'r34 thirdparty': ['AS7'], 'r34 drills': ['AS8'],
          'r34 diversity': ['AS9'], 'r34 sentinel': ['AS10'], 'r34 facts': ['AS11'], 'r34 gate': ['AS12'],
          'r34 drillctl': ['AS13']}
MUTATIONS = [
    ('verify', "    return 'COLLUDED-WRONG', facts", "    return 'VERIFIED', facts",
     'r34 c1verdict: a unanimous wrong answer reads VERIFIED (collusion undetected)'),
    ('verify', "    if right > 0:\n        return 'DISPUTE-CORRECT', facts", "    if False:\n        return 'DISPUTE-CORRECT', facts",
     'r34 c1verdict: a correct dissent against a partly matched wrong answer reads COLLUDED-WRONG'),
    ('verify', "    if m == 0:\n        return 'SPONSOR-WRONG', facts", "    if m < 0:\n        return 'SPONSOR-WRONG', facts",
     'r34 c1verdict: an unmatched wrong sponsor reads COLLUDED-WRONG'),
    ('verify', "    if r['sa'] == truth:", "    if r['sa'] == r['win'] or r['sa'] == truth:",
     'r34 c1verdict: the contract winner is trusted as the truth'),
    ('verify', "    return {'correct': int(share) - int(efee_r) - fe - fr - fw,", "    return {'correct': int(share) - int(efee_r) - fe - fr,",
     'r34 c1ledger: the Withdraw fee is left out of the correct-auditor net'),
    ('ident', "            ok = mem and str(pv[f'tag_{t}']).lower() == k", "            ok = mem",
     'r34 identity: a tag whose pool entry holds another key is accepted'),
    ('ident', "        ext = round(sum(r['weight'] for r in aud if not r['ours']), 4)",
     "        ext = float(sum(1 for r in aud if not r['ours']))", 'r34 identity: external auditors are counted, not weighted'),
    ('ident', "        active = int(pv.get(f'since_{tag}', 0) or 0) + int(pv.get('epochlen', 400) or 400) <= h",
     "        active = True", 'r34 identity: a lock younger than one epoch already boosts'),
    ('cluster', "        p1 = binom_tail(k1, len(shared), 1.0 / max(1, shared[0]['W'])) if shared else 1.0",
     "        p1 = binom_tail(k1, len(shared), 0.9) if shared else 1.0", 'r34 cluster: the null ignores the entry window'),
    ('at', "    ds = abs(int(ia.get('started_at', 0)) - int(ib.get('started_at', 0))) > slack",       # R34 GT-B103: moved to separation()
     "    ds = abs(int(ia.get('started_at', 0)) - int(ib.get('started_at', 0))) > -1", 'r34 nodes: two names of one node count as two nodes'),
    ('st', "    easy = int(math.pow(float(R['diff_e']['value']), ((1 - float(st) / float(bt)) / float(R['diff_m']['value']))) * 10000)",
     "    easy = int(math.pow(float(R['diff_e']['value']), ((1 - float(st) / float(bt)) / (float(R['diff_m']['value']) + 1))) * 10000)",
     'r34 task4: the difficulty constant M is mutated in the task-4 recomputation'),
    ('st', "        ok = int((exp == 'x' or exp == int(b['difficulty'])) and slots == per_block and finals == 1 and mono == 1)",
     "        ok = int((exp == 'x' or exp == int(b['difficulty'])) and mono == 1)", 'r34 task4: the miniblock structure is not checked'),
    ('st', "            if ours[k] != node[k]:", "            if False:", 'r34 task5: a task-5 total that differs from the emission auditor passes'),
    ('st', "        if scid == ZERO32:\n            out['dero_burn'] += burn", "        out['dero_burn'] += burn",
     'r34 task5: a token burn is counted as a DERO deposit'),
    ('caudit', "    return allk - ext, allk, ext, sorted(k for k in en if k not in pl)", "    return allk, allk, ext, sorted(k for k in en if k not in pl)",
     'r34 thirdparty: an outside deposit is counted as kept by us (GT-B61)'),
    ('caudit', "    return {c.get('sc') for c in rec['calls'] if c.get('sc') in en}", "    return set(en)",
     'r34 thirdparty: contracts the cycle never called are counted as played'),
    ('cycle', "    if kind == 'D-ALL':\n        return set(a)", "    if kind == 'D-ALL':\n        return set(a[:1])",
     'r34 drills: D-ALL plants the wrong digest on one auditor only'),
    ('cycle', "    return any(r.get('drill_kind') == kind and r.get('drill_argv') == argv and (r.get('drill') or {}).get('ok')",
     "    return any(r.get('drill_kind') == kind and (r.get('drill') or {}).get('ok')", 'r34 drills: a sim drill with other arguments clears a mainnet drill'),
    ('cycle', "        mine = dict(zip(auditors, self.par([lambda n=n: AT.compute(task, lo, hi, rpc=node_rpc[n], floor=floor, **kw)",
     "        mine = dict(zip(auditors, self.par([lambda n=n: AT.compute(task, lo, hi, rpc=rpc, floor=floor, **kw)",
     'r34 diversity: every auditor computes on the cycle node, not its own'),
    ('respond', "            self.step('notify', lambda", "            0 and self.step('notify', lambda",
     'r34 sentinel: the response does not notify the user'),
    ('respond', "FORBIDDEN = re.compile(r'(?i)\\b(pop|rewind|resync|flush)\\b')",
     "FORBIDDEN = re.compile(r'(?i)^never$')", 'r34 sentinel: a pop command is not refused'),
    ('respond', "        if (int(v.get('disp') or 0) == 1 or int(v.get('nd') or 0) > 0) and not (x.get('planted_wrong') or x.get('drill_kind')):",
     "        if (int(v.get('disp') or 0) == 1 or int(v.get('nd') or 0) > 0):", 'r34 sentinel: a labelled drill raises an alarm'),
    ('dt', "            'text': text, 'status': 'MEASURED', 'anchors': anchors, 'claims': ['X-SUPPLY'],",
     "            'text': text, 'status': 'PLAUSIBLE', 'anchors': anchors, 'claims': ['X-SUPPLY'],", 'r34 facts: a measured cross-check is filed as PLAUSIBLE'),
    ('gate', "        add('V1', not bad and not open_,", "        add('V1', not bad,",
     'r34 gate: a detected fault with no sentinel response passes the gate'),
    # r34 fix B2: the gate matches a response to the alarm it answers
    ('gate', "        if any(x.get('source') == source and x.get('round') == alarm for x in st.get('triggers') or []):",
     "        if True:", 'r34 gate: any newer sentinel record (a quiet one, another round) answers an alarm'),
    ('gate', "        if st.get('dry_run') or rt is None or rt < vt:", "        if st.get('dry_run') or rt is None:",
     'r34 gate: a response timed before the verify record answers it'),
    ('gate', "        if st.get('dry_run') or rt is None or rt < vt:", "        if rt is None or rt < vt:",
     'r34 gate: a dry-run response answers an alarm'),
    ('gate', "        if not any(s.get('step') == 'notify' and s.get('ok') for s in r.get('steps') or []):",
     "        if False:", 'r34 gate: a response whose notify step failed answers an alarm'),
    ('gate', " + [('drill', a) for a in d.get('drill_failures') or []]", "",
     'r34 gate: a failed drill control needs no answer'),
    # r34 fix B3: a drill label never silences a failed positive control
    ('verify', "    if verdict != want:\n        return f'drill {kind}: {verdict}, expected {want}'",
     "    if False:\n        return f'drill {kind}: {verdict}, expected {want}'", 'r34 drillctl: a drill round with the wrong verdict passes'),
    ('verify', "    if want == 'SPONSOR-WRONG' and not (facts or {}).get('dissent_correct'):",
     "    if False:", 'r34 drillctl: a planted-wrong drill whose dissent is also wrong passes'),
    ('verify', "    if cycle_ok is False:", "    if False:", 'r34 drillctl: the cycle record drill.ok False is ignored'),
    ('verify', "        if x.get('drill') and x.get('drill_failed') and x.get('round') not in (doc.get('drill_failures') or []):",
     "        if False:", 'r34 drillctl: --check accepts a record that omits a failed drill'),
    ('respond', "        elif r.get('drill') and r.get('drill_failed'):", "        elif False:",
     'r34 drillctl: the sentinel ignores a failed drill control'),
    ('respond', "        if isinstance(d, dict) and d.get('ok') is False and x['audit_round'] not in seen:",
     "        if False:", 'r34 drillctl: the sentinel ignores a cycle drill.ok False'),
]


def katmut():
    spec = importlib.util.spec_from_file_location('katmut_gtas34', ROOT / 'harness/kit/katmut.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_kats(over, only=None):
    res = []
    for name, fn in KATS:
        if only and name not in only:
            continue
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, *det = fn(over)
        except (Exception, SystemExit) as e:                      # noqa: BLE001 — a crash fails the run; never a catch
            res.append((name, False, f'CRASH {type(e).__name__}: {e}', True))
            continue
        res.append((name, bool(ok), str(det), False))
    return res


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[:1] == ['--kats-json']:                                # one mutant's run, in a fresh interpreter
        r = run_kats({'root': argv[1]})
        print(json.dumps({'failed': [n for n, ok, _, c in r if not ok and not c], 'crashed': [n for n, ok, _, c in r if c]}))
        return 0
    res = run_kats({})
    for name, ok, det, crash in res:
        print(f"{'ok  ' if ok else ('CRASH' if crash else 'FAIL')} {name} {det[:600]}")
    if not all(ok for _, ok, _, _ in res):
        print(f'\nr34 gt-audit-security KATs: {sum(o for _, o, _, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    K = katmut()
    missed = coupled = designed = 0
    for key, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[key]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='gtas34-mut-') as d:
            for rel in COPY_DIRS:
                shutil.copytree(ROOT / rel, Path(d) / rel, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
            for rel in COPY_FILES:
                (Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, Path(d) / rel)
            (Path(d) / PATHS[key]).write_text(text.replace(find, repl, 1), encoding='utf-8')
            try:
                p = subprocess.run([sys.executable, '-I', '-B', __file__, '--kats-json', d], capture_output=True, text=True, timeout=300)
                out = json.loads(p.stdout.strip().splitlines()[-1])
                failed, crashed = out['failed'], out['crashed']
            except (ValueError, IndexError, KeyError, TypeError, subprocess.TimeoutExpired):
                failed, crashed = [], [n for n, _ in KATS]          # the mutant broke the run: INVALID, never a catch
        # r34 fix B1: only assertion failures prove a mutation; a mutant caught only by crashes is INVALID (missed)
        verdict, cpl = K.classify(failed, OWNERS.get(K.defect_of(why), []))
        if verdict != 'proved' and crashed:
            verdict = 'INVALID'
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else '') + (f'  crashed [{",".join(crashed)}]' if crashed else ''))
        missed += verdict != 'proved'
        coupled += bool(cpl)
        designed += K.by_design(cpl, COUPLED_BY_DESIGN)   # R36 B372: a named coupling
    print('\n' + K.summary('r34 gt-audit-security KATs', len(KATS), len(MUTATIONS), missed, coupled, designed))
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
