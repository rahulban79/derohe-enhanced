#!/usr/bin/env python3
"""test_gt_r34r3.py — r34 round-3 port KATs: the off-chain code that follows gt_audit v3.3 and gt_attest v3 (D-GT-41)
(artifacts/dero-game-theory-rft.md §7 RR2-01/RR2-03, RA1-01; gametheory/contracts/gt_audit_commit.md v3-v3.3).
Planted mutations follow.

  RV3  gtlib v3 commits reproduce the gt_audit_commit.md v3 vectors (sponsor 6656009a.., auditor b5b3f461.., gt_prize
       e8238af5..), read from the document itself; an answer that is not 64 lower-case hex is refused; efee_r and gs
       give the document's vectors (6250 / 6251 / 1000; 6250 / 6250)
  RCY  gt_cycle.audit_round against a fake gt_audit v3.3 (restated from gt_audit.bas: deposit bond + a<n>_efee,
       round-bound commits, the three windows, Settle paths 0/1/2, Reclaim only of sb): an honest round pays both
       auditors (mode 1, nw 2) with no Reclaim; the planted-wrong drill is a 64-hex answer, every revealer dissents, the
       bounty is burned and drill_verdict passes; a round nobody revealed (path 0) is reclaimed; RevealSponsor, Reveal
       and Settle are sent at start + commitw + 1, + revealw + 1 and + 2 revealw + 1; Withdraw only for a credited
       entrant (a<n>_<j>_cr > 0, GT-B51b): a round nobody revealed sends no Withdraw
  REC  econsim: gt_attest revealed tie charges the claimant tf((g+1) cb) and each challenger tf(cb); 8 / 16 ties cost
       3.6M / 0.8M and 7.2M / 1.6M (the DVM figures of TestR34R3AttestTieVetoCostsGriefer and
       TestR34R3ReauditAttest1TieGriefRatioUnbounded); ReClaim at g = maxrc restarts for cb; M1_DEFAULTS maxch/maxrc and
       M4_DEFAULTS equal the Initialize values of gt_attest.bas / gt_audit.bas; the M4 partial-fill saving equals the
       DVM's (25,000 at h 4 k 4, 56,250 at h 1 k 3) and a full fill saves 0
  RSZ  sizing (g), the auditor EV and its budget are net of efee_r (playbook efee 1, so efee_r = ceil(B / 8)): bounty
       2000 for 2 auditors at fee 300 fails (1000 - 250 < 900; the v2 rule passed it), 7000 passes; the auditor's net counts
       A * (floor(B / 2) - efee_r) and its spend A * efee_r
Nothing is fetched or sent; no process is started.
  python3 -I harness/kat/test_gt_r34r3.py      # KATs, then the mutations; exit 0 · 3 KAT failed · 4 mutation missed
"""
import contextlib, hashlib, importlib.util, io, json, math, os, re, shutil, subprocess, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'lib': 'playbooks/gtlib.py', 'cycle': 'playbooks/gt_cycle.py', 'econ': 'harness/gametheory/econsim.py',
         'size': 'harness/gametheory/sizing.py'}
COPY_DIRS = ['harness/gametheory', 'playbooks', 'harness/kit', 'gametheory/contracts']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtr34r3_'))
BAN = TMP / 'ban.json'
BAN.write_text(json.dumps({'banned_sha256': ['0' * 64]}))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), GT_BANNED_FILE=str(BAN))
ADDR_A = 'dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva'     # test key "A" of gtNew (test-only)


def _mod(root, key):
    for m in ('gtlib', 'banguard', 'cycle_audit', 'sizing', 'reward_intel', 'gt_cycle', 'econsim', 'audit_tasks'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'gtr34r3_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _ceil(a, b):
    return (a + b - 1) // b


# ---------------------------------------------------------------------------------------------------- RV3
def kat_rv3(over):
    g = _mod(over.get('root') or ROOT, 'lib')
    md = (ROOT / 'gametheory/contracts/gt_audit_commit.md').read_text()
    v3 = md.split('### v3 worked example', 1)[1].split('```python', 1)[0]
    row = {k: re.search(rf'\| {re.escape(k)}[^|]*\| `([0-9a-f]{{64}})` \|', v3).group(1)
           for k in ('answer = sha256("d1g3st")', 'sponsor commit, round 0', 'auditor commit, round 0', 'gt_prize commit')}
    ans = _sha('d1g3st')
    got = {'answer': ans, 'sponsor': g.audit_sponsor_commit_v3(ans, 0, 'pepper'),
           'auditor': g.audit_commit_v3(ans, 0, 's-A', ADDR_A), 'prize': g.commit_num_v3(12345, 's-A', ADDR_A)}
    want = dict(zip(('answer', 'sponsor', 'auditor', 'prize'), row.values()))
    refused = []
    for bad in ('d1g3st', ans.upper(), ans + '0', 'g' * 64):
        try:
            g.audit_sponsor_commit_v3(bad, 0, 'pepper')
            refused.append(False)
        except ValueError:
            refused.append(True)
    other_round = g.audit_sponsor_commit_v3(ans, 1, 'pepper') != got['sponsor']
    fees = [g.audit_efee_r(100000, 16, 1000), g.audit_efee_r(100001, 16, 1000), g.audit_efee_r(5, 16, 1000)]
    gs = [g.audit_gs(100000, 16), g.audit_gs(100001, 16)]
    ok = got == want and all(refused) and other_round and fees == [6250, 6251, 1000] and gs == [6250, 6250]
    return ok, {k: v[:8] for k, v in got.items()}, refused, fees, gs


# ---------------------------------------------------------------------------------------------------- RCY
class FakeAudit:
    """gt_audit v3.3 restated from gametheory/contracts/gt_audit.bas for the KAT: a refused call changes nothing
    (the DVM reverts). String values read back hex-encoded, as DERO.GetSC returns them."""

    def __init__(self, bond, efee, commitw, revealw, maxn, refuse_reveal=False):
        self.g = {'bond': bond, 'efee': efee, 'commitw': commitw, 'revealw': revealw, 'maxn': maxn, 'na': 0, 'burned': 0}
        self.s, self.h, self.log, self.paid = {}, 1000, [], {}
        self.refuse_reveal = refuse_reveal

    def call(self, who, entry, args, dero, addr):
        self.log.append((entry, who, dero, self.h))
        ok = getattr(self, entry)(who, args, dero, addr)
        self.log[-1] += (bool(ok),)
        return ok

    def Post(self, who, a, dero, addr):
        if who != 'm1' or dero == 0 or a['upto'] >= self.h or not re.fullmatch('[0-9a-f]{64}', a['commit']):
            return False
        n = self.g['na']
        p = f'a{n}_'
        self.s.update({p + 'bounty': dero, p + 'fund': dero, p + 'efee': max(self.g['efee'], _ceil(dero, self.g['maxn'])),
                       p + 'gs': dero // self.g['maxn'], p + 'sc': a['commit'], p + 'start': self.h, p + 'n': 0,
                       p + 'nr': 0, p + 'st': 0, p + 'sb': 0, p + 'sbx': 0})
        self.g['na'] = n + 1
        return True

    def Enter(self, who, a, dero, addr):
        p = f"a{a['a']}_"
        if who == 'm1' or self.h > self.s[p + 'start'] + self.g['commitw'] or dero != self.g['bond'] + self.s[p + 'efee']:
            return False
        if self.s[p + 'n'] >= self.g['maxn'] or (p + 'in' + who) in self.s:
            return False
        j = self.s[p + 'n']
        self.s.update({f'{p}{j}_who': who, f'{p}{j}_c': a['commit'], f'{p}{j}_v': 0, f'{p}{j}_cr': 0, p + 'in' + who: j,
                       p + 'n': j + 1})
        self.g['burned'] += self.s[p + 'efee']
        return True

    def RevealSponsor(self, who, a, dero, addr):
        p, t = f"a{a['a']}_", self.s[f"a{a['a']}_start"] + self.g['commitw']
        if who != 'm1' or not (t < self.h <= t + self.g['revealw']) or not re.fullmatch('[0-9a-f]{64}', a['answer']):
            return False
        if _sha(f"{a['answer']}:{a['a']}:{a['salt']}") != self.s[p + 'sc']:
            return False
        self.s[p + 'sa'] = a['answer']
        return True

    def Reveal(self, who, a, dero, addr):
        p = f"a{a['a']}_"
        t = self.s[p + 'start'] + self.g['commitw'] + self.g['revealw']
        q = f"{p}{a['j']}_"
        if self.refuse_reveal or self.s.get(q + 'who') != who or self.s[q + 'v'] != 0 or not (t < self.h <= t + self.g['revealw']):
            return False
        if not re.fullmatch('[0-9a-f]{64}', a['answer']) or _sha(f"{a['answer']}:{a['a']}:{a['salt']}:{addr}") != self.s[q + 'c']:
            return False
        self.s.update({q + 'v': 1, q + 'ans': a['answer'], p + 'nr': self.s[p + 'nr'] + 1})
        return True

    def Settle(self, who, a, dero, addr):
        p = f"a{a['a']}_"
        if self.s[p + 'st'] != 0 or self.h <= self.s[p + 'start'] + self.g['commitw'] + 2 * self.g['revealw']:
            return False
        n, b, nr, bond = self.s[p + 'n'], self.s[p + 'bounty'], self.s[p + 'nr'], self.g['bond']
        revealed = [j for j in range(n) if self.s[f'{p}{j}_v'] == 1]
        sa = self.s.get(p + 'sa')
        m = nd = share = 0
        mode = disp = 0
        if nr and sa is not None:
            mode, m = 1, sum(1 for j in revealed if self.s[f'{p}{j}_ans'] == sa)
            nd = nr - m
            disp = int(nd > 0)
            share = (b * m // nr) // m if m else 0
        elif nr:
            mode, m, share = 2, nr, b // nr
        forf = bond * (n - len(revealed))
        for j in range(n):
            win = j in revealed and (mode == 2 or (m and self.s[f'{p}{j}_ans'] == sa))
            self.s[f'{p}{j}_cr'] = (bond + share) if win else (bond if j in revealed else 0)
        rem = 0
        if mode == 0:
            self.s[p + 'sb'] = self.s[p + 'fund']
        else:
            rem = b - share * m
        self.g['burned'] += forf + rem
        self.s.update({p + 'st': 1, p + 'mode': mode, p + 'nw': m, p + 'nd': nd, p + 'disp': disp, p + 'share': share,
                       p + 'pool': share * m, p + 'rem': rem, p + 'forf': forf})
        return True

    def Withdraw(self, who, a, dero, addr):
        q = f"a{a['a']}_{a['j']}_"
        if self.s.get(q + 'who') != who or self.s.get(q + 'x') or not self.s[q + 'cr']:
            return False
        self.s[q + 'x'] = 1
        self.paid[who] = self.paid.get(who, 0) + self.s[q + 'cr']
        return True

    def Reclaim(self, who, a, dero, addr):
        p = f"a{a['a']}_"
        if who != 'm1' or self.s[p + 'st'] != 1 or self.s[p + 'sbx'] or not self.s[p + 'sb']:
            return False
        self.s[p + 'sbx'] = 1
        self.paid[who] = self.paid.get(who, 0) + self.s[p + 'sb']
        return True

    def vars(self):
        out = dict(self.g)
        for k, v in self.s.items():
            out[k] = v.encode().hex() if isinstance(v, str) else v
        return out


def _fake_root():
    d = TMP / 'fakeat'
    (d / 'harness/gametheory').mkdir(parents=True, exist_ok=True)
    (d / 'harness/gametheory/audit_tasks.py').write_text(
        "import types, hashlib\nSETTLE = 20\nRI = types.SimpleNamespace(PRUNED_FLOOR=0, Rpc=lambda url=None: None)\n"
        "def compute(task, lo, hi, rpc=None, floor=0, scids=None, topo=None):\n"
        "    return {'task': task, 'name': 'headers', 'answer': hashlib.sha256(f'{lo}-{hi}'.encode()).hexdigest(),"
        " 'summary': {'n': hi - lo + 1}}, None\n")
    return d


def _play(gc, wrong=False, refuse_reveal=False):
    P = {'bond': 600, 'commitw': 20, 'revealw': 20, 'maxn': 8, 'efee': 1}
    sc = FakeAudit(refuse_reveal=refuse_reveal, **P)
    c = object.__new__(gc.Cycle)
    c.a = types.SimpleNamespace(network='sim', audit_scids=None, allow_zero=False, fast_confirm=False)
    c.run = types.SimpleNamespace(state={'scids': {'audit': 'f' * 64}}, event=lambda *a, **k: None, save=lambda: None)
    c.names, c.addr = ['m1', 'm2', 'm3'], {'m1': ADDR_A, 'm2': ADDR_A, 'm3': ADDR_A}
    c.ev = lambda kind, **kw: None
    c.P = {'audit': dict(P)}
    c.net = {'daemon': '127.0.0.1:1'}
    c.height = lambda: sc.h
    c.wait_height = lambda h, timeout=0: setattr(sc, 'h', max(sc.h, h))
    c.vars = lambda key: (sc.vars(), 0)
    c.par = lambda jobs: [f() for f in jobs]

    def call(who, key, entry, args=None, dero=0, **kw):
        a = {}
        for x in args or []:
            a[x['name']] = x['value']
        return sc.call(who, entry, a, dero, c.addr[who])
    c.call = call
    try:
        out = c.audit_round(1, 6000, wrong=wrong)
    except (ValueError, RuntimeError) as e:          # a refusal of the cycle itself (before or after a spend)
        out = {'refused': f'{type(e).__name__}: {e}', 'verdict': {}, 'entered': 0}
    return out, sc


def _i(x):
    """an outcome key as int, -1 when absent (a round that never settled). Pure."""
    return int(x) if x is not None else -1


def kat_rcy(over):
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    gc.ROOT = _fake_root()
    h_out, h_sc = _play(gc)
    w_out, w_sc = _play(gc, wrong=True)
    n_out, n_sc = _play(gc, refuse_reveal=True)
    calls = lambda sc, e: [x for x in sc.log if x[0] == e]         # noqa: E731
    start = int(h_sc.s['a0_start'])
    hts = {e: sorted({x[3] for x in calls(h_sc, e)}) for e in ('RevealSponsor', 'Reveal', 'Settle')}
    hv = h_out['verdict']
    honest = (h_out['entered'] == 2 and h_out.get('efee_r') == 750 and h_out.get('quoted_share') == 750
              and all(x[2] == 600 + 750 and x[4] for x in calls(h_sc, 'Enter'))
              and _i(hv.get('mode')) == 1 and _i(hv.get('nw')) == 2 and _i(hv.get('disp')) == 0 and _i(hv.get('share')) == 3000
              and h_sc.paid == {'m2': 3600, 'm3': 3600} and not calls(h_sc, 'Reclaim')
              and hts == {'RevealSponsor': [start + 21], 'Reveal': [start + 41], 'Settle': [start + 61]})
    ok_d, checks = gc.drill_verdict(w_out)
    sa = bytes.fromhex(w_sc.vars().get('a0_sa', '')).decode() if w_sc.vars().get('a0_sa') else ''
    drill = (ok_d and (w_out.get('drill') or {}).get('ok') is True and re.fullmatch('[0-9a-f]{64}', sa) is not None
             and not calls(w_sc, 'Reclaim') and _i(w_out['verdict'].get('nd')) == 2 and w_sc.paid == {'m2': 600, 'm3': 600})
    nv = n_out['verdict']
    path0 = (_i(nv.get('mode')) == 0 and _i(nv.get('sb')) == 6000 and n_out.get('reclaimed') == 1
             and n_sc.paid.get('m1') == 6000 and len(calls(n_sc, 'Reclaim')) == 1)
    # r34 GT-B51b: Withdraw is sent only for a credited entrant (cr > 0): every Withdraw goes through, and a round nobody
    # revealed (every cr 0) sends none (each would revert and only pay its fee)
    wd = {'honest': [x[4] for x in calls(h_sc, 'Withdraw')], 'drill': [x[4] for x in calls(w_sc, 'Withdraw')],
          'path0': [x[4] for x in calls(n_sc, 'Withdraw')]}
    withdraw = wd['honest'] == [True, True] and wd['drill'] == [True, True] and wd['path0'] == []
    ok = honest and drill and path0 and withdraw
    return ok, {'honest': honest, 'heights': hts, 'start': start, 'drill': drill, 'drill_checks': checks, 'path0': path0,
                'withdraw': wd,
                'paid': h_sc.paid, 'verdict': {k: hv.get(k) for k in ('mode', 'nw', 'share', 'efee', 'gs')},
                'refused': [o.get('refused') for o in (h_out, w_out, n_out) if o.get('refused')]}


# ---------------------------------------------------------------------------------------------------- REC
def _init_defaults(path):
    init = (ROOT / path).read_text().split('Function Initialize()', 1)[1].split('End Function', 1)[0]
    return {k: int(v) for k, v in re.findall(r'STORE\("(\w+)",\s*(\d+)\)', init)}


def kat_rec(over):
    E = _mod(over.get('root') or ROOT, 'econ')
    p = dict(E.M1_DEFAULTS)
    c8, c16 = E.m1_tie_cycle(p, 1000000, 8), E.m1_tie_cycle(p, 1000000, 16)
    veto = E.m1_tie_cycle(p, 1000000, 9, revealed=False)
    one = E.m1_tie_cost(p, 1000000, 3, n_ch=2)
    at, au = _init_defaults('gametheory/contracts/gt_attest.bas'), _init_defaults('gametheory/contracts/gt_audit.bas')
    pf = {(h, k): E.m4_partial_fill(100000, 16, 1000, h, k)['saving'] for h in (1, 4) for k in range(0, 17 - h)}
    best = {h: max((pf[(hh, k)], k) for (hh, k) in pf if hh == h) for h in (1, 4)}
    ok = (c8['claimant'] == 3600000 and c8['griefer'] == 800000 and c16['claimant'] == 7200000 and c16['griefer'] == 1600000
          and c16['restarts'] == 2 and veto['claimant'] == veto['griefer'] == 900000
          and one == {'claimant': 400000, 'challenger_each': 100000, 'burned': 600000}
          and E.m1_reclaim_next(p, 1000000, 6) == (8000000, 7, False) and E.m1_reclaim_next(p, 1000000, 7) == (1000000, 0, True)
          and at.get('maxrc') == p['maxrc'] == 7 and at.get('maxch') == p['maxch'] == 32
          and all(au.get(k) == v for k, v in E.M4_DEFAULTS.items())
          and best == {1: (56250, 3), 4: (25000, 4)} and pf[(4, 12)] == 0 and pf[(1, 15)] == 0
          and E.m4_efee_r(100001, 16, 1000) == 6251 and E.m4_gs(100001, 16) == 6250)
    return ok, c8, c16, veto, one, best


# ---------------------------------------------------------------------------------------------------- RSZ
def kat_rsz(over):
    S = _mod(over.get('root') or ROOT, 'size')
    base = {'principal': 20000, 'rbond': 1000, 'sponsor': 1000, 'rounds': 5, 'boost': 100, 'bond': 615, 'k': 10,
            'bounty': 7000, 'abond': 600, 'audits': 2}
    big = {f'm{i}': 10 ** 7 for i in range(1, 6)}
    v7 = S.viability_n(base, 3, 300, 11000, big)
    v2k = S.viability_n(dict(base, bounty=2000), 3, 300, 11000, big)      # v2 rule: 2000 / 2 = 1000 >= 900 passes
    # net of an auditor: prize EV + A * (floor(B / 2) - efee_r) - fees; recomputed here from the plan
    W = 20000 * 2 + 20000 * 2
    # R34 GT-B13: the gt_prize entry fee (1,000 a round, burned) is a cost of every wallet, and gt_prize v3.2 pays
    # MIN(S, MIN(rbond, maxn x fee) - 1) = 999 a round here (rbond = S = 1,000)
    fees = 5 * 3 * 300 + 2 * 3 * 300 + 5 * 1000
    want = round(5 * 999 * 20000 / W + 2 * (7000 // 2 - _ceil(7000, 8)) - fees, 1)
    ok = (v7['checks']['g_audit_pays'] and v2k['checks']['g_audit_pays'] is False and v7['net_atomic']['m2'] == want
          and S.audit_efee_r(7000) == 875 and S.AUDIT_EFEE == 1
          and v7['spend_atomic']['m2'] == round(fees + 20000 + 1000 + 600 + 2 * 875))
    return ok, v7['ok'], v2k['checks']['g_audit_pays'], v7['net_atomic']['m2'], want, v7['spend_atomic']['m2']


# ---------------------------------------------------------------------------------------------------- RPR
def kat_rpr(over):
    """r34 (GT-B51a): gt_cycle's --fast / --plan attest preset passes gt_attest v3 SetParams (window/commitw/revealw
    minimums read from the contract's own refusal line); the old 20/10/10 preset made every planned v3 cycle revert."""
    root = Path(over.get('root') or ROOT)
    cyc = (root / 'playbooks/gt_cycle.py').read_text()
    m = re.search(r"self\.P\['attest'\]\.update\(window=(\d+), commitw=(\d+), revealw=(\d+)\)", cyc)
    bas = (root / 'gametheory/contracts/gt_attest.bas').read_text()
    n = re.search(r'IF window < (\d+) \|\| commitw < (\d+) \|\| revealw < (\d+) \|\| maxmb == 0 THEN GOTO', bas)
    if not m or not n:
        return False, 'preset or SetParams refusal line not found'
    pre, mins = tuple(map(int, m.groups())), tuple(map(int, n.groups()))
    return all(a >= b for a, b in zip(pre, mins)), {'preset': pre, 'setparams_min': mins}


# ---------------------------------------------------------------------------------------------------- RWT
def kat_rwt(over):
    """r34: gt_cycle.wait_height logs a 'wait' event per WAIT_EVENT_BLOCKS blocks of chain progress (a long window
    must show stallwatch work), and none once the target is reached."""
    G = _mod(over.get('root') or ROOT, 'cycle')
    hs = iter([100, 101, 105, 110, 111, 119, 121, 130])
    evs = []

    class Stub:
        WAIT_EVENT_BLOCKS = G.Cycle.WAIT_EVENT_BLOCKS
        def height(self):
            return next(hs)
        def ev(self, kind, **kw):
            evs.append((kind, kw.get('height')))
    real = G.time.sleep
    G.time.sleep = lambda s: None
    try:
        G.Cycle.wait_height(Stub(), 125)
    finally:
        G.time.sleep = real
    return evs == [('wait', 100), ('wait', 110), ('wait', 121)], evs


KATS = [('RV3', kat_rv3), ('RCY', kat_rcy), ('REC', kat_rec), ('RSZ', kat_rsz), ('RPR', kat_rpr), ('RWT', kat_rwt)]
OWNERS = {'r34 r3commits': ['RV3', 'RCY'], 'r34 r3fees': ['RV3', 'RCY', 'REC', 'RSZ'], 'r34 r3cycle': ['RCY'],
          'r34 r3tie': ['REC'], 'r34 r3fill': ['REC'], 'r34 r3sizing': ['RSZ'], 'r34 r3preset': ['RPR'],
          'r34 r3withdraw': ['RCY'], 'r34 r3wait': ['RWT']}
MUTATIONS = [
    ('cycle', "                self.ev('wait', target=h, height=cur, left=h - cur)\n", "                pass\n",
     'r34 r3wait: a long wait logs no progress event'),
    ('cycle', "        wd = audit_withdrawable(v, ar, idx)\n", "        wd = [n for n in idx if idx[n] is not None]\n",
     'r34 r3withdraw: Withdraw is sent for every entrant, a non-revealer (cr 0) too (GT-B51b)'),
    ('cycle', " and int(v.get(f'a{a}_{j}_cr', 0) or 0) > 0\n", "\n",
     'r34 r3withdraw: audit_withdrawable ignores the credit (GT-B51b)'),
    ('cycle', "self.P['attest'].update(window=200, commitw=50, revealw=50)", "self.P['attest'].update(window=20, commitw=10, revealw=10)",
     'r34 r3preset: the fast/plan attest preset is the pre-v3 20/10/10'),
    ('lib', "    return hashlib.sha256(f'{answer}:{int(a)}:{salt}'.encode()).hexdigest()",
     "    return hashlib.sha256(f'{answer}:{salt}'.encode()).hexdigest()", 'r34 r3commits: the sponsor commit drops the round'),
    ('lib', "    return hashlib.sha256(f'{answer}:{int(a)}:{salt}:{mainnet_form(address)}'.encode()).hexdigest()",
     "    return hashlib.sha256(f'{answer}:{salt}:{mainnet_form(address)}'.encode()).hexdigest()",
     'r34 r3commits: the auditor commit drops the round'),
    ('lib', "    return isinstance(answer, str) and len(answer) == 64 and all(c in '0123456789abcdef' for c in answer)",
     "    return isinstance(answer, str)", 'r34 r3commits: a non-hex answer is committed'),
    ('lib', "    return max(int(efee), (int(bounty) + int(maxn) - 1) // int(maxn))",
     "    return max(int(efee), int(bounty) // int(maxn))", 'r34 r3fees: efee_r uses floor, not ceil'),
    ('lib', "    return int(bounty) // int(maxn)\n", "    return (int(bounty) + int(maxn) - 1) // int(maxn)\n",
     'r34 r3fees: gs is rounded up'),
    ('cycle', "self.enter_or_log(n, ar, com[n][2], u['bond'] + efee_r) for n in com])",
     "self.enter_or_log(n, ar, com[n][2], u['bond']) for n in com])", 'r34 r3cycle: Enter sends the v2 deposit bond'),
    ('cycle', "        self.wait_height(t + u['revealw'] + 1)          # Reveal: t + revealw < h <= t + 2 * revealw",
     "        pass", 'r34 r3cycle: auditors reveal inside the sponsor window'),
    ('cycle', "        self.wait_height(t + 2 * u['revealw'] + 1)      # Settle: h > t + 2 * revealw",
     "        self.wait_height(t + u['revealw'] + 1)", 'r34 r3cycle: Settle is sent before the auditor window closes'),
    ('cycle', "        if int(v.get(f'a{ar}_sb', 0)) > 0:", "        if int(v.get(f'a{ar}_disp', 0)) == 1:",
     'r34 r3cycle: Reclaim follows disp (v2) instead of sb'),
    ('cycle', "            ans_s = dict(ans_s, answer=hashlib.sha256((ans_s['answer'] + ':planted-wrong').encode()).hexdigest())",
     "            ans_s = dict(ans_s, answer=ans_s['answer'] + ':planted-wrong')", 'r34 r3cycle: the drill plants a non-hex answer'),
    ('cycle', "arg_s('commit', gtlib.audit_sponsor_commit_v3(ans_s['answer'], ar, salt_s))",
     "arg_s('commit', gtlib.audit_sponsor_commit(ans_s['answer'], salt_s))", 'r34 r3cycle: Post sends the v2 sponsor commit'),
    ('econ', "    tx = m1_tie_forfeit(cb, s)\n", "    tx = m1_tie_forfeit(cb, s) if not revealed else 0\n",
     'r34 r3tie: a revealed tie refunds the challenger in full (RA1 rule)'),
    ('econ', "    return cb, 0, True\n", "    return (g + 1) * cb, g, False\n", 'r34 r3tie: ReClaim at maxrc does not restart'),
    ('econ', "    tf = m1_tie_forfeit((g + 1) * cb, s) if revealed else m1_tie_forfeit(cb, s)",
     "    tf = m1_tie_forfeit(cb, s)", 'r34 r3tie: the claimant forfeit ignores the escalated bond'),
    ('econ', "    return {'saving': k * (share - e), 'share': share,", "    return {'saving': k * share, 'share': share,",
     'r34 r3fill: the partial-fill saving ignores efee_r'),
    ('econ', "M4_DEFAULTS = {'bond': 10000, 'efee': 1000, 'commitw': 20, 'revealw': 20, 'maxn': 16}",
     "M4_DEFAULTS = {'bond': 10000, 'efee': 1000, 'commitw': 20, 'revealw': 20, 'maxn': 32}", 'r34 r3fill: M4 maxn drifts from the contract'),
    ('size', "    audit_ev = {w: (0 if i == 0 else A * (B // (n - 1) - er)) for i, w in enumerate(names)}",
     "    audit_ev = {w: (0 if i == 0 else A * B / (n - 1)) for i, w in enumerate(names)}", 'r34 r3sizing: the auditor EV ignores efee_r'),
    ('size', "        'g_audit_pays': n < 2 or B // (n - 1) - er >= AUDIT_CALLS_AUDITOR * fee_call,",
     "        'g_audit_pays': n < 2 or B / (n - 1) >= AUDIT_CALLS_AUDITOR * fee_call,", 'r34 r3sizing: check (g) ignores efee_r'),
    ('size', "             for i, w in enumerate(names)}\n    per_round_frac", "             for i, w in enumerate(names)}\n    spend = {w: (spend[w] - A * er if i else spend[w]) for i, w in enumerate(names)}\n    per_round_frac",
     'r34 r3sizing: the auditor budget omits efee_r'),
]


def katmut():
    spec = importlib.util.spec_from_file_location('katmut_gtr34r3', ROOT / 'harness/kit/katmut.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_kats(over):
    res = []
    for name, fn in KATS:
        crash = False
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, *det = fn(over)
        except (Exception, SystemExit) as e:                      # noqa: BLE001 — a crash is a failure
            ok, det, crash = False, [f'{type(e).__name__}: {e}'], True
        res.append((name, bool(ok), str(det), crash))
    return res


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[:1] == ['--kats-json']:                                # one mutant's run, in a fresh interpreter
        r = run_kats({'root': argv[1]})
        print(json.dumps({'failed': [n for n, ok, _, _ in r if not ok], 'crash': [n for n, _, _, c in r if c]}))
        return 0
    res = run_kats({})
    for name, ok, det, _ in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:600]}")
    if not all(ok for _, ok, _, _ in res):
        print(f'\nr34r3 port KATs: {sum(o for _, o, _, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    K = katmut()
    missed = coupled = 0
    for key, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[key]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='gtr34r3-mut-') as d:
            for rel in COPY_DIRS:
                shutil.copytree(ROOT / rel, Path(d) / rel, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
            (Path(d) / PATHS[key]).write_text(text.replace(find, repl, 1), encoding='utf-8')
            try:
                p = subprocess.run([sys.executable, '-I', '-B', __file__, '--kats-json', d], capture_output=True, text=True,
                                   timeout=120)
                out = json.loads(p.stdout.strip().splitlines()[-1])
                failed, crash = out['failed'], bool(set(out['crash']) & set(out['failed']))
            except (ValueError, IndexError, subprocess.TimeoutExpired):
                failed, crash = [n for n, _ in KATS], True                 # the mutant broke the run
        verdict, cpl = K.classify(failed, OWNERS.get(K.defect_of(why), []))
        if crash and verdict == 'proved':
            verdict = 'INVALID'                      # a crashing mutant (NameError ...) proves nothing: never CAUGHT
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else ''))
        missed += verdict != 'proved'
        coupled += bool(cpl)
    print('\n' + K.summary('r34r3 port KATs', len(KATS), len(MUTATIONS), missed, coupled))
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
