#!/usr/bin/env python3
"""test_gt_playbooks_r34.py — r34 W34-8 playbook and game-tool KATs (artifacts/dero-game-theory-rft.md §8.4 W34-8; the
INF-P items of the infra-playbooks review, GT-B3/B8/B12/B13/B16/B34/B37, the critic's CRIT-06). Planted mutations follow.

  PB1  GT-B37 turnstile: tokens SCID / @FILE / @pool / @all; > 32 refused; the record keeps n + sha256 only; a zero total
       is refused on mainnet before any spend (unless --allow-zero); the --audit-scids list reaches audit_tasks.compute
  PB2  GT-B16 drill: drill_verdict needs disp, refund, nw 0 and the reclaim on a v2 round, and on a gt_audit v3 round
       mode 1, disp 1, nd == nr >= 1, nw 0 and the bounty burned (sb 0, nothing reclaimed); a mainnet --wrong-audit
       without a passed sim pre-flight is refused before anything starts; the R33 W16 sim record (v2) passes only the
       v2 pre-flight check, a v3 sim drill record passes the v3 one
  PB3  INF-P11 prize withdrawals: deferred withdrawals are reloaded from state.json; the sweep finds our drawn,
       unwithdrawn entries from the contract's keys and drops a state entry the chain already paid
  PB4  INF-P14 per-serve RPC login: gt-wallet serve gets GT_WALLET_RPC_LOGIN and every wallet call sends that login
  PB5  INF-P15 confirm: 2 blocks by default; --fast-confirm returns once the wallet indexed the tx (never past 2 blocks)
  PB6  INF-P16 / CRIT-06 earn rotation: the miner is restarted only when the wallet changes; every earn_tick names the
       fee-inclusive counter and its launch
  PB7  GT-B12 targets: earn_targets.json of a step the ladder finished is ignored
  PB8  CRIT-06 chain rate: only ticks of the fee-inclusive counter count, summed per launch; a relaunch whose counter
       passed the old value is still a relaunch (launch ids); old ticks alone give None
  PB9  INF-P19 chain_mined: a null header fee on a block with our miniblocks is unknown (raises), never 0
  PB10 GT-B34 proof budget: the member-miniblock minimum and the fees-per-credit cap; the measured fee per proof ignores
       null fees and sim records
  PB11 GT-B3 census refresh: re-audit/census files are not census records; state_dependent / never_called; on the real
       records every state-dependent cycle entrypoint is estimated per call (gt_cycle.STATEFUL_ENTRIES)
  PB12 GT-B8 earn_split: mining time (not wall time) is the expectation; a missing stop makes the span unknown; a
       relaunch window is rejected; a skewed split is flagged; a still-running miner's span closes at the last row
  PB13 GT-B13 w13: the exact interval of 4 / 324; follow epochs (and follow+chunks) excluded; underpowered / powered / inconsistent verdicts
  PB14 GT-B51c / INF-P5: gt_cycle.record writes the sim record and the mainnet step file to the record outbox only, the
       step file read from the newest copy (contract_deployed -> the newest record); cycle_audit audits a sim record
       against the sim daemon with --testnet wallets and refuses a network mismatch
  PB15 cycle_audit window (start, end] per wallet from wallet_heights; the sum check counts the DERO the contracts kept
All inputs are forged in memory or a temporary directory (the real harness/runtime records are only read); nothing is
fetched, nothing is sent, no process is started.
  python3 -I harness/kat/test_gt_playbooks_r34.py      # KATs, then the mutations; exit 0 · 3 KAT failed · 4 mutation missed
"""
import contextlib, hashlib, importlib.util, io, json, os, shutil, subprocess, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REAL = ROOT / 'harness/runtime'                 # read-only real records (never the mutant's copy)
PATHS = {'cycle': 'playbooks/gt_cycle.py', 'earn': 'playbooks/gt_earn.py', 'lib': 'playbooks/gtlib.py',
         'caudit': 'harness/gametheory/cycle_audit.py', 'census': 'harness/gametheory/gas_census.py',
         'split': 'harness/gametheory/earn_split.py', 'w13': 'harness/gametheory/w13.py'}
COPY_DIRS = ['harness/gametheory', 'playbooks', 'harness/kit', 'gametheory/contracts']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpb34_'))
BAN = TMP / 'ban.json'
BAN.write_text(json.dumps({'banned_sha256': ['0' * 64]}))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), GT_BANNED_FILE=str(BAN))
S = ['%064x' % (i + 1) for i in range(40)]      # forged SCIDs


def _mod(root, key):
    for m in ('gtlib', 'banguard', 'cycle_audit', 'sizing', 'reward_intel', 'gt_cycle', 'gt_earn', 'w13', 'audit_tasks'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'gtpb34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class FakeRun:
    def __init__(self, state=None):
        self.state = state or {'scids': {}, 'procs': {}}
        self.events, self.saves = [], 0
        self.dir = TMP

    def save(self):
        self.saves += 1

    def event(self, kind, **kw):
        rec = dict(kind=kind, ts='2026-11-18T00:00:00-08:00', **kw)
        self.events.append(rec)
        return rec


def _cycle(gc, network='sim', **a):
    c = object.__new__(gc.Cycle)
    c.a = types.SimpleNamespace(**dict(dict(network=network, audit_scids=None, allow_zero=False, fast_confirm=False), **a))
    c.run = FakeRun()
    c.names, c.addr, c.fees, c._unresolved, c.pending_w, c.login, c.bh_of, c.gas_cache = ['m1', 'm2'], {}, [], [], [], {}, {}, {}
    c.ev = lambda kind, **kw: c.run.event(kind, **kw)
    return c


# ---------------------------------------------------------------------------------------------------- KATs
def kat_pb1(over):
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    rt = TMP / 'rt_pb1'
    rt.mkdir(exist_ok=True)
    (rt / 'gt_pool_mainnet_20261118T000000.json').write_text(json.dumps({'network': 'mainnet', 'scids': {'pool': S[1], 'beacon': S[2]}}))
    (rt / 'gt_pool_reaudit_mainnet_e1.json').write_text(json.dumps({'ok': True}))
    home = TMP / 'home_pb1'
    (home / 'runs/r32-old').mkdir(parents=True, exist_ok=True)
    (home / 'runs/r32-old/state.json').write_text(json.dumps({'network': 'mainnet', 'scids': {'prize': S[3].upper()}}))
    f = TMP / 'pb1.txt'
    f.write_text(f'{S[4]}  # retired\n\n')
    own = [S[0]]
    r_pool = gc.turnstile_scids(own, '@pool', network='mainnet', runtime=rt, home=home)
    r_all = gc.turnstile_scids(own, f'@all,@{f},{S[0].upper()}', network='mainnet', runtime=rt, home=home)
    try:
        gc.turnstile_scids(own, ','.join(S[1:40]), network='mainnet', runtime=rt, home=home)
        big = False
    except ValueError:
        big = True
    rec = gc.turnstile_record(r_all)
    leak = any(s in json.dumps(rec) for s in r_all)
    zero = (gc.turnstile_refuse_zero('mainnet', 0) is not None and gc.turnstile_refuse_zero('mainnet', 0, True) is None
            and gc.turnstile_refuse_zero('sim', 0) is None and gc.turnstile_refuse_zero('mainnet', 5) is None)
    # the flag reaches compute; a mainnet zero total stops before the Post
    fake = TMP / 'fakeat' / 'harness/gametheory'
    fake.mkdir(parents=True, exist_ok=True)
    (fake / 'audit_tasks.py').write_text(
        "import types, json, os\nSETTLE = 20\nRI = types.SimpleNamespace(PRUNED_FLOOR=0, Rpc=lambda url=None: None)\n"
        "def compute(task, lo, hi, rpc=None, floor=0, scids=None, topo=None):\n"
        "    open(os.environ['PB1_SEEN'], 'a').write(json.dumps(sorted(scids or [])) + '\\n')\n"
        "    return {'task': task, 'name': 'turnstile', 'answer': 'a' * 64, 'summary': {'scids': len(scids), 'total_balance': int(os.environ['PB1_TOTAL'])}}, None\n")
    seen = TMP / 'pb1_seen.txt'
    os.environ.update(PB1_SEEN=str(seen), PB1_TOTAL='0')
    gc.ROOT = TMP / 'fakeat'
    (gc.ROOT / 'harness/runtime').mkdir(parents=True, exist_ok=True)
    shutil.copy(rt / 'gt_pool_mainnet_20261118T000000.json', gc.ROOT / 'harness/runtime')
    c = _cycle(gc, network='mainnet', audit_scids='@pool')
    c.run.state['scids'] = {'audit': S[0]}
    c.P = {'audit': {'bond': 600, 'commitw': 20, 'revealw': 20}}
    c.net = {'daemon': '127.0.0.1:1'}
    c.height = lambda: 8_000_000
    c.daemon = lambda m, p=None: {'topoheight': 8_000_000}
    posted = []
    c.call = lambda *x, **k: posted.append(x) or (_ for _ in ()).throw(RuntimeError('POSTED'))
    c.vars = lambda k: ({'na': 0}, 0)
    c.addr = {'m1': 'A1', 'm2': 'A2'}
    gc.gtlib.audit_commit = gc.gtlib.audit_commit_v3 = lambda *x: 'c' * 64           # r34r3 port: the cycle uses the v3 pair
    gc.gtlib.audit_sponsor_commit = gc.gtlib.audit_sponsor_commit_v3 = lambda *x: 'd' * 64
    errs = []
    for allow in (False, True):
        c.a.allow_zero = allow
        try:
            c.audit_round(3, 6000)
        except RuntimeError as e:
            errs.append(str(e))
    got = [json.loads(x) for x in seen.read_text().splitlines()] if seen.exists() else []
    reached = bool(got) and got[0] == sorted([S[0], S[1], S[2]])
    ok = (r_pool == sorted([S[0], S[1], S[2]]) and r_all == sorted([S[0], S[1], S[2], S[3], S[4]]) and big
          and rec['n'] == 5 and len(rec['scids_sha256']) == 64 and not leak and zero and reached
          and len(errs) == 2 and 'total is 0' in errs[0] and errs[1] == 'POSTED' and len(posted) == 1)
    return ok, {'pool': len(r_pool), 'all': len(r_all), 'big_refused': big, 'leak': leak, 'zero': zero, 'reached': reached,
                'errs': errs, 'posted': len(posted)}


def kat_pb2(over):
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    good = {'planted_wrong': True, 'reclaimed': 6000, 'verdict': {'disp': 1, 'refund': 1, 'nw': 0}}       # v2 (r33/) round
    bads = [dict(good, verdict={'disp': 0, 'refund': 1, 'nw': 0}), dict(good, verdict={'disp': 1, 'refund': 0, 'nw': 0}),
            dict(good, verdict={'disp': 1, 'refund': 1, 'nw': 2}), dict(good, reclaimed=0), dict(good, planted_wrong=False)]
    v_ok = gc.drill_verdict(good)[0] and not any(gc.drill_verdict(b)[0] for b in bads)
    # r34r3 port, gt_audit v3 Settle path 1: every revealer dissents, nobody paid, the bounty burned (sb 0, no Reclaim)
    g3 = {'planted_wrong': True, 'reclaimed': 0, 'verdict': {'mode': 1, 'disp': 1, 'nr': 2, 'nd': 2, 'nw': 0, 'sb': 0}}
    b3 = [dict(g3, verdict=dict(g3['verdict'], mode=2)), dict(g3, verdict=dict(g3['verdict'], disp=0)),
          dict(g3, verdict=dict(g3['verdict'], nd=1)), dict(g3, verdict=dict(g3['verdict'], nr=0, nd=0)),
          dict(g3, verdict=dict(g3['verdict'], nw=1)), dict(g3, verdict=dict(g3['verdict'], sb=6000)),
          dict(g3, reclaimed=1), dict(g3, planted_wrong=False)]
    v3_ok = gc.drill_verdict(g3)[0] and not any(gc.drill_verdict(b)[0] for b in b3)
    w16 = json.loads((REAL / 'gt_cycle_sim_w16_20261117.json').read_text())
    sim3 = {'network': 'sim', 'results': {'audits': [g3]}}
    # the R33 W16 record is a v2 drill: it clears only a v2 pre-flight, never the v3 mainnet drill
    pre = (gc.drill_preflight_ok(w16, v3=False) and not gc.drill_preflight_ok(w16) and gc.drill_preflight_ok(sim3)
           and not gc.drill_preflight_ok(dict(sim3, network='mainnet')) and not gc.drill_preflight_ok(None))
    v_ok = v_ok and v3_ok
    started = []
    gc.Cycle = lambda a: started.append(a) or (_ for _ in ()).throw(RuntimeError('Cycle started'))
    with contextlib.redirect_stdout(io.StringIO()):
        rc = gc.main(['--network', 'mainnet', '--mainnet-confirm', '--wrong-audit', '1'])
        rc_bad = gc.main(['--network', 'mainnet', '--mainnet-confirm', '--wrong-audit', '1', '--drill-preflight', str(TMP / 'none.json')])
    ok = v_ok and pre and rc == 2 and rc_bad == 2 and not started
    return ok, {'verdict': v_ok, 'preflight': pre, 'rc': rc, 'rc_bad': rc_bad, 'started': len(started)}


def kat_pb3(over):
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    gl = sys.modules['gtlib']
    kh = '02' + 'ab' * 32
    other = '03' + 'cd' * 32
    v = {'drawn1': 1, 'p1_0': kh, 'x1_0': 0, 'p1_1': other, 'x1_1': 0, 'p1_2': kh, 'x1_2': 1, 'p2_0': kh, 'drawn3': 1, 'p3_4': kh.upper()}
    un = gc.prize_unwithdrawn(v, kh)
    # reload from state.json (a relaunch after a crash between Draw and the flush)
    rid = f'kat-pb3-{uuid.uuid4().hex[:6]}'
    d = Path(os.environ['GT_HOME']) / 'runs' / rid
    d.mkdir(parents=True, exist_ok=True)
    (d / 'state.json').write_text(json.dumps({'run_id': rid, 'network': 'sim', 'steps': {}, 'wallets': {}, 'procs': {},
                                              'scids': {'prize': S[9]}, 'pending_w': [['m1', 1, 0], ['m1', 1, 2]]}))
    a = types.SimpleNamespace(run_id=rid, network='sim', mainnet_confirm=False, wallets='m1,m2', plan=None, fast=False)
    c = gc.Cycle(a)
    loaded = sorted(c.pending_w) == [('m1', 1, 0), ('m1', 1, 2)]
    c.addr = {'m1': 'A1', 'm2': 'A2'}
    gl.address_key = lambda addr: bytes.fromhex(kh) if addr == 'A1' else bytes.fromhex(other)
    gc.gtlib.address_key = gl.address_key
    gc.CONTRACTS.setdefault('prize', 'gt_prize.bas')
    c.vars = lambda k: (v, 0)
    sent = []
    c.call = lambda n, sc, entry, args=(), **k: sent.append((n, entry, args[0]['value'], args[1]['value']))
    todo = c.sweep_prize()
    st = json.loads((d / 'state.json').read_text()).get('pending_w')
    ok = (un == [(1, 0), (3, 4)] and loaded
          and sorted(sent) == [('m1', 'Withdraw', 1, 0), ('m1', 'Withdraw', 3, 4), ('m2', 'Withdraw', 1, 1)]
          and ('m1', 1, 2) not in [tuple(x) for x in todo] and st == [] and c.pending_w == [])
    return ok, {'unwithdrawn': un, 'loaded': loaded, 'sent': sent, 'state_after': st}


def kat_pb4(over):
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    c = _cycle(gc)
    c.wdir = TMP / 'w_pb4'
    c.wdir.mkdir(exist_ok=True)
    for n in c.names:
        (c.wdir / f'{n}.pass').write_text('pw')
    c.net = {'testnet': True, 'daemon': '127.0.0.1:1'}
    c.port = {'m1': 1, 'm2': 2}
    envs, logins = {}, []
    gc.gtlib.start_proc = lambda run, name, argv, env=None, **k: envs.__setitem__(name, dict(env or {})) or 1
    gc.rpc_call = lambda hp, m, p=None, timeout=30, retries=6, login=None: logins.append(login) or {'address': 'deto1fake' + hp[-1]}
    gc.banguard.assert_allowed = lambda *a, **k: None
    c.serve()
    ls = [envs.get(f'cycle-wallet-{n}', {}).get('GT_WALLET_RPC_LOGIN') for n in c.names]
    ok = (all(x and x.startswith('gt:') and len(x) > 20 for x in ls) and len(set(ls)) == 2
          and logins and all(x in ls for x in logins) and None not in logins)
    return ok, {'logins_set': [bool(x) for x in ls], 'calls_with_login': sum(1 for x in logins if x)}


def kat_pb5(over):
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    out = {}
    for fast in (False, True):
        c = _cycle(gc, fast_confirm=fast)
        waited = []
        calls = {'n': 0}
        c.height = lambda: 100 + calls['n'] // 3          # the chain moves while the wallet is polled: no endless loop
        c.wait_height = lambda x: waited.append(x)

        def wal(n, m, p=None):
            calls['n'] += 1
            return {'entry': {'fees': 240} if calls['n'] >= 2 else {}}
        c.wallet = wal
        gc.time.sleep = lambda s: None
        out[fast] = (c.confirm_wait('m1', 't' * 64), waited, calls['n'],
                     [e.get('how') for e in c.run.events if e['kind'] == 'confirm'])
    ok = (out[False][:3] == ('blocks', [102], 0) and out[True][0] == 'indexed' and out[True][1] == [] and out[True][2] == 2
          and out[False][3] == ['blocks'] and out[True][3] == ['indexed'])      # R34 GT-B56: each confirm is recorded
    return ok, out


def kat_pb6(over):
    root = Path(over.get('root') or ROOT)
    ge = _mod(root, 'earn')
    gl = sys.modules['gtlib']
    run = FakeRun({'procs': {}, 'scids': {}})
    started, stopped = [], []

    def start(run_, name, argv, **k):
        run_.state['procs'][name] = {'pid': 1, 'exe': 'gt-dero-miner'}
        started.append(name)
        return 1

    def stop(run_, name, **k):
        if name in run_.state['procs']:
            run_.state['procs'].pop(name)
            stopped.append(name)
            return True
        return False
    clock = {'t': 1000.0}
    ge.time = types.SimpleNamespace(time=lambda: clock['t'], sleep=lambda s: clock.__setitem__('t', clock['t'] + s))
    gl.start_proc, gl.stop_proc = start, stop
    ge.gtlib.start_proc, ge.gtlib.stop_proc = start, stop
    picks = iter(['m1', 'm1', 'm2'])
    ge.pick_next = lambda *a, **k: next(picks)
    ge.read_targets = lambda: {}
    hh = {'h': 7_900_000}

    def rpc(hp, m, p=None, **k):
        hh['h'] += 3
        return {'height': hh['h']}
    ge.rpc_call = rpc
    ge.chain_credits = lambda f, lo, hi, addrs: {w: 3075 for w in addrs}
    ge.subprocess = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='{"mature": 1}', stderr=''))
    wd = TMP / 'w_pb6'
    wd.mkdir(exist_ok=True)
    for n in ('m1', 'm2'):
        (wd / f'{n}.pass').write_text('pw')
    a = types.SimpleNamespace(target_dero=50.0, max_hours=3 * 2 / 60, slice_min=2, threads=1, cpu_max=10)
    gl.pool_tag = ge.gtlib.pool_tag = lambda addr: 'ab' * 8
    ge.rotate(a, run, ['m1', 'm2'], {'m1': 'A1', 'm2': 'A2'}, wd, ['gt-wallet'])
    ticks = [e for e in run.events if e['kind'] == 'earn_tick']
    launches = {e.get('launch') for e in ticks}
    ok = (stopped.count('mainnet-miner-m1') == 1 and stopped[-1] == 'mainnet-miner-m2' and len(stopped) == 2
          and ticks and all(e.get('counter') == gl.EARN_COUNTER for e in ticks) and len(launches) == 1 and None not in launches
          and any(e['kind'] == 'earn_launch' for e in run.events) and ge.slice_change('m1', 'm2') and not ge.slice_change('m1', 'm1'))
    return ok, {'started': started, 'stopped': stopped, 'ticks': len(ticks), 'counter': ticks[0].get('counter') if ticks else None}


def kat_pb7(over):
    root = Path(over.get('root') or ROOT)
    ge = _mod(root, 'earn')
    doc = {'step': 5, 'targets_atomic': {'m1': 198520}}
    a = ge.targets_live(doc, [3, 4, 5]) == {}
    b = ge.targets_live(doc, [3, 4]) == {'m1': 198520}
    home = Path(ge.gtlib.GT_HOME)
    (home / 'mainnet').mkdir(parents=True, exist_ok=True)
    (home / 'mainnet/earn_targets.json').write_text(json.dumps(doc))
    p = home.joinpath(*ge.LADDER_STATE)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({'ladder': {'done': [3, 4, 5]}}))
    c = ge.read_targets() == {}
    p.write_text(json.dumps({'ladder': {'done': [3]}}))
    d = ge.read_targets() == {'m1': 198520}
    p.unlink()
    (home / 'mainnet/earn_targets.json').unlink()
    return a and b and c and d, [a, b, c, d]


def _tick(ts, cc, launch=None, counter=None, h=7_900_000):
    r = {'kind': 'earn_tick', 'ts': ts, 'chain_credited': cc, 'height': h}
    if launch:
        r['launch'] = launch
    if counter:
        r['counter'] = counter
    return r


def kat_pb8(over):
    root = Path(over.get('root') or ROOT)
    ca = _mod(root, 'caudit')
    gl = ca._lib()[1]
    C = gl.EARN_COUNTER
    old = [_tick('2026-11-18T00:00:00-08:00', {'m1': 0}), _tick('2026-11-18T01:00:00-08:00', {'m1': 30750})]
    new = [_tick('2026-11-18T02:00:00-08:00', {'m1': 0}, 'L1', C), _tick('2026-11-18T03:00:00-08:00', {'m1': 6150}, 'L1', C),
           _tick('2026-11-18T04:00:00-08:00', {'m1': 9225}, 'L2', C),          # relaunch whose counter passed 6150
           _tick('2026-11-18T05:00:00-08:00', {'m1': 12300}, 'L2', C)]
    r_old = ca.chain_rate(old)
    other = [_tick('2026-11-17T00:00:00-08:00', {'m1': 0}, 'L0', 'reward//10'),        # another counter, with a launch id
             _tick('2026-11-17T01:00:00-08:00', {'m1': 99999}, 'L0', 'reward//10')]
    r = ca.chain_rate(old + other + new)
    mined, hts = ca.mined_window(new, '2026-11-18T02:00:00-08:00', '2026-11-18T05:00:00-08:00')
    exact = ca.launch_reset(new[1], new[2]) and not ca.launch_reset(new[0], new[1])
    ok = (r_old is None and r and r['atomic'] == {'m1': 6150 + 12300} and r['launches'] == 2 and r['ticks'] == 4
          and r['hours'] == 2.0 and exact and mined == {'m1': 6150 + 9225 + 3075} and hts[2] == 1)
    return ok, {'old': r_old, 'rate': r, 'mined': mined, 'resets': hts[2] if hts else None}


def kat_pb9(over):
    root = Path(over.get('root') or ROOT)
    ca = _mod(root, 'caudit')
    ours = 'dero1ours'

    def rpc_for(fee_ours, fee_other):
        blocks = {1: {'topoheight': 11, 'reward': 30750, 'miners': [ours] + ['x'] * 9},
                  2: {'topoheight': 12, 'reward': 30750, 'miners': ['y'] * 10}}

        def rpc(m, p):
            if m == 'DERO.GetBlock':
                return {'block_header': blocks[p['height']]}
            return {'headers': [{'topoheight': 11, 'fees': fee_ours}, {'topoheight': 12, 'fees': fee_other}]}
        return rpc
    try:
        ca.chain_mined(rpc_for(None, 0), 1, 2, {'m1': ours})
        raised = False
    except ValueError:
        raised = True
    other_null = ca.chain_mined(rpc_for(500, None), 1, 2, {'m1': ours})
    zero = ca.chain_mined(rpc_for(0, 0), 1, 2, {'m1': ours})
    ok = raised and other_null == {'m1': (30750 + 500) // 10} and zero == {'m1': 3075}
    return ok, {'raised': raised, 'other_null': other_null, 'zero': zero}


def kat_pb10(over):
    root = Path(over.get('root') or ROOT)
    gl = _mod(root, 'lib')
    cap = gl.proof_fee_cap(1700)
    a = gl.proof_budget_ok(0, 0, 1700, 0, cap)[0] is False
    b = gl.proof_budget_ok(0, 0, 1700, 1, cap)[0] is True
    c = gl.proof_budget_ok(8000, 1, 1700, 1, cap)[0] is True            # 9700 / 2 = 4850 <= 8500
    d = gl.proof_budget_ok(30000, 2, 1700, 1, cap)[0] is False          # 31700 / 3 = 10567 > 8500
    e = gl.proof_budget_ok(0, 0, 1700, 2, cap, min_member_mb=3)[0] is False
    recs = [{'network': 'mainnet', 'proofs': [{'fee': 1700}, {'fee': None}, {'fee': 1800}]},
            {'network': 'sim', 'proofs': [{'fee': 9999}] * 5}]
    f = gl.fee_per_proof_measured(recs) == 1750 and gl.fee_per_proof_measured([]) is None
    real = gl.fee_per_proof_measured([json.loads(p.read_text()) for p in sorted(REAL.glob('gt_pool_mainnet_2*.json'))])
    g = cap == 8500 and real is not None and 1500 <= real <= 2000
    return all([a, b, c, d, e, f, g]), {'checks': [a, b, c, d, e, f, g], 'cap': cap, 'real_fee_per_proof': real}


def kat_pb11(over):
    root = Path(over.get('root') or ROOT)
    G = _mod(root, 'census')
    gc = _mod(root, 'cycle')
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / 'gt_pool_reaudit_mainnet_e1.json').write_text(json.dumps({'ok': True, 'epoch': 1}))
        (Path(d) / 'gt_pool_census_mainnet.json').write_text(json.dumps({'state': 'no alarm'}))
        (Path(d) / 'gt_pool_mainnet_20261118T000000.json').write_text(json.dumps({'network': 'mainnet', 'calls': [
            {'sc': 'audit', 'entry': 'Settle', 'gas_est': {'gasstorage': 200}}, {'sc': 'audit', 'entry': 'Settle', 'gas_est': {'gasstorage': 280}},
            {'sc': 'audit', 'entry': 'Enter', 'gas_est': {'gasstorage': 269}}, {'sc': 'audit', 'entry': 'Enter', 'gas_est': {'gasstorage': 270}}]}))
        recs, _ = G.records(d)
        c = G.census(recs)
    names = [n for n, _ in recs]
    nc = G.never_called(c, G.public_functions(root / 'gametheory/contracts'))
    real = G.census(G.records(REAL)[0])
    cyc = {tuple(k.split(':')) for k in real['mainnet']['state_dependent'] if k.split(':')[0] in gc.CONTRACTS}
    ok = (names == ['gt_pool_mainnet_20261118T000000.json'] and c['mainnet']['state_dependent'] == ['audit:Settle']
          and 'audit:Reclaim' in nc['mainnet'] and 'audit:Initialize' not in nc['mainnet'] and 'audit:Enter' not in nc['mainnet']
          and cyc and cyc <= gc.STATEFUL_ENTRIES)
    return ok, {'records': names, 'state_dep': c['mainnet']['state_dependent'], 'real_cycle_state_dep': sorted(cyc),
                'missing_from_stateful': sorted(cyc - gc.STATEFUL_ENTRIES)}


def _ev(kind, ts, **kw):
    return dict(kind=kind, ts=f'2026-11-18T{ts}-08:00', **kw)


def _earn_rows(m2_scale=1, drop_stop=False, relaunch=False, running=False):
    """m1 mines 30 min, m2 10 min; m1 earns 30 miniblocks, m2 10 * m2_scale; ticks every 5 min. running: m2 is still
    mining when the log ends (no proc_stopped; its start is the last proc event)."""
    rows = [_ev('proc_started', '00:00:00', name='mainnet-miner-m1')]
    if not drop_stop:
        rows.append(_ev('proc_stopped', '00:30:00', name='mainnet-miner-m1'))
    rows.append(_ev('proc_started', '00:30:00', name='mainnet-miner-m2'))
    if not running:
        rows.append(_ev('proc_stopped', '00:40:00', name='mainnet-miner-m2'))
    c1 = c2 = 0
    for i in range(0, 9):
        t = i * 5
        if 0 < t <= 30:
            c1 += 5 * 3075
        elif 30 < t <= 40:
            c2 += 5 * 3075 * m2_scale // 1
        launch = 'L2' if (relaunch and t >= 40) else 'L1'
        rows.append(_ev('earn_tick', f'00:{t:02d}:00', chain_credited={'m1': c1 if launch == 'L1' else 0, 'm2': c2 if launch == 'L1' else 0},
                        height=7_900_000, launch=launch))
    return rows


def kat_pb12(over):
    root = Path(over.get('root') or ROOT)
    ES = _mod(root, 'split')
    m = ES.measure(_earn_rows(), unit=3075)
    t = ES.tests(m)
    sk = ES.tests(ES.measure(_earn_rows(m2_scale=4), unit=3075))
    dm = ES.measure(_earn_rows(drop_stop=True), unit=3075)
    rl = ES.measure(_earn_rows(relaunch=True), unit=3075)
    rn = ES.measure(_earn_rows(running=True), unit=3075)
    rt = ES.tests(rn)
    pw = t.get('per_wallet', {})
    ok = (m['wallets']['m1']['miniblocks'] == 30 and m['wallets']['m2']['miniblocks'] == 10
          and abs(m['wallets']['m1']['seconds'] - 1800) < 1e-6 and abs(m['wallets']['m2']['seconds'] - 600) < 1e-6
          and pw.get('m1', {}).get('time_share') == 0.75 and t['verdict'].startswith('not decidable')   # R36 GT-B147: K 40, TOST
          and sk['verdict'].startswith('NOT neutral')
          and dm['unmatched_starts'] == 1 and dm['rejected']['unknown'] >= 1
          and rl['rejected']['relaunch'] == 1
          and abs(rn['wallets']['m2']['seconds'] - 600) < 1e-6 and rn['wallets']['m2']['miniblocks'] == 10
          and rt['verdict'].startswith('not decidable'))   # R36 GT-B147: no rejection is not neutrality (TOST)
    return ok, {'running': (rn['wallets']['m2']['seconds'], rn['wallets']['m2']['miniblocks'], rt.get('verdict')),
                'm': {w: (o['miniblocks'], o['seconds']) for w, o in m['wallets'].items()}, 'verdict': t.get('verdict'),
                'skew': sk.get('verdict'), 'drop': (dm['unmatched_starts'], dm['rejected']), 'relaunch': rl['rejected']}


def kat_pb13(over):
    root = Path(over.get('root') or ROOT)
    W = _mod(root, 'w13')
    lo, hi = W.clopper_pearson(4, 324)
    ci = abs(lo - 0.0033737) < 1e-5 and abs(hi - 0.0313065) < 1e-5
    rows = [{'epoch': 1, 'record': 'a', 'mode': 'anchors', 'proven': 36, 'credits': 4, 'audit_ok': True, 'reaudit_ok': True},
            {'epoch': 2, 'record': 'b', 'mode': 'follow', 'proven': 15, 'credits': 3, 'audit_ok': True, 'reaudit_ok': True},
            {'epoch': 3, 'record': 'c', 'mode': 'anchors', 'proven': 36, 'credits': 9, 'audit_ok': False, 'reaudit_ok': False},
            {'epoch': 4, 'record': 'd', 'mode': 'follow+chunks', 'proven': 25, 'credits': 7, 'audit_ok': True, 'reaudit_ok': None}]
    r = W.analyse(rows, 23200 / 1890000)
    big = W.analyse([{'epoch': 1, 'record': 'a', 'mode': 'anchors', 'proven': 4000, 'credits': 442, 'audit_ok': True, 'reaudit_ok': None}], 0.01228)
    far = W.analyse([{'epoch': 1, 'record': 'a', 'mode': 'anchors', 'proven': 400, 'credits': 140, 'audit_ok': True, 'reaudit_ok': None}], 0.01228)
    chi = abs(W.chi2_sf(10.34, 5) - 0.0662) < 0.001 and abs(W.chi2_sf(3.84, 1) - 0.05) < 0.001
    real = W.analyse(W.epoch_rows(REAL), 23200 / 1890000)
    ok = (ci and chi and r['epochs_used'] == [1] and {e['epoch'] for e in r['excluded']} == {2, 3, 4} and r['k'] == 4 and r['n'] == 324
          and 'underpowered' in r['verdict'] and 'powered' in big['verdict'] and 'underpowered' not in big['verdict']
          and far['verdict'].startswith('inconsistent') and real.get('n', 0) >= 324 and 'underpowered' in real.get('verdict', '')
          and all(e['reason'] for e in real['excluded']))
    return ok, {'ci': (lo, hi), 'verdict': r['verdict'], 'big': big['verdict'], 'far': far['verdict'], 'real': (real.get('k'), real.get('n'), real.get('verdict'))}


def kat_pb14(over):
    """r34 GT-B51c / INF-P5 and the sim cycle audit: record() writes the sim record and the mainnet step file to the
    record outbox only (the tree is never written mid-run); the step file is read from the newest (outbox) copy, its
    contract_deployed / roles_funded point at the newest record and an unmeasured step keeps its evidence; cycle_audit
    audits a sim record against the sim daemon with --testnet wallets and refuses a network mismatch."""
    root = Path(over.get('root') or ROOT)
    gc = _mod(root, 'cycle')
    tag = uuid.uuid4().hex[:6]
    tree, box = TMP / f'tree_pb14_{tag}', TMP / f'box_pb14_{tag}'
    (tree / 'harness/runtime').mkdir(parents=True)
    (box / 'harness/runtime').mkdir(parents=True)
    tree_steps = json.dumps({'steps': {'contract_deployed': {'status': 'measured', 'evidence': 'old-tree'}}})
    (tree / 'harness/runtime/gt_mainnet_cycle.json').write_text(tree_steps)
    (box / 'harness/runtime/gt_mainnet_cycle.json').write_text(json.dumps({'steps': {
        'contract_deployed': {'status': 'measured', 'evidence': 'old-box'}, 'registered': {'status': 'measured', 'evidence': 'keep'}}}))
    old_box = os.environ.get('DERO_RECORD_OUTBOX')
    os.environ['DERO_RECORD_OUTBOX'] = str(box)
    sys.modules.pop('recordfence', None)
    gc.gtlib._recordfence()                      # imported from the code under test before ROOT points at the fake tree
    gc.ROOT = tree
    gc.gtlib.ROOT = tree
    out = {}
    try:
        for net in ('sim', 'mainnet'):
            c = _cycle(gc, network=net, fast=False, run_id='kat-pb14')
            c.run.state['scids'] = {k: S[i] for i, k in enumerate(gc.CONTRACTS)}
            c.balance = lambda n, scid=None: 100000
            c.balance_h = lambda n: (100000, 5)
            c.vars = lambda k: ({}, 0)
            c.height = lambda: 5
            c.P, c.plan, c.t0 = {}, {}, 0
            c.record({n: 100000 for n in c.names}, {'m3_rounds': [], 'm3': None})
        tree_files = sorted(p.name for p in (tree / 'harness/runtime').iterdir())
        box_files = sorted(p.name for p in (box / 'harness/runtime').iterdir())
        steps = json.loads((box / 'harness/runtime/gt_mainnet_cycle.json').read_text())['steps']
        cd = steps.get('contract_deployed', {}).get('evidence', '')
        out = {'tree': tree_files, 'box': box_files, 'contract_deployed': cd, 'registered': steps.get('registered')}
        rec_ok = (tree_files == ['gt_mainnet_cycle.json'] and (tree / 'harness/runtime/gt_mainnet_cycle.json').read_text() == tree_steps
                  and 'gt_cycle_sim.json' in box_files and any(f.startswith('gt_cycle_sim_2') for f in box_files)
                  and any(f.startswith('gt_cycle_mainnet_2') for f in box_files)
                  and cd.startswith('harness/runtime/gt_cycle_mainnet_2') and (box / cd).exists()
                  and steps.get('roles_funded', {}).get('evidence') == cd and (steps.get('registered') or {}).get('evidence') == 'keep')
    finally:
        if old_box is None:
            os.environ.pop('DERO_RECORD_OUTBOX', None)
        else:
            os.environ['DERO_RECORD_OUTBOX'] = old_box
    # the sim cycle audit: the network, the daemon and the wallet flag follow the record
    ca = _mod(root, 'caudit')
    gl = ca._lib()[1]
    try:
        ca.audit_network({'network': 'sim'}, 'mainnet')
        mismatch = False
    except SystemExit:
        mismatch = True
    nets = (ca.audit_network({'network': 'sim'}), ca.audit_network({'network': 'mainnet'}), ca.audit_network({}))
    urls = []

    class _R(io.BytesIO):                       # what json.load reads from urlopen (no connection is made)
        def __init__(self):
            super().__init__(b'{"result": {}}')

    real_open = ca.urllib.request.urlopen
    ca.urllib.request.urlopen = lambda r, timeout=0: urls.append(r.full_url) or _R()
    import subprocess as _sp
    real_run, argvs = _sp.run, []
    _sp.run = lambda argv, **k: argvs.append(argv) or types.SimpleNamespace(returncode=0, stdout='{"address": "deto1x"}\n')
    try:
        ca.rpc('DERO.GetInfo', {}, 'sim')
        ca.rpc('DERO.GetInfo', {})
        wd = gl.WALLETS / 'sim'
        wd.mkdir(parents=True, exist_ok=True)
        (wd / 'm1.db').write_text('x')
        (wd / 'm1.pass').write_text('pw')
        addrs = ca.wallet_addresses(['m1'], 'sim')
    finally:
        ca.urllib.request.urlopen = real_open
        _sp.run = real_run
    sim_port, main_port = gl.NETWORKS['sim']['daemon'], gl.NETWORKS['mainnet']['daemon']
    aud_ok = (mismatch and nets == ('sim', 'mainnet', 'mainnet') and len(urls) == 2 and sim_port in urls[0]
              and main_port in urls[1] and addrs == {'m1': 'deto1x'} and argvs and '--testnet' in argvs[0]
              and '--mainnet-confirm' not in argvs[0])
    out.update(urls=urls, wallet_flags=[a for a in (argvs[0] if argvs else []) if a.startswith('--') and a != '--file'],
               mismatch_refused=mismatch)
    return rec_ok and aud_ok, out


def kat_pb15(over):
    """r34 sim pre-flight: cycle_audit's chain window is (start, end] (a balance read at height h already holds block h),
    per wallet from the record's wallet_heights, and the sum check counts the DERO the v3 contracts kept (burned entry
    fees, a treasury): the sim fast cycle of 2026-11-19 missed by 43,050 = the start block's 7 miniblocks, then by the
    4,000 the prize and service contracts held."""
    root = Path(over.get('root') or ROOT)
    ca = _mod(root, 'caudit')
    calls = []

    def chain(lo, hi):                    # 1,000 atomic per height for m1, 10 for m2
        calls.append((lo, hi))
        return {'m1': 1000 * (hi - lo + 1), 'm2': 10 * (hi - lo + 1)}
    rec = {'measured_at': '2026-11-19T00:00:00-08:00', 'wallets': ['m1', 'm2'], 'results': {'m3_rounds': []},
           'start_height': 100, 'end_height': 110, 'fees_total_atomic': 500,
           'wallet_heights': {'start': {'m1': 100, 'm2': 101}, 'end': {'m1': 110, 'm2': 110}},
           'sc_balances_start_atomic': {'prize': 0}, 'sc_balances_atomic': {'prize': 2000, 'service': 1000},
           'payoff_atomic': {'m1': 10 * 1000 - 3000, 'm2': 9 * 10 - 500}}
    out = ca.audit(rec, [], [], {}, chain=chain)
    old = dict(rec)
    for k in ('wallet_heights', 'sc_balances_start_atomic'):
        old.pop(k)
    old['payoff_atomic'] = {'m1': 10 * 1000 - 500, 'm2': 10 * 10}
    out_old = ca.audit(old, [], [], {}, chain=chain)
    ok = (ca.chain_windows(rec) == {'m1': (101, 110), 'm2': (102, 110)} and out['mined_in_window_atomic'] == {'m1': 10000, 'm2': 90}
          and out['sum_check']['sc_kept'] == 3000 and out['sum_check']['ok'] and ca.sc_kept(old) is None
          and out_old['sum_check']['ok'] and out_old['sum_check']['sc_kept'] is None)
    return ok, {'windows': ca.chain_windows(rec), 'mined': out['mined_in_window_atomic'], 'sum': out['sum_check'],
                'old_sum': out_old['sum_check']}


KATS = [('PB1', kat_pb1), ('PB2', kat_pb2), ('PB3', kat_pb3), ('PB4', kat_pb4), ('PB5', kat_pb5), ('PB6', kat_pb6),
        ('PB7', kat_pb7), ('PB8', kat_pb8), ('PB9', kat_pb9), ('PB10', kat_pb10), ('PB11', kat_pb11), ('PB12', kat_pb12),
        ('PB13', kat_pb13), ('PB14', kat_pb14), ('PB15', kat_pb15)]
OWNERS = {'r34 turnstile': ['PB1'], 'r34 drill': ['PB2'], 'r34 prizeresume': ['PB3'], 'r34 rpclogin': ['PB4'],
          'r34 confirm': ['PB5'], 'r34 earnrotate': ['PB6'], 'r34 targets': ['PB7'], 'r34 chainrate': ['PB8'],
          'r34 nullfee': ['PB9'], 'r34 budget': ['PB10'], 'r34 census': ['PB11'], 'r34 earnsplit': ['PB12'], 'r34 w13': ['PB13'],
          'r34 recordbox': ['PB14'], 'r34 simaudit': ['PB14'], 'r34 auditwindow': ['PB15']}
MUTATIONS = [
    ('caudit', "            out[w] = (int(lo) + 1, int(hi))", "            out[w] = (int(lo), int(hi))",
     'r34 auditwindow: the start block is counted as mined in the cycle (the R33 window)'),
    ('caudit', "        lo = (wh.get('start') or {}).get(w) or rec.get('start_height')", "        lo = rec.get('start_height')",
     'r34 auditwindow: the wallet heights are ignored'),
    ('caudit', "'ok': abs(sum(net.values()) + fees + (kept or 0)) <= SUM_TOL}}", "'ok': abs(sum(net.values()) + fees) <= SUM_TOL}}",
     'r34 auditwindow: the DERO the contracts kept is left out of the sum check'),
    ('cycle', "            gtlib.write_record(CYCLE_SIM_REL, text + '\\n')", "            (ROOT / CYCLE_SIM_REL).write_text(text + '\\n')",
     'r34 recordbox: the sim record is written into the tree mid-run (GT-B51c)'),
    ('cycle', "                    ('service', 'Sponsor')}", "                    }",
     'r34 census: (R36 run 8) service Sponsor (storage gas 100..122 on mainnet) estimated from the cache'),
    ('cycle', "            cyc = json.loads(gtlib.runtime_record(CYCLE_STEPS_REL).read_text())",
     "            cyc = json.loads((ROOT / CYCLE_STEPS_REL).read_text())", 'r34 recordbox: the step file is read from the tree, not the newest outbox copy (INF-P5)'),
    ('cycle', "            gtlib.write_record(CYCLE_STEPS_REL, json.dumps(cyc, indent=1) + '\\n')",
     "            (ROOT / CYCLE_STEPS_REL).write_text(json.dumps(cyc, indent=1) + '\\n')", 'r34 recordbox: the step file is written into the tree mid-run (GT-B51c)'),
    ('cycle', "            st[k] = {'status': 'measured', 'evidence': evidence, 'at': at}", "            st.setdefault(k, {'status': 'measured', 'evidence': evidence, 'at': at})",
     'r34 recordbox: contract_deployed keeps an older record (INF-P5)'),
    ('caudit', "    r = urllib.request.Request(f\"http://{gtlib.NETWORKS[network]['daemon']}/json_rpc\",",
     "    r = urllib.request.Request(f\"http://{gtlib.NETWORKS['mainnet']['daemon']}/json_rpc\",", 'r34 simaudit: a sim record is audited against the mainnet node'),
    ('caudit', "        flag = '--testnet' if gtlib.NETWORKS[network]['testnet'] else '--mainnet-confirm'", "        flag = '--mainnet-confirm'",
     'r34 simaudit: a sim wallet is opened as a mainnet one'),
    ('caudit', "    if net != own:", "    if False:", 'r34 simaudit: a sim record is audited on another network'),
    ('cycle', "        if tok == '@pool':\n            xs += pool_scids(network, runtime)", "        if tok == '@pool':\n            pass",
     'r34 turnstile: @pool resolves to nothing'),
    ('cycle', "    if len(ids) > TURNSTILE_MAX:", "    if False:", 'r34 turnstile: more than 32 SCIDs are posted'),
    ('cycle', "    return {'n': len(ids), 'scids_sha256': _h.sha256('\\n'.join(ids).encode()).hexdigest()}",
     "    return {'n': len(ids), 'scids_sha256': _h.sha256('\\n'.join(ids).encode()).hexdigest(), 'scids': ids}",
     'r34 turnstile: the record carries the SCIDs'),
    ('cycle', "    if network == 'mainnet' and int(total) == 0 and not allow_zero:", "    if False:",
     'r34 turnstile: a zero mainnet total is posted'),
    ('cycle', "            kw = {'scids': turnstile_scids(self.run.state['scids'].values(), getattr(self.a, 'audit_scids', None),",
     "            kw = {'scids': turnstile_scids(self.run.state['scids'].values(), None,", 'r34 turnstile: --audit-scids never reaches compute'),
    ('cycle', "    checks = {'planted_wrong': bool(rnd.get('planted_wrong')), 'disp': int(v.get('disp') or 0) == 1,",
     "    checks = {'planted_wrong': bool(rnd.get('planted_wrong')), 'disp': True,", 'r34 drill: an undisputed round passes the drill'),
    ('cycle', "        if not (drill_preflight_ws3(pre, a.drill, argv_d) if a.drill else drill_preflight_ok(pre, generation=gen)):", "        if False:",
     'r34 drill: the mainnet drill runs without a sim pre-flight'),     # r34 integration: the anchor follows WS3's line
    ('cycle', "        if f'drawn{r}' in v and int(v.get(f'x{r}_{j}', 0) or 0) == 0:", "        if f'drawn{r}' in v:",
     'r34 prizeresume: an entry already withdrawn is withdrawn again'),
    ('cycle', "        self.pending_w = [tuple(x) for x in self.run.state.get('pending_w') or []]", "        self.pending_w = []",
     'r34 prizeresume: deferred withdrawals are lost on a relaunch'),
    ('cycle', "        self.pending_w = todo\n", "        self.pending_w = self.pending_w + [x for x in todo if x not in self.pending_w]\n",
     'r34 prizeresume: a state entry the chain already paid is withdrawn again'),
    ('cycle', "                       GT_WALLET_RPC_LOGIN=self.login[n])", ")", 'r34 rpclogin: gt-wallet serve gets no login'),
    ('cycle', "        return rpc_call(f'127.0.0.1:{self.port[n]}', m, p, timeout=180, retries=gtlib.wallet_retries(m), login=self.login.get(n))",
     "        return rpc_call(f'127.0.0.1:{self.port[n]}', m, p, timeout=180, retries=gtlib.wallet_retries(m))", 'r34 rpclogin: wallet calls send no login'),
    ('cycle', "        if not getattr(self.a, 'fast_confirm', False):", "        if False:", 'r34 confirm: the fast confirm is on by default'),
    ('cycle', "        self.ev('confirm', how=how, txid_prefix=txid[:12], h=self.height(), until=h2)\n", "",
     'r34 confirm: the way a confirm ended is not recorded'),
    ('cycle', "                if e.get('fees') is not None:\n                    return 'indexed'", "                if False:\n                    return 'indexed'",
     'r34 confirm: --fast-confirm never returns early'),
    ('earn', "    return {'counter': gtlib.EARN_COUNTER, 'launch': launch, 'from_height': int(from_height)}",
     "    return {'launch': launch, 'from_height': int(from_height)}", 'r34 earnrotate: earn_tick does not name its counter'),
    # R36g close-65: the anchor followed `bals = {}`, which R36g replaced with read_balances (GT-B185); same defect
    ('earn', "            run.event('earn_tick', mining=n, height=h, chain_credited={k: v for k, v in credited.items()}, **tf)\n        bals = read_balances(",
     "            run.event('earn_tick', mining=n, height=h, chain_credited={k: v for k, v in credited.items()}, **tf)\n        gtlib.stop_proc(run, f'mainnet-miner-{n}')\n        bals = read_balances(",
     'r34 earnrotate: the miner is restarted every slice'),
    ('earn', "    if step is not None and int(step) in {int(x) for x in done or []}:", "    if False:",
     'r34 targets: a finished step still orders the rotation'),
    ('caudit', "        return p['launch'] != q['launch']", "        pass", 'r34 chainrate: a relaunch is found only by a counter drop'),
    ('caudit', "    ticks = sorted((r for r in earn_rows if r.get('kind') == 'earn_tick' and r.get('counter') == want",
     "    ticks = sorted((r for r in earn_rows if r.get('kind') == 'earn_tick' and True",
     'r34 chainrate: ticks of the old counter feed the rate'),
    ('caudit', "            if hd.get('fees') is not None:          # r34 INF-P19: a null fee is unknown, never 0\n                fees[int(hd.get('topoheight', -1))] = int(hd['fees'])",
     "            fees[int(hd.get('topoheight', -1))] = int(hd.get('fees') or 0)", 'r34 nullfee: a null header fee counts as 0'),
    ('lib', "    if member_mb < max(1, int(min_member_mb)):", "    if False:", 'r34 budget: a proof without member work is made'),
    ('lib', "    if per > cap:", "    if per > cap * 10:", 'r34 budget: the fees-per-credit cap is not enforced'),
    ('lib', "    fees = sorted(int(p['fee']) for r in records if str(r.get('network', '')).lower() == 'mainnet'",
     "    fees = sorted(int(p['fee']) for r in records if True", 'r34 budget: sim proofs enter the measured fee'),
    ('census', "            if isinstance(d, dict) and any(isinstance(d.get(k), list) for k in LISTS):", "            if isinstance(d, dict):",
     'r34 census: re-audit and census files are counted as records'),
    ('census', "    return sorted(k for k, r in rows.items() if r['gasstorage'] and r['gasstorage']['max'] - r['gasstorage']['min'] > STATE_SPREAD)",
     "    return []", 'r34 census: no entrypoint is state dependent'),
    ('census', "- {'Initialize', 'InitializePrivate'})", ")", 'r34 census: Initialize is listed as never called'),
    ('cycle', "('audit', 'Post'), ", "", 'r34 census: audit Post is estimated from the cache'),
    ('split', "        s = m['wallets'][w]['seconds'] / T", "        s = 1 / len(ws)", 'r34 earnsplit: equal shares instead of mining time'),
    ('split', "                    unmatched += 1\n                    unknown.append([t, None, o])", "                    pass",
     'r34 earnsplit: a missing stop is ignored'),
    ('split', "        if launch_reset(p, q):", "        if False:", 'r34 earnsplit: a relaunch window is counted'),
    # the faithful pre-fix rule (GT-B8 verifier): `end` is the last PROC event (the running miner's own start), not the
    # last row of the log; deleting the line instead would be a NameError mutant (INVALID, not a caught defect)
    ('split', "    end = max((t for t in (_tok(r.get('ts')) for r in rows) if t is not None), default=0.0)\n",
     "    end = max((t for t in (_tok(r.get('ts')) for r in rows if r.get('kind') in ('proc_started', 'proc_kept', 'proc_stopped')"
     " and str(r.get('name', '')).startswith(MINER)) if t is not None), default=0.0)\n", 'r34 earnsplit: the running miner closes at its own start (0 s)'),
    ('w13', "    if str(row['mode']).split('+')[0] == 'follow':", "    if False:", 'r34 w13: biased follow epochs are pooled'),
    ('w13', "    if str(row['mode']).split('+')[0] == 'follow':", "    if row['mode'] == 'follow':",
     'r34 w13: follow+chunks epochs are pooled (only plain follow excluded)'),
    ('w13', "    elif pw['x0.5'] >= POWER and pw['x2'] >= POWER:", "    elif True:", 'r34 w13: an underpowered sample is called powered'),
    ('w13', "    hi = 1.0 if k == n else _bisect(lambda p: binom_cdf(k, n, p) <= alpha / 2, 0.0, 1.0)",
     "    hi = 1.0 if k == n else _bisect(lambda p: binom_cdf(k, n, p) <= alpha, 0.0, 1.0)", 'r34 w13: the interval is one-sided at 5 %'),
]


def katmut():
    spec = importlib.util.spec_from_file_location('katmut_gtpb34', ROOT / 'harness/kit/katmut.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_kats(over):
    res = []
    for name, fn in KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, *det = fn(over)
        except (Exception, SystemExit) as e:                      # noqa: BLE001 — a crash is a failure
            ok, det = False, [f'{type(e).__name__}: {e}']
        res.append((name, bool(ok), str(det)))
    return res


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[:1] == ['--kats-json']:                                # one mutant's run, in a fresh interpreter
        print(json.dumps([n for n, ok, _ in run_kats({'root': argv[1]}) if not ok]))
        return 0
    res = run_kats({})
    for name, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:500]}")
    if not all(ok for _, ok, _ in res):
        print(f'\nr34 gt-playbooks KATs: {sum(o for _, o, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    K = katmut()
    missed = coupled = 0
    for key, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[key]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='gtpb34-mut-') as d:
            for rel in COPY_DIRS:
                shutil.copytree(ROOT / rel, Path(d) / rel, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
            (Path(d) / PATHS[key]).write_text(text.replace(find, repl, 1), encoding='utf-8')
            try:
                p = subprocess.run([sys.executable, '-I', '-B', __file__, '--kats-json', d], capture_output=True, text=True, timeout=120)
                failed = json.loads(p.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError, subprocess.TimeoutExpired):
                failed = [n for n, _ in KATS]                       # the mutant broke the run: every KAT failed
        verdict, cpl = K.classify(failed, OWNERS.get(K.defect_of(why), []))
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else ''))
        missed += verdict != 'proved'
        coupled += bool(cpl)
    print('\n' + K.summary('r34 gt-playbooks KATs', len(KATS), len(MUTATIONS), missed, coupled))
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
