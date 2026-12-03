#!/usr/bin/env python3
"""test_gt_close_r34.py — R34 close, playbooks workstream (artifacts/dero-game-theory-rft.md §7): KATs for the rows
GT-B3, B9, B11, B12, B13, B16, B18, B34, B39, B58, B62. Planted source mutations follow; each must be CAUGHT by an
assertion (a KAT that raises is INVALID, never caught).

  CL1  GT-B18 stale_bins: a binary without <bin>.srchash is stale for EVERY gt binary (never file times); a matching
       hash is fresh; bins_report names the reason
  CL2  GT-B9 code guard: code_guard accepts the file byte for byte and refuses one extra newline; Cycle.deploy stops
       (CodeMismatch) when a reused SCID or a fresh install reads back other code, and records file + sha12 when equal
  CL3  GT-B62 rebate_claimable: every ClaimRebate guard from storage (epoch ended, claim window cend, weight key in
       the Go JSON rendering of SIGNER(), not claimed, W != 0, pay > 0); the pay equals the contract's arithmetic
  CL4  GT-B16 drill_preflight_ok keyed by generation: the same sha12 passes, another generation or a record without
       code_versions fails once a generation is asked for; contract_src_overrides accepts only .bas under contracts/
  CL5  GT-B11 time_to_coins: a measured record passes record_ok, the R30 quiet-box basis is refused (--write exit 4),
       and a measured record carries no h_per_cpu_s
  CL6  GT-B39 retired_audit.check: a retired contract holding DERO or an asset fails; a retired pool passes only with
       0 stakes and balance == pots + burned; a 64-hex id fails; the committed record passes
  CL7  GT-B12 next_epoch: every other epoch, never before the gap after the previous record
  CL8  GT-B34 found_events parses the miner's found-miniblock lines; proof_walks.ideal is the union [m, m + lag]; the
       committed walk record's totals add up
  CL9  GT-B3 call plan: every never-called entrypoint of every current version is a step or an exclusion; an unknown
       predicate and an uncovered entrypoint fail check; the committed plan passes against the census record
  CL10 GT-B58 sizing.census_for: only the current generation's keys; a stale generation is refused; fee_per_call
       ignores installs; the committed v3 census has every Initialize and only exported names
  CL11 GT-B13 w13_earn: the Garwood interval of k = 10 is [4.795, 18.39]; analyse on forged windows gives K, the
       expected count from h and D, and a two-sided p that flags a 0.5 x sample; the test uses the normal slots only
       (R34f: a final miniblock pays the integrator, transaction_execute.go:148), the final term is reported apart
  CL12 the call-plan executor's predicates (owner, subscription, refund and sweep epochs) on forged storage
All inputs are forged in memory or read from the committed records; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_close_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, hashlib, importlib.util, io, json, os, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'lib': 'playbooks/gtlib.py', 'cycle': 'playbooks/gt_cycle.py', 'pool': 'playbooks/gt_pool_cycle.py',
         'cp': 'playbooks/gt_call_plan.py', 'ttc': 'harness/gametheory/time_to_coins.py',
         'ret': 'harness/gametheory/retired_audit.py', 'walks': 'harness/gametheory/proof_walks.py',
         'plan': 'harness/gametheory/call_plan.py', 'census': 'harness/gametheory/gas_census.py',
         'sizing': 'harness/gametheory/sizing.py', 'w13e': 'harness/gametheory/w13_earn.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtclose34_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
REAL = ROOT / 'harness/runtime'


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'sizing', 'w13', 'earn_split', 'call_plan', 'gas_census',
              'cycle_audit', 'reward_intel', 'recordfence'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'cl34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def cl1(root):
    g = mod(root, 'lib')
    d = Path(tempfile.mkdtemp(dir=TMP))
    for b in g.BIN_SOURCES:
        (d / b).write_text('bin')                      # newer than every source, no hash: must still be stale
    st = sorted(b for b, _ in g.stale_bins(d, root))
    rep = g.bins_report(d, root)
    (d / 'gt-wallet.srchash').write_text(g.source_hash(root, g.BIN_SOURCES['gt-wallet']) + '\n')
    st2 = sorted(b for b, _ in g.stale_bins(d, root))
    ok = st == sorted(g.BIN_SOURCES) and st2 == sorted(set(g.BIN_SOURCES) - {'gt-wallet'}) and \
        set(rep.values()) == {'stale: no .srchash'} and g.bins_report(d, root)['gt-wallet'] == 'fresh'
    return ok, {'no_hash': st, 'one_hash': st2}


class FakeChain:
    def __init__(self, tamper=False):
        self.code, self.tamper, self.n = {}, tamper, 0      # tamper: True (every SCID) or a set of SCIDs

    def daemon(self, m, p=None):
        if m == 'DERO.GetSC' and p.get('code'):
            c = self.code.get(p['scid'], '')
            bad = self.tamper is True or (isinstance(self.tamper, set) and p['scid'] in self.tamper)
            return {'code': c + ('\n' if bad else '')}
        if m == 'DERO.GetSC':
            return {'stringkeys': {'frozen': 1}, 'balance': 0}
        return {'height': 100, 'topoheight': 100}


def fake_cycle(cy, chain, scids=None):
    c = object.__new__(cy.Cycle)
    c.names, c.fees, c._unresolved, c.P = ['m1', 'm2'], [], [], {k: dict(v) for k, v in cy.gtlib.PARAMS['sim'].items()}
    c.run = types.SimpleNamespace(state={'scids': dict(scids or {}), 'windows': {'bpc': 1, 'window': 40, 'margin': 5}},
                                  save=lambda: None)
    c.a = types.SimpleNamespace(audit_window=None)
    evs = []
    c.ev = lambda kind, **kw: evs.append((kind, kw))
    c.daemon = chain.daemon
    c.balance = lambda n, scid=None: 10 ** 9
    c.height = lambda: 100
    c.wait_height = lambda h, timeout=0: None
    c.fee_of = lambda n, t: 100

    def send(n, p, what):
        import base64
        chain.n += 1
        txid = '%064x' % (0xabc000 + chain.n)
        chain.code[txid] = base64.b64decode(p['sc']).decode()
        return txid
    c.send = send
    c.call = lambda *a, **k: '0' * 64
    return c, evs


def cl2(root):
    cy = mod(root, 'cycle')
    g = cy.gtlib
    code = (Path(root) / 'gametheory/contracts/gt_audit.bas').read_text()
    a = g.code_guard(code, code, 'x') == hashlib.sha256(code.encode()).hexdigest()[:12]
    try:
        g.code_guard(code + '\n', code, 'x')
        b = False
    except g.CodeMismatch:
        b = True
    res = {}
    for name, tamper, pre in (('fresh-ok', False, None), ('fresh-bad', True, None), ('reuse-bad', {'f' * 64}, 'audit')):
        chain = FakeChain(tamper)
        scids = {}
        if pre:
            scids[pre] = 'f' * 64
            chain.code['f' * 64] = (Path(root) / 'gametheory/contracts' / cy.CONTRACTS[pre]).read_text()
        c, _ = fake_cycle(cy, chain, scids)
        try:
            c.deploy()
            res[name] = ('ok', sorted(c.code_versions))
        except g.CodeMismatch:
            res[name] = ('stopped', None)
    ok = a and b and res['fresh-ok'][0] == 'ok' and res['fresh-ok'][1] == sorted(cy.CONTRACTS) and \
        res['fresh-bad'][0] == 'stopped' and res['reuse-bad'][0] == 'stopped'
    return ok, res


def cl3(root):
    g = mod(root, 'lib')
    key = bytes([2]) + bytes(range(0x80, 0xa0))      # 33 bytes, every one invalid as UTF-8 start
    L, e = 100, 7
    k = f'{e}:' + g.go_render(key)
    v = {'epoch': L, f'w{k}': 1000, f'W{e}': 4000, f'P{e}': 2000}
    h_ok = (e + 1) * L + 1
    cases = {'ok': g.rebate_claimable(v, e, key, h_ok),
             'not_ended': g.rebate_claimable(v, e, key, (e + 1) * L - 1),
             'window_closed': g.rebate_claimable(v, e, key, (e + 1) * L + 4800),
             'last_in_window': g.rebate_claimable(v, e, key, (e + 1) * L + 4799),
             'claimed': g.rebate_claimable(dict(v, **{f'z{k}': 1}), e, key, h_ok),
             'no_weight': g.rebate_claimable({kk: vv for kk, vv in v.items() if not kk.startswith('w')}, e, key, h_ok),
             'W0': g.rebate_claimable(dict(v, **{f'W{e}': 0}), e, key, h_ok),
             'pay0': g.rebate_claimable(dict(v, **{f'P{e}': 3}), e, key, h_ok),
             'other_key': g.rebate_claimable(v, e, bytes([3]) * 33, h_ok)}
    big = g.service_rebate_pay(2 ** 62, 10, 40)                      # the overflow branch (pp > max / wt)
    ok = (cases['ok'][0] and cases['ok'][2] == 500 and not cases['not_ended'][0] and not cases['window_closed'][0]
          and cases['last_in_window'][0] and not cases['claimed'][0] and not cases['no_weight'][0] and not cases['W0'][0]
          and not cases['pay0'][0] and not cases['other_key'][0] and big == (2 ** 62) // 100000 * 25000 + (2 ** 62) % 100000 * 25000 // 100000
          and g.go_render(b'ab\xff') == 'ab\ufffd')
    return ok, {k2: (x[0], x[2]) for k2, x in cases.items()}


def cl4(root):
    cy = mod(root, 'cycle')
    gen = cy.gtlib.code_version('gt_audit.bas')
    rnd = {'planted_wrong': True, 'verdict': {'mode': 1, 'nr': 2, 'nd': 2, 'disp': 1, 'nw': 0, 'sb': 0}, 'reclaimed': 0}
    rec = {'network': 'sim', 'results': {'audits': [rnd]}, 'code_versions': {'audit': dict(gen)}}
    other = json.loads(json.dumps(rec))
    other['code_versions']['audit']['sha12'] = '0' * 12
    old = {k: v for k, v in rec.items() if k != 'code_versions'}
    r = {'same': cy.drill_preflight_ok(rec, generation=gen), 'same_sha': cy.drill_preflight_ok(rec, generation=gen['sha12']),
         'other': cy.drill_preflight_ok(other, generation=gen), 'old_gen': cy.drill_preflight_ok(old, generation=gen),
         'old_nogen': cy.drill_preflight_ok(old), 'mainnet': cy.drill_preflight_ok(dict(rec, network='mainnet'), generation=gen)}
    bad = []
    for tok in ('audit=../../playbooks/gtlib.py', 'audit=gt_audit_commit.md', 'nokey=gt_audit.bas', 'audit'):
        try:
            cy.contract_src_overrides([tok], cy.CONTRACTS)
            bad.append(tok)
        except ValueError:
            pass
    good = cy.contract_src_overrides(['audit=r34/gt_pool_v4.bas'], cy.CONTRACTS) == {'audit': 'r34/gt_pool_v4.bas'}
    ok = r['same'] and r['same_sha'] and not r['other'] and not r['old_gen'] and r['old_nogen'] and not r['mainnet'] and not bad and good
    return ok, dict(r, accepted_bad=bad)


def cl5(root):
    t = mod(root, 'ttc')
    meas = t.estimate(3000000, 7929000, 8, 80, 1.0, 18000.0, 7863.6, hs=22000.0)
    meas['hs_source'] = 'the earn log chain-credited rate'
    meas['measured'] = {'hours': 15.0}
    quiet = t.estimate(3000000, 7929000, 8, 80, 1.0, 18000.0, 7863.6)
    t.OUT = Path(tempfile.mkdtemp(dir=TMP)) / 'ttc.json'     # verifier fix: fresh per run (a mutant's write leaked into every later root)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = t.main(['--difficulty', '3000000', '--height', '7929000', '--write'])
    ok = t.record_ok(meas) is None and t.record_ok(quiet) is not None and 'h_per_cpu_s' not in meas and rc == 4 and not t.OUT.exists()
    return ok, {'rc_quiet_write': rc, 'meas_basis': meas.get('basis'), 'quiet_basis': quiet.get('basis')}


def cl6(root):
    ra = mod(root, 'ret')
    base = {'topoheight': 100, 'retired': 1, 'contracts': [{'run': 'r', 'key': 'attest', 'scid_sha12': 'a' * 12, 'status': 'retired',
                                                            'balance_atomic': 0, 'assets_nonzero': 0, 'assets_atomic_total': 0}]}
    holds = json.loads(json.dumps(base))
    holds['contracts'][0]['balance_atomic'] = 5
    asset = json.loads(json.dumps(base))
    asset['contracts'][0]['assets_nonzero'] = 1
    pool_ok = {'topoheight': 100, 'retired': 1, 'contracts': [{'run': 'r', 'key': 'pool', 'scid_sha12': 'b' * 12, 'status': 'retired',
               'file': 'gt_pool.bas', 'balance_atomic': 95780, 'assets_nonzero': 0, 'assets_atomic_total': 0,
               'stakes_atomic': 0, 'pots_atomic': 54780, 'burned_atomic': 41000}]}
    pool_stake = json.loads(json.dumps(pool_ok))
    pool_stake['contracts'][0]['stakes_atomic'] = 1
    pool_extra = json.loads(json.dumps(pool_ok))
    pool_extra['contracts'][0]['balance_atomic'] += 1
    leak = json.loads(json.dumps(base))
    leak['note'] = 'ab' * 32
    sk = {'s_' + '1' * 16: '0', 's_' + '2' * 16: '7', 'P5': '10', 'P0_5': '99', 'burned': '3'}
    parts = ra.pool_parts(sk)
    real = REAL / 'gt_retired_mainnet.json'
    r = {'base': ra.check(base), 'holds': ra.check(holds), 'asset': ra.check(asset), 'pool_ok': ra.check(pool_ok),
         'pool_stake': ra.check(pool_stake), 'pool_extra': ra.check(pool_extra), 'leak': ra.check(leak),
         'real': ra.check(json.loads(real.read_text())) if real.exists() else ['no committed record']}
    ok = (not r['base'] and r['holds'] and r['asset'] and not r['pool_ok'] and r['pool_stake'] and r['pool_extra'] and r['leak']
          and not r['real'] and parts == {'stakes_atomic': 7, 'stakes_nonzero': 1, 'pots_atomic': 10, 'burned_atomic': 3})
    return ok, {k: len(v) for k, v in r.items()}


def cl7(root):
    pc = mod(root, 'pool')
    r = [pc.next_epoch(None, 1000, 400), pc.next_epoch(2, 1000, 400), pc.next_epoch(2, 1000, 400, 2100),
         pc.next_epoch(5, 2000, 400, 1999), pc.next_epoch(2, 1600, 400)]
    w = [pc.start_wait(1000, 2, 400), pc.start_wait(1000, 3, 400), pc.start_wait(2050, 5, 400, 2100),
         pc.start_wait(2150, 5, 400, 2100), pc.start_wait(1000, 3, 400, 1010)]
    return r == [2, 4, 5, 7, 4] and w == [None, 1202, 2100, None, 1202], {'next': r, 'wait': w}


def cl8(root):
    pc = mod(root, 'pool')
    pw = mod(root, 'walks')
    log = ('{"L":"DEBUG","M":"Successfully found DERO miniblock (going to submit)","difficulty":"2693092","height":7929426}\n'
           '{"L":"INFO","M":"TOTAL hashrate","H/s":"22226"}\n'
           '{"L":"DEBUG","M":"Successfully found DERO miniblock (going to submit)","difficulty":"9","height":"7929433"}\n')
    fe = pc.found_events(log)
    w = pw.walks([{'entry': 'ProveBlock', 'h': 10}, {'entry': 'ProveParent', 'h': 9}, {'entry': 'ProveBlockC', 'h': 20},
                  {'entry': 'ProveParentC', 'h': 19}, {'entry': 'ProveParent', 'h': 18}])
    idl = [pw.ideal([5], 1), pw.ideal([5, 6], 1), pw.ideal([5, 9], 2)]
    an = pw.analyse('x', {'epoch': 1, 'proofs': [{'entry': 'ProveBlock', 'h': 12, 'fee': 1700}, {'entry': 'ProveParent', 'h': 11, 'fee': 1700},
                                                {'entry': 'ProveParent', 'h': 10, 'fee': 1700}]}, lambda h: 1 if h == 10 else 0)
    tot_ok = True
    rec = REAL / 'gt_proof_walks_mainnet.json'
    if rec.exists():
        d = json.loads(rec.read_text())
        t = d['total']
        tot_ok = (t['proofs'] == sum(e['proofs'] for e in d['epochs']) and t['saving_event_proofs'] == t['proofs'] - t['ideal_event_proofs']
                  and all(e['proofs'] == sum(e['walks']) for e in d['epochs']))
    ok = fe == [7929426, 7929433] and w == [[10, 9], [20, 19, 18]] and idl == [2, 3, 6] and \
        an['ideal_event_proofs'] == 2 and an['saving_event_proofs'] == 1 and an['proofs_without_member_work'] == 2 and tot_ok
    return ok, {'found': fe, 'walks': w, 'ideal': idl, 'an': {k: an[k] for k in ('ideal_event_proofs', 'saving_event_proofs')}}


def cl9(root):
    cp = mod(root, 'plan')
    vers = {'gt_x.bas#aaaaaaaaaaaa': {'key': 'beacon', 'deployed_mainnet': True, 'called_mainnet': ['Publish'],
                                      'never_called_mainnet': ['SetHdr', 'SweepAsset']},
            'r34/gt_pool_v4.bas#bbbbbbbbbbbb': {'key': 'pool', 'deployed_mainnet': False, 'called_mainnet': [],
                                               'never_called_mainnet': ['Lock']},
            'gt_y.bas#cccccccccccc': {'key': 'pool', 'deployed_mainnet': True, 'called_mainnet': [], 'never_called_mainnet': ['Frob']}}
    plan = cp.build(vers, census={'gas': {'gt_x.bas#aaaaaaaaaaaa:SetHdr': [1, 112, 1]}})
    probs = cp.check(plan, vers)
    entries = sorted((s['version'][:5], s['entry']) for s in plan['steps'])
    bad = json.loads(json.dumps(plan))
    bad['steps'][0]['pre'] = 'nonsense'
    real_ok = True
    rp, rc = REAL / 'gt_call_plan_r34.json', REAL / 'gt_gas_census_mainnet.json'
    if rp.exists() and rc.exists():
        real_ok = not cp.check(json.loads(rp.read_text()), json.loads(rc.read_text()).get('versions') or {})
    sethdr = next(s for s in plan['steps'] if s['entry'] == 'SetHdr')
    # r34c integrate: a NOT-deployed version is planned entry by entry (call_plan NEW_SCENARIOS), never excluded
    # wholesale as 'not installed yet': the v4 Lock is a step of its own scenario (pool4-lock, delegated to the R4 gate)
    lock = [s for s in plan['steps'] if s['version'].startswith('r34/gt_pool_v4.bas') and s['entry'] == 'Lock']
    ok = (entries == [('gt_x.', 'SetHdr'), ('gt_x.', 'SweepAsset'), ('r34/g', 'Lock')] and any('Frob' in p for p in probs)
          and len(probs) == 1 and len(lock) == 1 and lock[0]['scenario'] == 'pool4-lock' and lock[0].get('delegate')
          and not any('not installed' in x['reason'] for x in plan['exclusions'])
          and any('unknown predicate' in p for p in cp.check(bad, vers)) and sethdr['est_fee_atomic'] == 312 and real_ok)
    return ok, {'steps': entries, 'problems': probs, 'real_ok': real_ok}


def cl10(root):
    sz = mod(root, 'sizing')
    sha = hashlib.sha256((Path(root) / 'gametheory/contracts/gt_audit.bas').read_bytes()).hexdigest()[:12]
    doc = {'versions': {'gt_audit.bas': sha, 'gt_attest.bas': 'deadbeef0000'},
           'gas': {f'gt_audit.bas#{sha}:Post': [1, 279, 1], f'gt_audit.bas#{sha}:Initialize': [1, 17534, 1],
                   'gt_audit.bas#000000000000:Post': [1, 9999, 1], 'gt_attest.bas#deadbeef0000:Claim': [1, 165, 1]}}
    g, probs = sz.census_for(doc, root, files=('gt_audit.bas', 'gt_attest.bas'))
    fpc = sz.fee_per_call(g)
    real = REAL / 'gt_gas_census_v3.json'
    real_ok = True
    if real.exists():
        d = json.loads(real.read_text())
        inits = {k.split('#')[0] for k in d['gas'] if k.endswith(':Initialize')}
        real_ok = inits == set(d['versions']) and all('#' in k for k in d['gas'])
    ok = (g == {'gt_audit.bas:Post': [1, 279], 'gt_audit.bas:Initialize': [1, 17534]} and len(probs) == 1
          and 'gt_attest.bas' in probs[0] and fpc == 279 + sz.TX_KB * sz.FEE_PER_KB and real_ok)
    return ok, {'gas': g, 'problems': probs, 'fee_per_call': fpc}


def cl11(root):
    we = mod(root, 'w13e')
    lo, hi = we.garwood(10)
    runs = [(0.0, 10 ** 6, 20000.0)]
    D, bs, tn, tf = 3000000, 18.0, 10.0, 8.0
    lam1 = 600 * we.rate_per_s(20000.0, D, bs, tn, tf)
    lamn = 600 * we.rate_per_s(20000.0, D, bs, tn, 0.0)      # R34f: credits are tested against the normal slots only
    # verifier fix: the rate itself, by hand (normal slots: 9 h / (9 D / tn); R36 GT-B147: f = min(1, h / H), the
    # difficulty-derived H already holds our h; the final slot at 9 D: h tf / (9 D))
    hand = (9 * 20000.0 / (9 * D / tn) + 20000.0 * tf / (9 * D)) / bs
    rate_ok = abs(lam1 / 600 - hand) < 1e-12 and abs(hand - 0.0040329) < 1e-6
    wins = [(i * 600.0, (i + 1) * 600.0, 7929000, 600.0, 0) for i in range(400)]
    k_exp = int(round(lamn * 400))
    k_half = k_exp // 2
    wins[0] = wins[0][:4] + (k_half,)
    r_half = we.analyse(wins, runs, lambda h: D, bs, tn, tf)
    wins2 = [w[:4] + (k_exp if i == 0 else 0,) for i, w in enumerate(wins)]
    r_ok = we.analyse(wins2, runs, lambda h: D, bs, tn, tf)
    ok = (rate_ok and abs(lo - 4.7954) < 0.01 and abs(hi - 18.390) < 0.01 and r_half['K'] == k_half and abs(r_half['expected'] - lamn * 400) < 0.05
          and abs(r_half['expected_with_final'] - lam1 * 400) < 0.05
          and r_half['p_two_sided'] < 0.05 and r_ok['p_two_sided'] > 0.3 and r_ok['ratio_ci95'][0] < 1 < r_ok['ratio_ci95'][1])
    return ok, {'garwood10': [round(lo, 3), round(hi, 3)], 'half_p': r_half['p_two_sided'], 'ok_p': r_ok['p_two_sided']}


def cl12(root):
    cp = mod(root, 'cp')
    key = bytes([2]) + bytes(range(1, 33))
    v = {'owner': key.hex(), 'epoch': 100, 'W3': 0, 's3:' + cp.gtlib.go_render(key): 1000, 'W4': 5,
         'C5': 2, 'Z5': 1, 'C6': 2, 'Z6': 2, 'sw7': 1, 'C7': 1}
    sub = 'sub_' + hashlib.sha3_256(key).hexdigest()
    r = {'owner': cp.PRED['owner_is'](v, 0, {}, key)[0], 'not_owner': cp.PRED['owner_is'](v, 0, {}, bytes(33))[0],
         'sub': cp.PRED['subscribed'](dict(v, **{sub: 5}), 0, {}, key)[0], 'unsub': cp.PRED['not_subscribed'](v, 0, {}, key)[0],
         'refund_early': cp.refund_epoch(v, 399, key), 'refund': cp.refund_epoch(v, 400, key),
         'sweep_early': cp.sweep_epoch(v, 6 * 100 + 4799), 'sweep': cp.sweep_epoch(v, 6 * 100 + 4800),
         'sweep_full': cp.sweep_epoch({kk: vv for kk, vv in v.items() if kk not in ('C5', 'Z5')}, 10 ** 6),
         'wait': cp.wait_height('claim_h+window+commitw+11*revealw+1', {'window': 200, 'commitw': 100, 'revealw': 100}, {'claim_h': 1000})}
    ok = (r['owner'] and not r['not_owner'] and r['sub'] and r['unsub'] and r['refund_early'] is None and r['refund'] == 3
          and r['sweep_early'] is None and r['sweep'] == 5 and r['sweep_full'] is None and r['wait'] == 2401)
    return ok, r


KATS = [('CL1', cl1), ('CL2', cl2), ('CL3', cl3), ('CL4', cl4), ('CL5', cl5), ('CL6', cl6), ('CL7', cl7), ('CL8', cl8),
        ('CL9', cl9), ('CL10', cl10), ('CL11', cl11), ('CL12', cl12)]

MUTANTS = [
    ('lib', "        if bp.exists() and hp.is_file() and hp.read_text().strip() == source_hash(root, BIN_SOURCES[b]):\n            continue\n        out.append",
     "        if bp.exists() and (not hp.is_file() or hp.read_text().strip() == source_hash(root, BIN_SOURCES[b])):\n            continue\n        out.append",
     'GT-B18: a binary without a hash reads fresh'),
    ('lib', "    if not isinstance(got, str) or got.encode('utf-8', 'surrogateescape') != code.encode('utf-8', 'surrogateescape'):",
     "    if not isinstance(got, str) or got.strip() != code.strip():", 'GT-B9: the code guard compares strip()-equal'),
    ('cycle', "                self.code_versions[key] = dict(gtlib.code_version(f), guard=self.code_check(key, code, f), reused=True)\n",
     "                self.code_versions[key] = dict(gtlib.code_version(f), guard='skipped', reused=True)\n", 'GT-B9: a reused SCID is not guarded'),
    ('cycle', "            self.code_versions[key] = dict(gtlib.code_version(f), guard=self.code_check(key, code, f), reused=False)\n",
     "            self.code_versions[key] = dict(gtlib.code_version(f), guard='skipped', reused=False)\n", 'GT-B9: a fresh install is not guarded'),
    ('lib', "    if h >= cend:\n        return False, f'claim window closed at {cend}', 0",
     "    if h > cend:\n        return False, f'claim window closed at {cend}', 0", 'GT-B62: the claim window end off by one'),
    ('lib', "    if f'z{k}' in v:", "    if f'z{ep}' in v:", 'GT-B62: the claimed flag is not the signer\'s'),
    ('lib', "    if pay <= 0:\n        return False", "    if pay < 0:\n        return False", 'GT-B62: a zero rebate is claimed'),
    ('lib', "        out.append('\\ufffd')\n        i += 1\n    return ''.join(out)\n\n\nU64_MAX",
     "        out.append(chr(c))\n        i += 1\n    return ''.join(out)\n\n\nU64_MAX", 'GT-B62: SIGNER() keys matched raw, not as Go renders them'),
    ('cycle', "        if not want or record_generation(record) != want:", "        if not want:", 'GT-B16: the generation is not compared'),
    ('cycle', "            if not rel.endswith('.bas') or not p.is_file() or (ROOT / 'gametheory/contracts').resolve() not in p.parents:",
     "            if not p.is_file():", 'GT-B16: --contract-src accepts any file'),
    ('ttc', "    if e.get('basis') != 'measured' or 'h_per_cpu_s' in e:", "    if False:", 'GT-B11: the quiet-box basis is written as the record'),
    ('ret', "    elif int(e.get('balance_atomic') or 0) != 0:", "    elif int(e.get('balance_atomic') or 0) < 0:", 'GT-B39: a retired contract may hold DERO'),
    ('ret', "        elif bal != int(e['pots_atomic']) + int(e['burned_atomic']):", "        elif bal < int(e['pots_atomic']):",
     'GT-B39: a retired pool may hold more than pots + burned'),
    ('ret', "    if HEX64.search(text):\n        out.append('a 64-hex id is in the record')", "    if False:\n        out.append('a 64-hex id is in the record')",
     'GT-B39: a full SCID passes the record check'),
    ('pool', "    if gap_end is not None and h < int(gap_end):\n        h = int(gap_end)", "    if False:\n        h = int(gap_end)",
     'GT-B12: the gap is ignored'),
    ('pool', "    return cur if prev is None else max(int(prev) + 2, cur)", "    return cur if prev is None else max(int(prev) + 1, cur)",
     'GT-B12: consecutive epochs (claims of e overlap e + 1)'),
    ('pool', "    if gap_end is not None and h < int(gap_end):\n        t = max(t or 0, int(gap_end))",
     "    if False:\n        t = max(t or 0, int(gap_end))", 'GT-B12: the loop does not wait out a gap inside the epoch'),
    ('walks', "        need |= set(range(m, m + lag + 1))", "        need |= set(range(m, m + lag))", 'GT-B34: the ideal walk misses the anchor block'),
    ('pool', "FOUND_RX = re.compile(r'Successfully found DERO miniblock[^\\n]*?\"height\"\\s*:\\s*\"?(\\d+)')",
     "FOUND_RX = re.compile(r'Successfully found DERO miniblock[^\\n]*?\"height\"\\s*:\\s*(\\d+)')", 'GT-B34: a quoted height is missed'),
    ('plan', "            if (ver, e) not in covered:", "            if False:", 'GT-B3: an uncovered never-called entrypoint passes'),
    ('plan', "        if s.get('pre') not in PREDICATES:", "        if False:", 'GT-B3: an unknown predicate passes'),
    ('plan', "        if not v.get('deployed_mainnet') or rel in NEW_SCENARIOS:", "        if False:", 'GT-B3: a not-installed version is planned as calls'),
    ('sizing', "        if vers.get(f) != now:", "        if False:", 'GT-B58: a stale census generation is read'),
    ('sizing', "    st = max((v[1] for k, v in gas.items() if not k.endswith(':Initialize')), default=0)",
     "    st = max((v[1] for v in gas.values()), default=0)", 'GT-B58: an install is priced as a call'),
    ('w13e', "    hi = w13._bisect(lambda m: pois_cdf(k, m) <= alpha / 2, 0.0, top)", "    hi = w13._bisect(lambda m: pois_cdf(k, m) <= alpha, 0.0, top)",
     'GT-B13: a one-sided upper bound'),
    ('w13e', "    return (9.0 * f + h * t_final / (9.0 * D)) / block_s", "    return (9.0 * f + h * t_final / D) / block_s",
     'GT-B13: the final miniblock at difficulty D, not 9 D'),
    ('w13e', "    lam = lam_n\n", "", 'R34f GT-B13: the final miniblock (paid to the integrator) tested against the wallet credits'),
    ('cp', "            if (e + 1) * L <= h and U(v, k) == 0 and U(v, f's{e}:' + _k(key)) > 0:",
     "            if U(v, k) == 0 and U(v, f's{e}:' + _k(key)) > 0:", 'GT-B3 executor: RefundSponsor before the epoch ends'),
    ('cp', "            if h >= (e + 1) * L + max(4800, 10 * L) and ('sw%d' % e) not in v and U(v, f'Z{e}') < U(v, k):",
     "            if h >= (e + 1) * L + max(4800, 10 * L) and ('sw%d' % e) not in v:", 'GT-B3 executor: Sweep of a fully claimed epoch'),
]


def run_kats(root):
    out = []
    for name, f in KATS:
        try:
            ok, det = f(root)
            out.append((name, bool(ok), det, None))
        except Exception as e:  # noqa: BLE001 — a KAT that raises is INVALID
            out.append((name, False, None, f'{type(e).__name__}: {e}'))
    return out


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
            shutil.copytree(ROOT / d, mroot / d, ignore=shutil.ignore_patterns('__pycache__'))
        for f in ('go.mod', 'go.sum'):
            if (ROOT / f).exists():
                shutil.copy(ROOT / f, mroot / f)
        shutil.copytree(ROOT / 'cmd/gt-wallet', mroot / 'cmd/gt-wallet', ignore=shutil.ignore_patterns('__pycache__'))
        (mroot / 'harness/runtime').mkdir(parents=True, exist_ok=True)
        for rec in ('gt_reward_live.json',):           # inputs a module reads from its own root
            if (REAL / rec).exists():
                shutil.copy(REAL / rec, mroot / 'harness/runtime' / rec)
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
    print(f'r34 close (playbooks) KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
