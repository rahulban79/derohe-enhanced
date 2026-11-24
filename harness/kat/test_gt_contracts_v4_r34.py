#!/usr/bin/env python3
"""test_gt_contracts_v4_r34.py — KATs for the R34e live-contract cards (harness/gametheory/gt_contracts.py): the v4
generation installed by run r34e-mainnet-v4 (gt_attest v4, gt_audit v3.4, gt_prize v3.2, gt_service v3.1) and
r34e-pool-mainnet-v4 (gt_pool v4, gt_beacon v3) shown next to the still-live v3 contracts of r34-mainnet-v3, each card
naming the .bas file its run actually installed (on-chain code == file bytes, the playbooks/gtlib.code_guard rule).

  CV1 source_for: the on-chain code of each generation maps to its own file (v3 -> gametheory/contracts/gt_<n>.bas,
      v4 -> gametheory/contracts/r34/gt_<n>_v*.bas); a byte-identical archive ties to the shallowest path (the live
      gt_pool.bas before r34/gt_pool_v3.bas); a stripped or one-byte-changed code matches no file; another contract's
      file never matches (the gt_<name>*.bas filter)
  CV2 build() over a fake node and a fake GT_HOME (runs r34-mainnet-v3 + r34e-mainnet-v4, and r34e-pool-mainnet-v4
      whose state.json has no SCID yet): two live cards per contract, labelled v3 (R34) / v4 (R34e) with distinct page
      ids, each with its run's source and code_sha12; the empty pool run adds nothing and breaks nothing; the v3.2 prize
      EV pays MIN(rbond, maxn x fee) - 1 (the cap read from the installed source), v3 pays the full cap; check() passes
      and the record holds no full SCID
  CV3 check(): a planted card whose code_sha12 is not its source file's, whose source is None, whose source is
      another contract's file, or a second card with the same page id is refused
  CV4 deposit(): the v4 Claim guard `DEROVALUE() != k * LOAD("bond") || DEROVALUE() > LOAD("maxcb")` reads
      "exactly k x <bond>, at most <maxcb>"; str_param decodes the hex-stored m1rule text
  CV5 supply_lock._rule_for: the card source wins over the generation table (which has no v4 (R34e) entry)
Planted defects (each must be caught by an assertion; a crash is INVALID, never a catch): listed in MUTANTS.
Offline: a fake RPC, a temporary GT_HOME, the repo's contract files; no node, no wallet.

  python3 -I harness/kat/test_gt_contracts_v4_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import argparse, copy, hashlib, importlib.util, json, re, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRCS = {'gc': ROOT / 'harness/gametheory/gt_contracts.py', 'sl': ROOT / 'harness/gametheory/supply_lock.py'}
CD = ROOT / 'gametheory/contracts'
sys.path.insert(0, str(ROOT / 'harness/gametheory'))


def load(key, src_text=None):
    path = SRCS[key]
    spec = importlib.util.spec_from_file_location(f'{key}_cv_kat', path)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        m.__file__ = str(path)
        exec(compile(src_text, str(path), 'exec'), m.__dict__)
    return m


def code(rel):
    return (CD / rel).read_text()


V3 = {'attest': 'gt_attest.bas', 'prize': 'gt_prize.bas'}
V4 = {'attest': 'r34/gt_attest_v4.bas', 'prize': 'r34/gt_prize_v32.bas'}
SC = {('r34-mainnet-v3', 'attest'): 'a3' * 32, ('r34-mainnet-v3', 'prize'): 'b3' * 32,
      ('r34e-mainnet-v4', 'attest'): 'c4' * 32, ('r34e-mainnet-v4', 'prize'): 'd4' * 32}


def storage(name, ver):
    if name == 'attest':
        sv = {'bond': 615, 'reward': 100, 'window': 200, 'commitw': 50, 'revealw': 50, 'maxmb': 9, 'maxspan': 1000, 'slash': 10,
              'minstake': 100000, 'maxstake': 1000000000, 'maxrc': 7, 'nc': 0, 'minted': 0, 'treasury': 0, 'burned': 0, 'frozen': 1}
        if ver == 4:
            sv.update(ver=4, minfrom=7927756, maxage=50000, maxcb=3000000,
                      m1rule='k = normal miniblocks of the key'.encode().hex())
        else:
            sv['maxch'] = 4
        return sv
    sv = {'rbond': 1000, 'fee': 1000, 'minp': 1000, 'commitw': 20, 'revealw': 20, 'maxn': 32, 'boost': 100, 'minmat': 100,
          'rd': 0, 'prize0': 50000, 'n0': 0, 'burned': 0, 'frozen': 1}
    if ver == 4:
        sv.update(ver=32, dly=1)
    return sv


def fake_home(tmp):
    runs = Path(tmp) / 'gt-sim' / 'runs'
    for run, created, names in (('r34-mainnet-v3', '2026-11-19T00:00:00', ('attest', 'prize')),
                                ('r34e-mainnet-v4', '2026-11-21T00:00:00', ('attest', 'prize')),
                                ('r34e-pool-mainnet-v4', '2026-11-21T01:00:00', ())):
        d = runs / run
        d.mkdir(parents=True)
        (d / 'state.json').write_text(json.dumps({'network': 'mainnet', 'run_id': run, 'created': created,
                                                   'scids': {n: SC[(run, n)] for n in names}}))
    return str(Path(tmp) / 'gt-sim')


def fake_rpc(codes):
    by = {sc: (run, n) for (run, n), sc in SC.items()}

    def rpc(url, method, params=None):
        if method == 'DERO.GetInfo':
            return {'height': 7933700, 'topoheight': 7933700}
        if method == 'DERO.GetSC':
            run, n = by[params['scid']]
            ver = 4 if run.startswith('r34e') else 3
            return {'stringkeys': {k: v for k, v in storage(n, ver).items()}, 'balance': 1000, 'code': codes[(run, n)]}
        if method == 'DERO.GetTransaction':
            return {'txs': [{'block_height': 7932484}]}
        if method == 'DERO.GetBlock':
            return {'block_header': {'timestamp': 1795000000000, 'miners': []}}
        raise RuntimeError(f'unexpected {method}')
    return rpc


def run_build(m, codes):
    with tempfile.TemporaryDirectory() as tmp:
        home = fake_home(tmp)
        old = m.gx.rpc
        m.gx.rpc = fake_rpc(codes)
        try:
            return m.build(argparse.Namespace(rpc='fake', gt_home=home), None)
        finally:
            m.gx.rpc = old


def kats(M):
    gc, sl = M['gc'], M['sl']
    out = []
    # CV1
    cases = [(('attest', code(V3['attest'])), 'gametheory/contracts/gt_attest.bas'),
             (('attest', code(V4['attest'])), 'gametheory/contracts/r34/gt_attest_v4.bas'),
             (('audit', code('r34/gt_audit_v34.bas')), 'gametheory/contracts/r34/gt_audit_v34.bas'),
             (('prize', code(V4['prize'])), 'gametheory/contracts/r34/gt_prize_v32.bas'),
             (('service', code('r34/gt_service_v31.bas')), 'gametheory/contracts/r34/gt_service_v31.bas'),
             (('pool', code('r34/gt_pool_v4.bas')), 'gametheory/contracts/r34/gt_pool_v4.bas'),
             (('beacon', code('r34/gt_beacon_v3.bas')), 'gametheory/contracts/r34/gt_beacon_v3.bas'),
             (('pool', code('r34/gt_pool_v3.bas')), 'gametheory/contracts/gt_pool.bas'),           # archive tie
             (('pool', code('r33/gt_pool.bas')), 'gametheory/contracts/r33/gt_pool.bas'),
             (('attest', code(V4['attest']).strip()), None),                                       # stripped
             (('attest', code(V4['attest']).replace('615', '616', 1) if '615' in code(V4['attest']) else code(V4['attest']) + ' '), None),
             (('attest', code('gt_audit.bas')), None),                                              # another contract
             (('attest', ''), None)]
    got = [gc.source_for(*a)[0] for a, _ in cases]
    sha_ok = gc.source_for('attest', code(V4['attest']))[1] == hashlib.sha256((CD / V4['attest']).read_bytes()).hexdigest()[:12]
    out.append(('CV1', got == [w for _, w in cases] and sha_ok, [(w, g) for (_, w), g in zip(cases, got) if w != g]))
    # CV2
    codes = {(r, n): code((V4 if r.startswith('r34e') else V3)[n]) for (r, n) in SC}
    rec = run_build(gc, codes)
    cs = rec['contracts']
    ids = [(c['contract'], c['generation'].split(' ')[0]) for c in cs]
    want = {('attest', 'v3'): ('v3 (R34)', 'gametheory/contracts/gt_attest.bas', 'r34-mainnet-v3'),
            ('prize', 'v3'): ('v3 (R34)', 'gametheory/contracts/gt_prize.bas', 'r34-mainnet-v3'),
            ('attest', 'v4'): ('v4 (R34e)', 'gametheory/contracts/r34/gt_attest_v4.bas', 'r34e-mainnet-v4'),
            ('prize', 'v4'): ('v4 (R34e)', 'gametheory/contracts/r34/gt_prize_v32.bas', 'r34e-mainnet-v4')}
    have = {(c['contract'], c['generation'].split(' ')[0]): (c['generation'], c['source'], c['run']) for c in cs}
    shas = all(c['code_sha12'] == hashlib.sha256((ROOT / c['source']).read_bytes()).hexdigest()[:12] for c in cs)
    paid = {c['generation'].split(' ')[0]: [x['paid'] for x in c['sponsor_prize_ev']] for c in cs if c['contract'] == 'prize'}
    live = all(c['status'] == 'live' for c in cs)
    blob = json.dumps(rec)
    nofull = not re.search(r'[0-9a-f]{64}', blob)
    claim4 = [j['send_rule'] for c in cs if c['contract'] == 'attest' and c['generation'].startswith('v4') for j in c['join'] if j['entrypoint'] == 'Claim']
    ok2 = (len(cs) == 4 and len(set(ids)) == 4 and have == want and shas and live and nofull
           and paid.get('v3') and set(paid['v3']) == {1000} and paid.get('v4') and set(paid['v4']) == {999}
           and claim4 == ['exactly k × 615, at most 3000000'] and gc.check(rec) == [])
    out.append(('CV2', ok2, (have, paid, claim4, gc.check(rec), nofull)))
    # CV3
    def planted(f):
        r = copy.deepcopy(rec)
        f(r)
        return gc.check(r)
    bad_sha = planted(lambda r: r['contracts'][0].update(code_sha12='0' * 12))
    bad_none = planted(lambda r: r['contracts'][0].update(source=None))
    bad_other = planted(lambda r: r['contracts'][0].update(source='gametheory/contracts/gt_audit.bas',
                                                           code_sha12=hashlib.sha256((CD / 'gt_audit.bas').read_bytes()).hexdigest()[:12]))
    dup = planted(lambda r: r['contracts'].append(copy.deepcopy(r['contracts'][0])))
    ok3 = (any('sha12 differs' in b for b in bad_sha) and any('no repo source' in b for b in bad_none)
           and any("another contract's file" in b for b in bad_other) and any('same id' in b for b in dup))
    out.append(('CV3', ok3, (bad_sha, bad_none, bad_other, dup)))
    # CV4
    fs = gc.funcs(code(V4['attest']))
    rule, val = gc.deposit(fs['Claim'], {'bond': 615, 'maxcb': 3000000})
    rule3, _ = gc.deposit(gc.funcs(code(V3['attest']))['Claim'], {'bond': 615})
    txt = gc.str_param('k = normal miniblocks'.encode().hex())
    keep = gc.str_param('zz-not-hex-value-long')
    ok4 = (rule == 'exactly k × 615, at most 3000000' and val is None and rule3 == 'exactly k × 615'
           and txt == 'k = normal miniblocks' and keep == 'zz-not-hex-value')
    out.append(('CV4', ok4, (rule, rule3, txt, keep)))
    # CV5
    r_src = sl._rule_for('pool', 'v4 (R34e)', 4, ROOT, 'gametheory/contracts/r34/gt_pool_v4.bas')[1]
    r_none = sl._rule_for('attest', 'v4 (R34e)', 4, ROOT)[1]
    r_v3 = sl._rule_for('attest', 'v3 (R34)', None, ROOT, None)[1]
    ok5 = r_src == 'gametheory/contracts/r34/gt_pool_v4.bas' and r_none is None and r_v3 == 'gametheory/contracts/gt_attest.bas'
    out.append(('CV5', ok5, (r_src, r_none, r_v3)))
    return out


MUTANTS = [
    ('gc', "if f.is_file() and b and f.read_bytes() == b)", "if f.is_file() and b and f.read_bytes().strip() == b.strip())",
     'the source match strips whitespace (not the code_guard rule)'),
    ('gc', "return ((f'gametheory/contracts/{hits[0][1]}', sha12(b))", "return ((f'gametheory/contracts/{hits[-1][1]}', sha12(b))",
     'a byte-identical archive wins over the live top-level file'),
    ('gc', "Path(cdir).rglob(f'gt_{name}*.bas')", "Path(cdir).rglob('gt_*.bas')", "another contract's file can be a card's source"),
    ('gc', "'r34e-mainnet-v4', 'r34e-pool-mainnet-v4')", "'r34e-pool-mainnet-v4')", 'the v4 run is not in the live set'),
    ('gc', "            src = (ROOT / srel).read_text()\n", "            src = (CDIR / MECH[n]).read_text()\n",
     'every live card reads the top-level (v3) source'),
    ('gc', "cap_less=paid_cap_less(src))", "cap_less=0)", 'the v3.2 prize EV ignores the -1 of its payout cap'),
    ('gc', "            elif sha12(f.read_bytes()) != c['code_sha12']:", "            elif False:",
     'check() accepts a source whose bytes are not the installed code'),
    ('gc', "        if sid in seen:", "        if False:", 'check() accepts two cards with one page id'),
    ('gc', "src.endswith('.bas') else None", "src.endswith('.bas') else CDIR / MECH[c['contract']]",
     'check() lets a card without a source fall back to the top-level file'),
    ('gc', "        expr, _, extra = expr.partition(' || ')\n", "        extra = ''\n", 'the v4 Claim deposit keeps the OR-ed cap as text'),
    ('gc', "    return t[:160] if t and t.isprintable() else v[:16]", "    return v[:16]", 'a hex-stored text parameter is shown as hex'),
    ('sl', "    rel = src if isinstance(src, str) and src.startswith('gametheory/contracts/') else _gen_src(name, gen, ver)",
     "    rel = _gen_src(name, gen, ver)", 'supply_lock ignores the card source (v4 has no rule)'),
]


def main():
    base = {k: load(k) for k in SRCS}
    res = kats(base)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    texts = {k: p.read_text() for k, p in SRCS.items()}
    caught = 0
    for key, a, b, why in MUTANTS:
        if texts[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            M = dict(base)
            M[key] = load(key, texts[key].replace(a, b))
            r = kats(M)
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a crash is INVALID, not CAUGHT (R22 lesson)
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good_ = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34e gt-contracts v4 KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good_ else 1


if __name__ == '__main__':
    sys.exit(main())
