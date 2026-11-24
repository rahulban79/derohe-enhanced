#!/usr/bin/env python3
"""test_gt_r34.py — r34 integration KATs of the game-theory models and guards that the R34 workstreams changed
(artifacts/dero-game-theory-rft.md §7 GT-B4, R34 W34-3 P1, INF-P13). Planted mutations follow.

  GB4  GT-B4 juror bribery, the Python twin of dvm/r34_wb_test.go TestR34AttestJurorBriberyPE: econsim m1_bribe_cost
       picks the MINIMUM-stake strict majority. Stakes 300000/200000/100000, pool 200000, slash 10: the largest-first
       set {300000, 200000} costs 216,666.67 (DVM 216,666), the minimal set {300000, 100000} 173,333.33 (DVM 173,333),
       each within the DVM's integer floor; the slash is ceil(w * slash / 100) (an odd-stake vector pins the ceil)
  GW3  R34 W34-3 P1: the prize withholding bound is one bond (paid > rbond), not rbond * (n - 1); v3 caps the payout
       paid = MIN(prize, rbond, maxn * fee), so the DVM-test prize 17,000 is paid 10,000 and withholding cannot gain;
       sizing check (f) is rb >= S
  GBK  INF-P13 key-level ban: a banned dero1 address is refused in its deto1 form, in upper case and by a ban entry
       that holds its key hex; an unrelated address stays allowed (the addresses are the public DVM tag vector
       dvm/testdata/r33_tagvec.json; the ban file is a temporary forged one)
  GM5  gt_pool v3 mirrors in econsim (pool workstream needs 4): spread(s, net) conserves net over M epochs with the
       remainder in the first; Rollover starts at e + 6, or the next epoch once e + 6 is running; the prover fee is paid
       only to a member and within pcap % of the epoch inflow; M and pcap equal the contract's Initialize values
  GHC  DVM-I4 compute headroom: gas_census flags an entrypoint whose measured max compute is above 80 % of the 10M
       per-call limit (8,000,001 alarms, 8,000,000 does not), per network
Nothing is fetched or sent; no process is started.
  python3 -I harness/kat/test_gt_r34.py      # KATs, then the mutations; exit 0 · 3 KAT failed · 4 mutation missed
"""
import contextlib, hashlib, importlib.util, io, json, math, os, shutil, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'econ': 'harness/gametheory/econsim.py', 'size': 'harness/gametheory/sizing.py',
         'ban': 'harness/gametheory/banguard.py', 'census': 'harness/gametheory/gas_census.py'}
COPY_DIRS = ['harness/gametheory', 'playbooks', 'harness/kit']
TAGVEC = ROOT / 'dvm/testdata/r33_tagvec.json'          # read from the real tree (the mutant copies hold Python only)


def _mod(root, key):
    for m in ('gtlib', 'banguard', 'cycle_audit', 'sizing', 'econsim'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'gtr34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _bribe_formula(ws, total, pool, slash):
    """the DVM's cost of a bribed set (integer slash ceil, real-valued coherent share), restated independently."""
    return sum((w * slash + 99) // 100 + pool * w / total for w in ws)


def kat_gb4(over):
    E = _mod(over.get('root') or ROOT, 'econ')
    p = dict(E.M1_DEFAULTS)
    r = E.m1_bribe_cost(p, [300000, 200000, 100000], 200000)
    dvm_largest, dvm_min = 216666, 173333                                   # TestR34AttestJurorBriberyPE (integer DVM)
    odd = [300001, 200000, 100001]
    r_odd = E.m1_bribe_cost(dict(p, slash=10), odd, 200000)
    want_odd = round(_bribe_formula([300001, 100001], sum(odd), 200000, 10), 2)
    ok = (r['bribed_stakes'] == [300000, 100000] and r['bribe_cost_if_paid'] == 173333.33
          and abs(r['bribe_cost_if_paid'] - dvm_min) < 1 and r['largest_first_upper_bound'] == 216666.67
          and abs(r['largest_first_upper_bound'] - dvm_largest) < 1 and r['bribe_cost_p_epsilon_success'] == 0
          and r_odd['bribed_stakes'] == [300001, 100001] and r_odd['bribe_cost_if_paid'] == want_odd
          and p['slash'] == 10)
    return ok, r, r_odd['bribe_cost_if_paid'], want_odd


def kat_gw3(over):
    root = over.get('root') or ROOT
    E = _mod(root, 'econ')
    z = dict(E.M3_DEFAULTS)
    v3 = E.m3_withholding(z, 17000, 3, 3075)
    v2 = E.m3_withholding(z, 17000, 3, 3075, capped=False)
    v2_small = E.m3_withholding(z, 9000, 3, 3075, capped=False)
    many = E.m3_withholding(z, 15000, 10, 3075, capped=False)              # n does not raise the bound
    S = _mod(root, 'size')
    base = {'principal': 20000, 'rbond': 1000, 'sponsor': 1000, 'rounds': 5, 'boost': 100, 'bond': 615, 'k': 10,
            'bounty': 6000, 'abond': 600, 'audits': 2}
    big = {f'm{i}': 10 ** 7 for i in range(1, 6)}
    f_eq = S.viability_n(base, 3, 300, 11000, big)['checks']['f_withhold_deterred']
    f_two = S.viability_n(dict(base, sponsor=2000), 3, 300, 11000, big)['checks']['f_withhold_deterred']   # old rule: 2000 <= 1000*2
    ok = (v3['paid'] == 10000 and v3['revealer_safe'] and v3['max_safe_prize'] == 10000 and not v2['revealer_safe']
          and v2_small['revealer_safe'] and not many['revealer_safe'] and z.get('fee') == 1000 and f_eq and not f_two)
    return ok, v3, v2['revealer_safe'], many['revealer_safe'], f_eq, f_two


def kat_gbk(over):
    B = _mod(over.get('root') or ROOT, 'ban')
    vec = sorted(json.loads(TAGVEC.read_text()))
    a, other = vec[0], vec[1]                                                  # deto1 test-vector addresses
    key = B.address_key(a)
    dero = B.plain_mainnet(key)
    with tempfile.TemporaryDirectory() as d:
        f1, f2 = Path(d) / 'ban_addr.json', Path(d) / 'ban_key.json'
        f1.write_text(json.dumps({'banned_sha256': [hashlib.sha256(dero.encode()).hexdigest()]}))
        f2.write_text(json.dumps({'banned_sha256': [hashlib.sha256(key.hex().encode()).hexdigest()]}))
        h1, h2 = B.load_hashes(f1), B.load_hashes(f2)
        res = {'deto_form': B.is_banned(a, h1), 'dero_form': B.is_banned(dero, h1), 'upper': B.is_banned(a.upper(), h1),
               'key_entry': B.is_banned(a, h2), 'other': B.is_banned(other, h1) or B.is_banned(other, h2),
               'scan_upper': B.scan_text(f'x {dero.upper()} y', h1) == [1], 'garbage': B.is_banned('dero1notanaddress', h1)}
    ok = (res['deto_form'] and res['dero_form'] and res['upper'] and res['key_entry'] and not res['other']
          and res['scan_upper'] and not res['garbage'] and dero.startswith('dero1'))
    return ok, res


def kat_gm5(over):
    import re
    E = _mod(over.get('root') or ROOT, 'econ')
    bas = (ROOT / 'gametheory/contracts/gt_pool.bas').read_text()
    init = bas.split('Function Initialize()', 1)[1].split('End Function', 1)[0]
    stored = {k: int(v) for k, v in re.findall(r'STORE\("(\w+)",\s*(\d+)\)', init)}
    sp = E.m5_spread(10, 1003)
    sp_even = E.m5_spread(0, 800)
    ok = (stored.get('M') == E.M5_V3['M'] and stored.get('pcap') == E.M5_V3['pcap']
          and sum(sp.values()) == 1003 and sorted(sp) == list(range(10, 18)) and sp[10] == 125 + 3 and sp[17] == 125
          and set(sp_even.values()) == {100} and E.m5_spread(5, 3) == {5: 3}
          and E.m5_rollover_start(3, 2000) == 9 and E.m5_rollover_start(3, 3599) == 9 and E.m5_rollover_start(3, 3600) == 10
          and E.m5_prover_fee_ok(0, 2000, 4000) and not E.m5_prover_fee_ok(1, 2000, 4000)
          and not E.m5_prover_fee_ok(0, 2000, 4000, member=False) and not E.m5_prover_fee_ok(0, 2000, 4000, pot=1999))
    return ok, sp, stored.get('M'), stored.get('pcap')


def kat_ghc(over):
    C = _mod(over.get('root') or ROOT, 'census')
    def rec(net, gcs):
        return (f'r_{net}_{len(gcs)}.json', {'network': net, 'calls': [{'sc': 'pool', 'entry': e, 'gas_est': {'gascompute': g, 'gasstorage': 100}}
                                                                    for e, g in gcs]})
    c = C.census([rec('mainnet', [('ProveParent', 8000001), ('ProveParent', 5000000), ('Claim', 8000000)]),
                  rec('sim', [('ProveBlock', 9999999)])])
    ok = (c['mainnet']['compute_headroom_alarm'] == ['pool:ProveParent'] and c['sim']['compute_headroom_alarm'] == ['pool:ProveBlock']
          and C.COMPUTE_LIMIT == 10000000)
    return ok, c['mainnet']['compute_headroom_alarm'], c['sim']['compute_headroom_alarm']


KATS = [('GB4', kat_gb4), ('GW3', kat_gw3), ('GBK', kat_gbk), ('GM5', kat_gm5), ('GHC', kat_ghc)]
OWNERS = {'r34 GT-B4': ['GB4'], 'r34 P1': ['GW3'], 'r34 INF-P13': ['GBK'], 'r34 M5v3': ['GM5'], 'r34 DVM-I4': ['GHC']}
MUTATIONS = [
    ('econ', "        if best is None or key < best[0]:", "        if best is None or key > best[0]:",
     'r34 GT-B4: the largest strict majority is priced instead of the cheapest'),
    ('econ', "        return sum(math.ceil(w * p['slash'] / 100) + pool * w / total for w in ws)",
     "        return sum(w * p['slash'] / 100 + pool * w / total for w in ws)", 'r34 GT-B4: the slash ceil is dropped'),
    ('econ', "        if 2 * sum(ws) <= total:", "        if 2 * sum(ws) < total:", 'r34 GT-B4: a tie (half the stake) counts as a majority'),
    ('econ', "    rev = p['rbond']\n", "    rev = p['rbond'] * max(n_revealed - 1, 1)\n", 'r34 P1: the withholding bound is rbond * (n - 1) again'),
    ('econ', "    paid = min(prize, rev, p['maxn'] * p.get('fee', M3_DEFAULTS['fee'])) if capped else prize",
     "    paid = prize", 'r34 P1: the v3 payout cap is not modelled'),
    ('size', "        'f_withhold_deterred': rb >= S,", "        'f_withhold_deterred': rb * max(n - 1, 1) >= S,",
     'r34 P1: sizing (f) uses the rbond * (n - 1) bound'),
    ('ban', "    return out | {hashlib.sha256(plain_mainnet(k).encode()).hexdigest(), hashlib.sha256(k.hex().encode()).hexdigest()}",
     "    return out", 'r34 INF-P13: the ban is by address string only'),
    ('econ', "        a = part + (net % M if i == 0 else 0)", "        a = part + (net % M if i == M - 1 else 0)",
     'r34 M5v3: the spread remainder lands in the last epoch, not the first'),
    ('econ', "M5_V3 = {'M': 8, 'pcap': 50, 'rollover_offset': 6}", "M5_V3 = {'M': 8, 'pcap': 50, 'rollover_offset': 5}",
     'r34 M5v3: Rollover starts at e + 5'),
    ('econ', "    return height // epochlen + 1 if height >= s * epochlen else s", "    return s",
     'r34 M5v3: a late Rollover still spreads into epochs that already ran'),
    ('econ', "    return bool(member) and (pot is None or pot >= pay) and fp_paid + pay <= inflow * pcap // 100",
     "    return (pot is None or pot >= pay) and fp_paid + pay <= inflow * pcap // 100", 'r34 M5v3: a non-member prover is paid'),
    ('census', "    return sorted(k for k, r in rows.items() if r['gascompute'] and r['gascompute']['max'] > limit * frac)",
     "    return sorted(k for k, r in rows.items() if r['gascompute'] and r['gascompute']['median'] > limit * frac)",
     'r34 DVM-I4: the alarm reads the median, not the max'),
    ('census', "HEADROOM_FRAC = 0.8 ", "HEADROOM_FRAC = 0.9 ", 'r34 DVM-I4: the alarm fires only above 90 %'),
    ('ban', "[0-9a-z]{50,}\\b', re.I)", "[0-9a-z]{50,}\\b')", 'r34 INF-P13: an upper-case address in a scanned text is not found'),
]


def katmut():
    spec = importlib.util.spec_from_file_location('katmut_gtr34', ROOT / 'harness/kit/katmut.py')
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
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:500]}")
    if not all(ok for _, ok, _, _ in res):
        print(f'\nr34 gt KATs: {sum(o for _, o, _, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    K = katmut()
    missed = coupled = 0
    for key, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[key]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='gtr34-mut-') as d:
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
    print('\n' + K.summary('r34 gt KATs', len(KATS), len(MUTATIONS), missed, coupled))
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
