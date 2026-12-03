#!/usr/bin/env python3
"""test_gt_supply_lock_r34.py — r34 WS4 (D-GT-48, GT-B76/77): the locked / burned-held / temporary ledger, the boost
transfer audit and the status summary, with planted defects that each assertion must catch (a crash is a FAILURE).
  S1 supply_lock --from-records over THIS tree reproduces the measured identities at height 7,928,401: 16 contracts;
     the v3 pool balance 189,050 = burned 41,000 + pots 148,050 + stakes 0, provenance 205,000 = 205,000; burned-held
     137,000 = 41,000 (v3 pool) + 41,000 (v2 pool) + 30,000 (v3 audit) + 25,000 (v3 prize), 8.1e-8 of CalcSupply;
     K3 over 30,750 x econsim.BLOCKS_PER_DAY; locked 0; the attest's 7,380 is temporary and external; check PASS;
     lock_leverage rows present; outside member share 0 = econsim.OUTSIDE_MEMBER_SHARE. R34e (records at 7,933,701, the
     v4 generation and the v4 pool live): 22 contracts, burned-held 207,408 = the above + 15,008 (v4 audit) + 25,000
     (v4 prize) + 400 (v4 pool), 1.23e-7 of CalcSupply; 7 live pool members (v3 5 + v4 2), all ours. R34e step 2 (records
     at 7,934,937, the live pool is v4): burned-held 248,008 (v4 pool 41,000), 1.47e-7; the v4 pool's balance 184,734 =
     burned 41,000 + pots 143,734 + stakes 0, stk 0 = sum s, lkb 0 (card counters on the status branch); 10 members.
     R34e call plan (records at the regen after 14:45): the v4 audit holds 22,436 burned (+ round a4: bonds 1,800 + efees
     5,628), burned-held 255,436, 1.51e-7. R34 close (records at 7,939,444, after the GT-B12 epochs, the GT-B69 sponsor
     run and the GT-B16 drill): burned-held 336,814 = v2 pool 41,000 + v3 pool 61,000 + v3 audit 60,000 + v3 prize 25,000
     + v4 audit 23,814 + v4 prize 25,000 + v4 pool 101,000, 2.0e-7; the v4 pool's balance 416,178 = burned 101,000 + pots
     315,178 + stakes 0, provenance 505,000; the v3 pool's classes 285,900; every identity ok, check PASS. R34 D-GT-75
     (records at 7,941,931, after the eager-anchor epochs 19,851 / 19,853 and the two-node audit rounds 6 / 7): burned-held
     398,238 = v2 pool 41,000 + v3 pool 61,000 + v3 audit 60,000 + v3 prize 25,000 + v4 audit 25,238 + v4 prize 25,000
     + v4 pool 161,000, 2.36e-7; the v4 pool's balance 665,799 = burned 161,000 + pots 504,799 + stakes 0, provenance
     805,000; every identity ok, check PASS. R34 close (records at 7,942,807, after epoch 19,855's 25 proofs): burned-held
     418,238 (v4 pool 181,000, the rest unchanged), 2.48e-7; the v4 pool's balance 735,461 = burned 181,000 + pots 554,461
     + stakes 0, provenance 905,000; every identity ok, check PASS. R36 GT-B146 (records at 7,964,540, the operator O9 lock
     of 17,146 on T=2000 held from 7,963,343): burned-held 438,238 (v4 pool 201,000), 2.6e-7; locked 17,146 (ours 17,146,
     external 0); the v4 pool's balance 846,807 = burned 201,000 + pots 628,661 + stakes 17,146, stk 17,146 = sum s,
     lkb 34,292,000 = 17,146 x 2,000, provenance 1,005,000; every identity ok, check PASS
     R36 GT-B162 (records at 7,964,947, after the gt_audit v3.5 install, run r36-mainnet-v35): 23 contracts (the v3.5
     audit, generation 'v3.5 (R36)', holds no burned counter yet), burned-held 438,238 unchanged
     R36 GT-B146 Unlock (records at 7,965,436, run r36-unlock-mainnet-v4 at 7,965,408): locked 0 (ours 0); the v4 pool's
     balance 829,661 = burned 201,000 + pots 628,661 + stakes 0, stk 0, lkb 34,292,000 kept (cumulative, >= 0)
  S2 burn_rule: every v3/v2 source with a counter is unspendable (the R33 pool has no SweepAsset at all); a SweepAsset
     that does not refuse DERO, a send of LOAD("burned") and a decreasing counter are each refused
  S3 live mode on a fake node (a v4 pool: our 300,000 + an outsider's 100,000 locked, ul / stk / lkb; an attest with a
     burned counter): classes, sides, lock-DERO-blocks, K2, circulating and check PASS (ours-only membership); then the
     planted defects, each caught by its own message: a pot counted as burn, a stake counted as burn, a pool identity off
     by 1 atomic (in the record and from the node), total_supply_basis != formula, total_supply != CalcSupply, an APR
     string and a '% a year' string, a full SCID, another blocks/day in K3, the circulating label dropped, a stale
     OUTSIDE_MEMBER_SHARE when an outsider registers
  S4 export_scids: a path inside the repository is refused; outside, one SCID per line (0600) under a header naming the
     sha256 prefix = scid_digest = sha256 of the sorted newline-joined list (gt_cycle.turnstile_record)
  S5 gt_status: the supply_lock summary attaches with no RPC and --check accepts it; a summary without the label and a
     live pool whose burned differs at the same height are refused
  S6 pool_audit: a 2-member epoch with one 2x-boosted member moves exactly 2x/(1+x) - x <= 0.1716 and passes; a 3x
     weight at x = 1/(sqrt 3 + 1) moves 0.268 (refused as a transfer AND as a weight > 2x); a claim 20 % over its
     unboosted counterfactual breaks the 12.35 % member bound; v4: clean keys pass, stk off by 1, lkb wrong, ul < since +
     2,000, and an Unlock event before ul are each refused (lkb is cumulative in the landed v4); --records over the committed epochs: all within
  S7 main --live through a real loopback HTTP fake node (ephemeral port): the record goes to the record outbox, never
     into the tree, the SCID file is written outside, --check on the outbox record PASSes
  python3 -I harness/kat/test_gt_supply_lock_r34.py     # KATs, then the mutations; exit 0 · 3 KAT failed · 4 mutation missed
"""
import contextlib, copy, http.server, importlib.util, io, json, math, os, shutil, stat, sys, tempfile, threading, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'sl': 'harness/gametheory/supply_lock.py', 'pa': 'harness/gametheory/pool_audit.py', 'st': 'harness/gametheory/gt_status.py',
         'econ': 'harness/gametheory/econsim.py'}
COPY_DIRS = ['harness/gametheory', 'gametheory/contracts']
COPY_FILES = ['harness/intel/disclosure_track.py', 'harness/kit/recordfence.py', 'cmd/derod/rpc/r25_rpcrobust.go', 'config/config.go',
              'blockchain/supply.go', 'blockchain/transaction_execute.go', 'gametheory/mechanisms.json',
              'harness/runtime/gt_external_mainnet.json', 'harness/runtime/gt_contracts_mainnet.json', 'harness/runtime/gt_status_mainnet.json']
COPY_GLOBS = ['harness/runtime/gt_pool_mainnet_2*.json', 'harness/runtime/gt_pool_reaudit_mainnet_*.json']
MODS = ('supply_lock', 'econsim', 'disclosure_track', 'gt_external', 'pool_audit', 'gt_status', 'recordfence', 'banguard', 'gt_pool_cycle')
H = 7935000
A_SC, P_SC = 'a1' * 32, 'b2' * 32            # fake SCIDs (only in memory / a temp dir)
EXT_TAG = '00ff00ff00ff00ff'


def rootof(over):
    return Path(over.get('root') or ROOT)


def load(over, key):
    root = rootof(over)
    for m in MODS:
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not p.endswith(('harness/gametheory', 'harness/intel', 'harness/kit', 'playbooks'))]
    sys.path.insert(0, str(root / 'harness/gametheory'))
    spec = importlib.util.spec_from_file_location(f'r34sl_{key}_{uuid.uuid4().hex[:6]}', root / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def our_tags(over):
    """{wallet: 16-hex tag} of this fake world. R34g-P3-F4: the committed records hold 8-hex labels; the fake tag is the
    label padded to 16 hex digits, and the fake private run state (gt_home) holds it, so supply_lock resolves the
    label to it (pool_ids.resolve) as it resolves the real tag on the operator machine"""
    t = {}
    for f in sorted((rootof(over) / 'harness/runtime').glob('gt_pool_mainnet_2*.json')):
        t.update(json.loads(f.read_text()).get('tags') or {})
    return {w: (str(v) + '0' * 16)[:16] for w, v in t.items()}


def calc_of(over):
    sys.path.insert(0, str(rootof(over) / 'harness/intel'))
    sys.modules.pop('disclosure_track', None)
    import disclosure_track
    return disclosure_track.supply_formula(rootof(over))[0]


# ───────────── the fake node ─────────────
def v4_pool(tags, external=False, off=0):
    m1, m2 = tags['m1'], tags['m2']
    sv = {'owner': 'x', 'epochlen': 400, 'lockh': 2000, 'ver': 4, 'beta': 20, 'S': 100000, 'cap': 30,
          f'tag_{m1}': 'k1', f'tag_{m2}': 'k2', f's_{m1}': 300000, f'since_{m1}': 7930000, f'ul_{m1}': 7950000,
          f's_{m2}': 0, f'since_{m2}': 0, 'P19837': 40000, 'P19838': 24000, 'burned': 16000 + off,
          'inF': 2000, 'inS': 78000, 'outP': 0, 'outC': 0}
    stk = 300000
    lkb = 300000 * 20000
    if external:
        sv.update({f'tag_{EXT_TAG}': 'kx', f's_{EXT_TAG}': 100000, f'since_{EXT_TAG}': 7931000, f'ul_{EXT_TAG}': 7933000})
        stk += 100000
        lkb += 100000 * 2000
    sv.update(stk=stk, lkb=lkb)
    return sv, 16000 + 64000 + stk


def fake_get(over, external=False, burned_off=0, supply_off=0, basis=None):
    sl = load(over, 'sl')
    calc = calc_of(over)
    tags = our_tags(over)
    pool, pbal = v4_pool(tags, external, burned_off)
    att = {'owner': 'x', 'burned': 500, 'treasury': 0, 'bond': 615}
    st = {A_SC: (att, 7880), P_SC: (pool, pbal)}

    def get(method, params=None):
        if method == 'DERO.GetInfo':
            return {'height': H, 'topoheight': H, 'total_supply': calc(H) // 100000 + supply_off,
                    'total_supply_basis': basis or sl.supply_basis_text(rootof(over))}
        if method == 'DERO.GetSC':
            sv, bal = st.get(params['scid'], ({}, 0))
            return {'stringkeys': {k: v for k, v in sv.items()}, 'balance': bal}
        raise RuntimeError(method)
    return get


def gt_home(d, over=None):
    run = Path(d) / 'gth' / 'runs' / 'r34-mainnet-v3'
    run.mkdir(parents=True)
    (run / 'state.json').write_text(json.dumps({'network': 'mainnet', 'run_id': 'r34-mainnet-v3', 'created': '2026-11-21',
                                                'scids': {'attest': A_SC, 'pool': P_SC}, 'tags': our_tags(over or {})}))
    return str(Path(d) / 'gth')


def live_rec(over, d, **kw):
    sl = load(over, 'sl')
    rec, full = sl.live('http://unused', gt_home(d, over), root=rootof(over), get=fake_get(over, **kw))
    return sl, rec, full


# ───────────── KATs ─────────────
def kat_s1(over):
    sl = load(over, 'sl')
    rec = sl.from_records(rootof(over))
    by = {(r['contract'], r['generation']): r for r in rec['contracts']}
    p3, p2, p4 = by[('pool', 'v3 (R34)')], by[('pool', 'v2 (R33)')], by[('pool', 'v4 (R34e)')]
    p5 = by[('pool', 'v5 (R36)')]                                                  # R36 GT-B141: the live pool is v5
    ids = {i['id']: (i['lhs'], i['rhs'], i['ok']) for i in p5['identities']}
    ids4 = {i['id']: (i['lhs'], i['rhs'], i['ok']) for i in p4['identities']}
    ids3 = {i['id']: (i['lhs'], i['rhs'], i['ok']) for i in p3['identities']}
    per = {k: by[k]['classes']['burned_held'] for k in by if by[k]['classes']['burned_held']}
    econsim = load(over, 'econ')
    bad = sl.check(rec, rootof(over))
    # R36 (the mainnet steps of D-GT-95 move the live v4 pool every epoch: Lock, Fund, Register burns): the RETIRED
    # generations and the formula constants stay literal pins; the LIVE v4 generation is checked by its identities and by
    # consistency with the totals, the K2 / K3 ratios and the circulating figure (a literal per epoch would only be re-pinned)
    # R36 GT-B141 (2026-11-29): v4 retired (a literal pin from now on), v5 live; the v4 audit / prize generations stay live
    # (GT-B112 plays them) and are checked by consistency with their own burned counters, like the v5 pool
    live = {('pool', 'v5 (R36)'), ('audit', 'v4 (R34e)'), ('prize', 'v4 (R34e)')}
    retired = {k: v for k, v in per.items() if k not in live}
    tot, F = rec['totals'], rec['supply']['formula_atomic']
    ok = (rec['height'] == json.loads((rootof(over) / 'harness/runtime/gt_status_mainnet.json').read_text())['height'] >= 7931750 and len(rec['contracts']) == 25 and len({(r['contract'], r['generation']) for r in rec['contracts']}) == 25 and ('audit', 'v3.5 (R36)') in {(r['contract'], r['generation']) for r in rec['contracts']}
          and retired == {('pool', 'v3 (R34)'): 61000, ('pool', 'v2 (R33)'): 41000, ('audit', 'v3 (R34)'): 60000, ('prize', 'v3 (R34)'): 25000,
                          ('pool', 'v4 (R34e)'): 241000}
          and all(per.get(k, 0) == (by[k]['storage']['burned_key'] or 0) for k in live) and per.get(('audit', 'v4 (R34e)'), 0) >= 25238
          and per.get(('prize', 'v4 (R34e)'), 0) >= 25000
          and ids4 == {'classes': (944318, 944318, True), 'v4_stk': (0, 0, True), 'v4_lkb': (74292000, 0, True)}
          and sum(per.values()) == tot['burned_held'] and tot['locked'] == rec['K2']['locked_ours'] == p5['storage']['stk'] == p5['storage']['sum_stakes'] and rec['K2']['locked_external'] == 0
          and set(ids) == {'classes', 'pool_balance', 'provenance', 'v4_stk', 'v4_lkb'} and all(v[2] for v in ids.values())
          and ids['v4_stk'][0] == tot['locked'] and ids['classes'][0] == ids['pool_balance'][0] >= p5['storage']['pots'] and ids3 == {'classes': (285900, 285900, True)}
          and p3['storage']['sum_stakes'] == 0
          and p2['classes']['temporary'] == 54780 and by[('attest', 'v3 (R34)')]['sides']['temporary']['external_upper_bound'] == 0
          and abs(rec['K3']['burned_over_formula_supply'] * F - tot['burned_held']) < 1e-3 and rec['K3']['block_reward'] == 30750
          and rec['K3']['daily_emission'] == 30750 * econsim.BLOCKS_PER_DAY and abs(rec['K2']['locked_over_formula_supply'] * F - tot['locked']) < 1e-3
          and rec['circulating']['circulating_ours_adjusted'] == F - tot['burned_held'] - tot['locked']
          and rec['pool_members'] == {'n': 10, 'external': 0, 'outside_share': 0.0, 'econsim_constant': 0.0}
          and len(rec['lock_leverage']['rows']) == 55 and all(rec['econsim_lock_gates'].values()) and not bad)
    return ok, rec['totals'], per, ids, bad[:3]


def kat_s2(over):
    sl = load(over, 'sl')
    cdir = rootof(over) / 'gametheory/contracts'
    rules = {f.relative_to(cdir).as_posix(): sl.burn_rule(f.read_text()) for f in sorted(cdir.rglob('*.bas'))}
    with_counter = {k: v['unspendable'] for k, v in rules.items() if v['counter']}
    pool_src = (cdir / 'gt_pool.bas').read_text()
    sweep = pool_src.replace('60 IF a == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900\n', '')
    sent = pool_src.replace('110 SEND_DERO_TO_ADDRESS(SIGNER(), s)', '110 SEND_DERO_TO_ADDRESS(SIGNER(), LOAD("burned"))')
    dec = pool_src.replace('100 STORE("s_" + t, 0)', '100 STORE("burned", LOAD("burned") - 1)')
    r = {'sweep': sl.burn_rule(sweep), 'sent': sl.burn_rule(sent), 'dec': sl.burn_rule(dec)}
    ok = (set(with_counter) == {'gt_attest.bas', 'gt_audit.bas', 'gt_pool.bas', 'gt_prize.bas', 'r33/gt_pool.bas',
                                'r34/gt_pool_v3.bas', 'r34/gt_pool_v4.bas', 'r34/gt_attest_v4.bas', 'r34/gt_audit_v34.bas',
                                'r34/gt_prize_v32.bas', 'r34/gt_service_v31.bas',
                                'r35/gt_pool_v5.bas',   # R35 GT-B141: the v5 design (NOT INSTALLED) keeps the burn unspendable
                                'r35/gt_audit_v35.bas',   # R35 GT-B152: the v3.5 candidate (NOT INSTALLED)
                                'r36/gt_pool_v5.bas'}     # R36 GT-B141: the v5 install candidate keeps the burn unspendable
          and all(with_counter.values()) and not rules['r33/gt_pool.bas']['sweep_entrypoint']   # GT-B48/B49: v3.2 / v3.1 counters
          and rules['r33/gt_pool.bas']['unspendable'] and sweep != pool_src and sent != pool_src and dec != pool_src
          and not r['sweep']['unspendable'] and not r['sweep']['sweep_refuses_dero'] and not r['sent']['unspendable']
          and not r['sent']['never_sent'] and not r['dec']['unspendable'] and not r['dec']['never_decreases']
          and rules['r34/gt_pool_v4.bas']['unspendable'] and rules['r34/gt_attest_v4.bas']['unspendable']   # R34c v4 (AUD-ATT4-R1-07)
          and rules['r34/gt_audit_v34.bas']['unspendable']   # R34 closure: gt_audit v3.4
          and rules['r35/gt_audit_v35.bas']['unspendable']   # R35 GT-B152: the v3.5 candidate keeps the burn rule
          and rules['r36/gt_pool_v5.bas']['unspendable']     # R36 GT-B141
          and not rules['gt_service.bas']['counter'])
    return ok, with_counter, {k: v['unspendable'] for k, v in r.items()}


def _has(bad, s):
    return any(s in x for x in bad)


def kat_s3(over):
    with tempfile.TemporaryDirectory(prefix='r34sl3-') as d:
        sl, rec, full = live_rec(over, d)
        _, rx, _ = live_rec(over, Path(d) / 'x', external=True)
        _, roff, _ = live_rec(over, Path(d) / 'o', burned_off=1)
        _, rsup, _ = live_rec(over, Path(d) / 's', supply_off=1)
        _, rbas, _ = live_rec(over, Path(d) / 'b', basis='a count of coins')
    root = rootof(over)
    chk = lambda r: sl.check(r, root)  # noqa: E731
    pool = next(r for r in rec['contracts'] if r['scid'] == P_SC[:12])
    att = next(r for r in rec['contracts'] if r['scid'] == A_SC[:12])
    px = next(r for r in rx['contracts'] if r['scid'] == P_SC[:12])
    clean = chk(rec)
    good = (not clean and pool['classes'] == {'locked': 300000, 'burned_held': 16000, 'temporary': 64000}
            and pool['sides']['locked'] == {'ours': 300000, 'external': 0}
            and pool['lock'] == {'open_locks': 1, 'lock_dero_blocks_elapsed': 300000 * 5000, 'committed_remaining_dero_blocks': 300000 * 15000}
            and {i['id'] for i in pool['identities']} == {'classes', 'pool_balance', 'provenance', 'v4_stk', 'v4_lkb'}
            and att['classes'] == {'locked': 0, 'burned_held': 500, 'temporary': 7380}
            and rec['totals'] == {'locked': 300000, 'burned_held': 16500, 'temporary': 71380}
            and rec['K2']['locked_ours'] == 300000 and rec['circulating']['circulating_ours_adjusted'] == rec['supply']['formula_atomic'] - 316500
            and rec['scid_list']['n'] == len(full) and A_SC in full and P_SC in full
            and px['sides']['locked'] == {'ours': 300000, 'external': 100000} and rx['K2']['locked_external'] == 100000)
    planted = {}

    def plant(name, fn, msg, base=rec):
        r = copy.deepcopy(base)
        fn(r)
        b = chk(r)
        planted[name] = _has(b, msg)

    def pot_as_burn(r):
        p = next(x for x in r['contracts'] if x['scid'] == P_SC[:12])
        p['classes']['burned_held'] += p['storage']['pots']
        p['classes']['temporary'] -= p['storage']['pots']
        r['totals']['burned_held'] += p['storage']['pots']
        r['totals']['temporary'] -= p['storage']['pots']

    def stake_as_burn(r):
        p = next(x for x in r['contracts'] if x['scid'] == P_SC[:12])
        p['classes']['burned_held'] += p['classes']['locked']
        r['totals']['burned_held'] += p['classes']['locked']
        r['totals']['locked'] -= p['classes']['locked']
        p['classes']['locked'] = 0

    def off1(r):
        next(x for x in r['contracts'] if x['scid'] == P_SC[:12])['storage']['pots'] += 1

    def k3(r):
        r['K3']['blocks_per_day'] = 4925.9
        r['K3']['daily_emission'] = 30750 * 4925.9
        r['K3']['burned_over_daily_emission'] = r['K3']['burned_held'] / r['K3']['daily_emission']
    plant('pot_as_burn', pot_as_burn, 'burned_held 80000 != the storage burned counter 16000')
    plant('stake_as_burn', stake_as_burn, 'locked 0 != sum of stakes 300000')
    plant('identity_off_by_1', off1, 'balance 380000 != burned 16000 + pots 64001')
    plant('apr', lambda r: r.update(note='locks earn 12% APR'), 'promised-return figure')
    plant('pct_a_year', lambda r: r['lock_supply_bound'].update(label='5 % a year on every lock'), 'promised-return figure')
    plant('full_scid', lambda r: r.update(note=P_SC), 'a full id or key')
    plant('k3_blocks_per_day', k3, 'K3 is not burned-held')
    plant('label', lambda r: r['circulating'].update(label='circulating supply'), "lacks its label")
    planted['node_off_by_1'] = _has(chk(roff), 'identity pool_balance')
    planted['basis'] = _has(chk(rbas), 'is not the formula basis')
    planted['total_supply'] = _has(chk(rsup), '!= CalcSupply/100000')
    planted['stale_outside_share'] = _has(chk(rx), 'OUTSIDE_MEMBER_SHARE 0.0 is stale')
    ok = good and all(planted.values()) and len(planted) == 12
    return ok, clean[:2], pool['classes'], planted


def kat_s4(over):
    sl = load(over, 'sl')
    import hashlib
    ids = [P_SC, A_SC, A_SC]
    refused = False
    try:
        sl.export_scids(rootof(over) / 'harness/runtime/x.txt', ids, rootof(over))
    except ValueError as e:
        refused = 'inside the repository' in str(e)
    with tempfile.TemporaryDirectory(prefix='r34sl4-') as d:
        p = sl.export_scids(Path(d) / 'sub/scids.txt', ids, rootof(over))
        lines = p.read_text().splitlines()
        mode = stat.S_IMODE(p.stat().st_mode)
    want = hashlib.sha256('\n'.join(sorted({A_SC, P_SC})).encode()).hexdigest()[:12]
    dg = sl.scid_digest(ids)
    ok = (refused and not (rootof(over) / 'harness/runtime/x.txt').exists() and lines[1:] == sorted({A_SC, P_SC})
          and want in lines[0] and dg == {'n': 2, 'scids_sha256_12': want} and mode == 0o600)
    return ok, refused, lines[:1], dg, oct(mode)


def kat_s5(over):
    st = load(over, 'st')
    sl = load(over, 'sl')
    with tempfile.TemporaryDirectory(prefix='r34sl5-') as d:
        rec_sl = sl.from_records(rootof(over))
        sp = Path(d) / 'sl.json'
        sp.write_text(json.dumps(rec_sl))
        base = json.loads((rootof(over) / 'harness/runtime/gt_status_mainnet.json').read_text())
        base.pop('supply_lock', None)
        attached = st.attach_supply_lock(base, sp)
        clean = st.check(base)
        nolabel = copy.deepcopy(base)
        nolabel['supply_lock']['label'] = 'circulating'
        drift = copy.deepcopy(base)
        drift['supply_lock']['live_pool']['burned'] += 1
        b1, b2 = st.check(nolabel), st.check(drift)
    pv4 = {(r['contract'], r['generation']): r for r in rec_sl['contracts']}[('pool', 'v5 (R36)')]   # R36: the live pool (v5 since GT-B141)
    ok = (attached and not clean and base['supply_lock']['burned_held'] == rec_sl['totals']['burned_held'] and base['supply_lock']['live_pool']['pots'] == pv4['storage']['pots']
          and _has(b1, "without its label") and _has(b2, 'supply_lock live pool'))
    return ok, clean, b1[:1], b2[:1]


def kat_s6(over):
    pa = load(over, 'pa')
    x = math.sqrt(2) - 1
    n = 10 ** 6
    a, b = round(x * n), n - round(x * n)
    w = {'a' * 16: a, 'b' * 16: b}
    W = {'a' * 16: 200 * a, 'b' * 16: 100 * b}
    TW = sum(W.values())
    P0 = 10 ** 6
    claims = {t: P0 * W[t] // TW for t in w}              # cap 100: the uncapped bound 0.1716 applies per member
    good = pa.boost_transfer(w, W, TW, P0, 100, claims)
    want = 2 * a / (2 * a + b) - a / n
    x3 = 1 / (math.sqrt(3) + 1)
    a3 = round(x3 * n)
    w3 = {'a' * 16: a3, 'b' * 16: n - a3}
    W3 = {'a' * 16: 300 * a3, 'b' * 16: 100 * (n - a3)}
    k3 = pa.boost_transfer(w3, W3, sum(W3.values()), P0, 100, {})
    wm = {'a' * 16: 10, 'b' * 16: 90}
    gain = pa.boost_transfer(wm, {'a' * 16: 2000, 'b' * 16: 9000}, 11000, P0, 30, {'a' * 16: 300000})
    tags = {'m1': '11' * 8, 'm2': '22' * 8}
    v = {'lockh': 2000, f's_{tags["m1"]}': 500, f'since_{tags["m1"]}': 100, f'ul_{tags["m1"]}': 5100, f's_{tags["m2"]}': 0,
         'stk': 500, 'lkb': 500 * 5000, f'uh_{tags["m2"]}': 9000, f'uul_{tags["m2"]}': 8000}
    v4 = {'clean': pa.v4_lock_identities(v)[0],
          'stk': pa.v4_lock_identities(dict(v, stk=501))[0],
          'lkb': pa.v4_lock_identities(dict(v, lkb=1))[0],
          'ul': pa.v4_lock_identities(dict(v, **{f'ul_{tags["m1"]}': 2000, 'lkb': 500 * 1900}))[0],
          'event': pa.v4_lock_identities(v, [(tags['m1'], 5000, 5100)])[0]}
    recs = pa.records_transfer(rootof(over))
    sl = load(over, 'sl')                                 # r34 integration: the ledger's v4 lkb identity (cumulative)
    sv4 = {f'tag_{tags["m1"]}': 'k', 'epochlen': 400, 'ver': 4, f's_{tags["m1"]}': 500, f'since_{tags["m1"]}': 100,
           f'ul_{tags["m1"]}': 5100, 'stk': 500, 'lkb': 500 * 5000, 'burned': 0}
    lk = {k: {i['id']: i['ok'] for i in sl.classify(sl.reduce_storage(dict(sv4, lkb=x), 500), 6000, [], None)['identities']}['v4_lkb']
          for k, x in (('eq', 500 * 5000), ('over', 500 * 5000 + 7), ('under', 500 * 5000 - 1))}
    ok = (good['ok'] and abs(good['share_transfer'] - want) < 1e-12 and good['share_transfer'] <= 3 - 2 * math.sqrt(2) + 1e-6
          and good['claims_transfer_atomic'] > 0 and good['member_gain_max'] <= good['bound_member'] + 1e-6
          and abs(good['bound_member'] - (3 - 2 * math.sqrt(2))) < 1e-6
          and not k3['ok'] and _has(k3['problems'], 'boost moved 0.2679') and _has(k3['problems'], 'weighs 3.000x')
          and not gain['ok'] and _has(gain['problems'], 'gained 200000 over its unboosted claim')
          and not v4['clean'] and _has(v4['stk'], 'stk 501') and _has(v4['lkb'], 'lkb 1 <') and _has(v4['ul'], '< since + 2,000')
          and _has(v4['event'], 'at 5000 before ul 5100')
          and lk == {'eq': True, 'over': True, 'under': False}
          and len(recs) >= 11 and all(r['ok'] for r in recs))
    return ok, round(good['share_transfer'], 6), k3['problems'], gain['problems'], {k: v_[:1] for k, v_ in v4.items()}, len(recs)


class _Fake(http.server.BaseHTTPRequestHandler):
    get = None

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get('Content-Length', 0))
        q = json.loads(self.rfile.read(n))
        try:
            body = {'jsonrpc': '2.0', 'id': q.get('id'), 'result': _Fake.get(q['method'], q.get('params'))}
        except Exception as e:  # noqa: BLE001
            body = {'jsonrpc': '2.0', 'id': q.get('id'), 'error': {'message': str(e)}}
        b = json.dumps(body).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def kat_s7(over):
    sl = load(over, 'sl')
    with tempfile.TemporaryDirectory(prefix='r34sl7-') as d:
        _Fake.get = staticmethod(fake_get(over))
        srv = http.server.HTTPServer(('127.0.0.1', 0), _Fake)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        box = Path(d) / 'outbox'
        old = os.environ.get('DERO_RECORD_OUTBOX')
        os.environ['DERO_RECORD_OUTBOX'] = str(box)
        tree_rec = rootof(over) / sl.REL_OUT
        before = tree_rec.read_bytes() if tree_rec.exists() else None
        try:
            sl = load(over, 'sl')
            rc = sl.main(['--live', '--rpc', f'http://127.0.0.1:{srv.server_address[1]}/json_rpc', '--gt-home', gt_home(d),
                          '--export-scids', str(Path(d) / 'scids.txt')])
        finally:
            srv.shutdown()
            if old is None:
                os.environ.pop('DERO_RECORD_OUTBOX', None)
            else:
                os.environ['DERO_RECORD_OUTBOX'] = old
        ob = box / sl.REL_OUT
        rec = json.loads(ob.read_text()) if ob.exists() else {}
        chk = sl.main(['--check', '--out', str(ob)]) if ob.exists() else 3
        exported = (Path(d) / 'scids.txt').read_text().splitlines()[1:] if (Path(d) / 'scids.txt').exists() else []
        after = tree_rec.read_bytes() if tree_rec.exists() else None
    ok = (rc == 0 and chk == 0 and rec.get('mode') == 'live' and rec.get('height') == H and before == after
          and A_SC in exported and P_SC in exported and rec['scid_list']['n'] == len(exported))
    return ok, rc, chk, rec.get('totals'), len(exported)


KATS = [('S1', kat_s1), ('S2', kat_s2), ('S3', kat_s3), ('S4', kat_s4), ('S5', kat_s5), ('S6', kat_s6), ('S7', kat_s7)]

MUTATIONS = [
    ('sl', "    burned = bk if unsp else 0\n", "    burned = (bk + (raw.get('pots') or 0)) if unsp else 0\n", 'supply_lock: a pot counted as burn'),
    ('sl', "    burned = bk if unsp else 0\n", "    burned = (bk + sum(x['s'] for x in (raw.get('stakes') or {}).values())) if unsp else 0\n",
     'supply_lock: a stake counted as burn'),
    ('sl', "        if 'pots' in s and bal != bk + s['pots'] + s.get('sum_stakes', 0):",
     "        if 'pots' in s and abs(bal - (bk + s['pots'] + s.get('sum_stakes', 0))) > 1:", 'supply_lock: the pool identity tolerates 1 atomic'),
    ('sl', "            ids.append({'id': 'pool_balance', 'text': 'balance == burned + sum P + sum s', 'lhs': bal,\n                        'rhs': bk + raw['pots'] + locked, 'ok': bal == bk + raw['pots'] + locked})",
     "            ids.append({'id': 'pool_balance', 'text': 'balance == burned + sum P + sum s', 'lhs': bal,\n                        'rhs': bal, 'ok': True})", 'supply_lock: the build skips the pool identity'),
    ('sl', "        if sp.get('total_supply_basis') != supply_basis_text(root):", "        if False:", 'supply_lock: any total_supply_basis passes'),
    ('sl', "        if sp.get('total_supply_whole') != F // ATOMIC:", "        if False:", 'supply_lock: GetInfo total_supply is not compared'),
    ('sl', "APR_RX = re.compile(r'(?i)\\b(?:apr|apy)\\b|annual percentage|per annum|%\\s*(?:a|per)\\s*year|guaranteed\\s+(?:return|yield)')",
     "APR_RX = re.compile(r'(?i)never-matches-anything-xyz')", 'supply_lock: APR strings pass'),
    ('sl', "    day = reward * econsim.BLOCKS_PER_DAY\n", "    day = reward * 86400 / 17.54\n", 'supply_lock: K3 from a private blocks/day'),
    ('sl', "    sweep_ok = len(sw) == 1 or bool(", "    sweep_ok = True or bool(", 'supply_lock: a DERO sweep is not checked'),
    ('sl', "'circulating_ours_adjusted': F - tot['burned_held'] - tot['locked']", "'circulating_ours_adjusted': F - tot['burned_held']",
     'supply_lock: circulating forgets the locked DERO'),
    ('sl', "    l_ours = sum(x['s'] for t, x in st.items() if t in ours_set)", "    l_ours = locked", 'supply_lock: every stake counted as ours'),
    ('sl', "    if pm.get('n') and abs(", "    if False and abs(", 'supply_lock: a stale OUTSIDE_MEMBER_SHARE passes'),
    ('sl', "    if 'formula total_supply never drops' not in str(ci.get('label')):", "    if False:", 'supply_lock: the circulating label is optional'),
    ('pa', "    if st > Fraction(econsim.TRANSFER_BOUND):", "    if st > Fraction(1, 3):", 'pool_audit: a mutated transfer bound'),
    ('pa', "        if P0 and g > econsim.capped_member_gain(2, cap) * P0 + 1:", "        if P0 and g > P0:", 'pool_audit: the member gain bound is dropped'),
    ('pa', "    if out['max_weight_over_credits'] and out['max_weight_over_credits'] > 2:", "    if out['max_weight_over_credits'] and out['max_weight_over_credits'] > 4:",
     'pool_audit: weights up to 4x pass'),
    ('pa', "    if stk != sum(s.values()):", "    if False:", 'pool_audit v4: stk is not checked'),
    ('pa', "    if lkb < lower:", "    if False:", 'pool_audit v4: lkb is not checked'),
    ('pa', "        if ul < since + 2000:", "        if False:", 'pool_audit v4: a lock shorter than the 2,000 tier passes'),
    ('sl', "'ok': raw.get('lkb') is not None and raw.get('lkb') >= want})", "'ok': True})", 'supply_lock: the v4 lkb identity is not checked'),
    ('sl', "            if (raw['ver'] or 2) >= 4:      # R34e step 2: the live pool is v4; its lock counters are on the card, ul from status\n                raw.update(stk=iv(tt.get('stk')), lkb=iv(tt.get('lkb')))\n",
     "            if False:\n                pass\n", 'supply_lock: a live v4 pool read without its stk / lkb counters'),
    ('sl', "                               and str(r.get('read_from', '')).startswith('gt_status')), None)}", "                               ), None)}",
     'supply_lock: the summary takes the first live pool, not the status pool'),
    ('pa', "        if int(h) < int(ul):", "        if False:", 'pool_audit v4: an Unlock event before ul passes'),
    ('st', "        if 'formula total_supply never drops' not in str(sl.get('label')):", "        if False:", 'gt_status: the summary label is not required'),
    ('st', "(lp.get('burned'), lp.get('locked'), lp.get('pots')) != (dec.get('burned'),", "(dec.get('burned'), lp.get('locked'), lp.get('pots')) != (dec.get('burned'),",
     'gt_status: the live pool burned is not compared'),
]


def tree_copy(src, d):
    for rel in COPY_DIRS:
        shutil.copytree(src / rel, Path(d) / rel, ignore=shutil.ignore_patterns('__pycache__'))
    files = list(COPY_FILES) + [p.relative_to(src).as_posix() for g in COPY_GLOBS for p in sorted(src.glob(g))]
    for rel in files:
        (Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
        if not (Path(d) / rel).exists():
            shutil.copy(src / rel, Path(d) / rel)


def run_kats(over):
    res = []
    for name, fn in KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, *det = fn(over)
        except (Exception, SystemExit) as x:                     # noqa: BLE001 — a crash is a failure
            ok, det = False, [f'{type(x).__name__}: {x}']
        res.append((name, bool(ok), str(det)))
    return res


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    res = run_kats({})
    for name, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:300]}")
    if not all(ok for _, ok, _ in res):
        print(f'\nr34 gt-supply-lock KATs: {sum(o for _, o, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    missed = 0
    for key, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[key]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='r34sl-mut-') as d:
            tree_copy(ROOT, d)
            (Path(d) / PATHS[key]).write_text(text.replace(find, repl, 1), encoding='utf-8')
            failed = [n for n, ok, _ in run_kats({'root': d}) if not ok]
        verdict = 'proved' if failed else 'MISSED'
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else ''))
        missed += not failed
    n = len(MUTATIONS)
    print(f'\nr34 gt-supply-lock KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {n - missed}/{n} · mutations coupled 0')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
