#!/usr/bin/env python3
"""R34 WS5 KATs (D-GT-53, GT-B78/79): gt_pool v4, the committed time-tiered lock, statically over its source and over
its records. Pure: no node, no wallet, nothing sent. Sources: gametheory/contracts/r34/gt_pool_v4.bas, the v3 archive
gametheory/contracts/r34/gt_pool_v3.bas, dvm/r34_install_cap_test.go, playbooks/gt_pool_cycle.py,
playbooks/gt_pool_close.py, harness/gametheory/pool_v4.py and the DVM sim pre-flight record
harness/runtime/gt_pool_v4_sim_preflight_20261120.json (written by dvm/r34_pool_v4_test.go TestR34PoolV4SimPreflight).

  K1 burn only on the allowed paths: "burned" is written only by inflow() (and set to 0 by Initialize); inflow() is
     called only by Register and Fund; Claim and Unlock touch neither
  K2 no owner path to stakes: every SEND_DERO_TO_ADDRESS pays SIGNER(); no function that sends DERO reads "owner";
     SweepAsset refuses the DERO asset; Unlock pays s_<tag> back to the tag's own key after zeroing it
  K3 f = 0 after ul, from the source: tierf() is EVALUATED line by line (a tiny interpreter of its IF/GOTO/RETURN
     lines) over every boundary and must equal pool_v4.tier_f; credit() multiplies the capped boost by tierf(ul_, h)
  K4 Lock is extend-only and checks the tier; Unlock waits for ul_ (the Lock body is evaluated as well: a later
     shorter tier never lowers ul)
  K5 an install-cap entry exists: dvm/r34_install_cap_test.go targets r34/gt_pool_v4.bas at <= 18,500, globs
     gametheory/contracts/r34/, and installs v4 with its S argument
  K6 R4 operator-neutral, measured (verifier B1): r4_gate refuses on external accounts, a REGISTERED external tag, an
     external credit, a tier above 2,000, a missing or exceeded WS2 surplus, and reports operator_stake_with_external
     as the measured stake (never a literal); the verifier's example (5 operator tags at W 200, 1 outside at W 100,
     P0 1,000) owes 166 - 90 = 76; check_exercise RECOMPUTES owed / net per epoch, so an unpaid make-whole, an r4.ok
     that contradicts its fields and a stated net 0 are refused; the cycle's makewhole() (run on a fake cycle) pays
     exactly the owed atomic to the address whose key hashes to the outsider's tag, once, and refuses a banned one
  K7 the sim pre-flight record passes pool_v4.check_preflight (with its r4_drill and audit_input), and a tampered lkb,
     an early Unlock marked ok, a wrong tier factor, a refused Lock recorded as accepted, a drill claim changed, a
     drill without a shortfall, an r4 literal, a tampered audit-input lkb and a dropped lock history are each refused
  K10 pool_audit v4 path (verifier B2): the pre-flight audit_input PASSes with tierf weights at proof time and the
     stk / lkb / ul_ identities; an Unlock before ul in the history and an lkb one off are refused
  K11 integration (verifier B3): pool_v4.integration over fake econsims: PASS only with lock gates whose tier_max
     equals tier_f on the v4 table, every [lock_*] check ok, a v4 LOCK_TIERS entry, an S record and a WS2 surplus;
     a wrong tier_max or a failing gate is FAIL, a missing input PENDING
  K12 member_address: the plain / deto1 address of a stored 33-byte key round-trips to the key and hashes to the tag;
     a key that does not hash to the tag is refused
  K8 proof paths unchanged: every function of v4 except Initialize, Register, Lock, Unlock, credit and the GT-B47
     revision's pproc / Late / Rollover / SweepAsset (and the new tierf, hvl, Stage, ProveS, MakeWhole, ClaimMW, snap, DropStage) is
     byte-identical to the v3 archive, which equals gametheory/contracts/gt_pool.bas
  K13 GT-B86 escrow make-whole: on v4 the cycle's makewhole() deposits the owed atomic with MakeWhole(e, x) (no private
     transfer), the epoch record carries the escrow read back from storage, and check_exercise counts a v4 make-whole
     only up to the on-chain mw (a stated payment above it, or a v4 epoch without escrow figures, is refused); the v3
     path (a private transfer) is unchanged; the source: MakeWhole needs a credited (e, tag), ClaimMW pays SIGNER() of
     the tag mw - mp
  K14 RA1-01 start anchor: hvl() EVALUATED from the source equals the varint length at every boundary; pproc refuses
     q != 112 + hvl(h) before any credit; parse_block(h=) refuses a block whose miniblock count is not at
     112 + varint_len(h) (v3 calls without h unchanged); pool_audit v4 FAILs (no crash) on such a block
  K15 RA1-03 / PA-03 / RA1-05 source and planner: Rollover sends every call before (e + 7) L + grace to e + 6 and
     gt_pool_close.rollover_targets plans the same on v4 (v3 unchanged); Late refuses a member registered after
     h + grace and Register stores rh_; SweepAsset pays ADDRESS_RAW(to), never SIGNER(), and still refuses DERO
  K16 RA1-02 staged proofs: stage_calls splits the bytes into <= 6,000-byte parts that join back to the block, ends with
     ProveS(h, ntx, n, par) (par 1 for a parent), refuses more than 64 parts; prove_call on v4 stages a block above 280
     txs (fake cycle) and v3 never does; Stage and ProveS key the parts by the caller's own tag (mytag)
  K17 R34c AP1-01 weight fixed at the block: Lock, Unlock, snap and credit EVALUATED from the source over a timeline
     (a top-up after a matured block, two Locks in one block, a second lock-change block = L8, an Unlock after a
     boosted block) equal pool_v4.snap_state + weight, never above at_block; check_preflight refuses a record whose
     weight is the proof-time state (the pre-fix contract) or that drops the proof height
  K18 R34c AP1-03 DropStage: the source deletes only the caller's own x<h>_<mytag()>_<i>, refuses a deposit and a
     missing part; stage_leftovers lists exactly the caller's parts at proven heights; prove_call drops them first
  K19 R34c AP1-04 S bound: Initialize EVALUATED refuses S 1 and 24,999 and accepts 25,000 and 10^13;
     gt_pool_cycle.install_args refuses the same range; AP1-05: the Lock and MakeWhole caps add no DEROVALUE()
  K20 R34c AP1-01 L8 in the playbooks: pool_v4.l8_pending lists the provable unproven heights <= since_; gt_pool_close
     defers a v4 Unlock while one exists (v3 unchanged)
  K21 R34c AP2-01 registration bound on every proof: credit() line 35 EVALUATED from the source credits a tag
     registered at h + grace and refuses one at h + grace + 1 (the same bound as Late line 85); pool_v4.registered_by
     agrees at the boundary; check_preflight refuses a weight of a member registered after h + grace and a member
     record without rh; pool_audit v4 FAILs (no crash) when storage credits a late registration or holds its Late credit
  K22 R34c AP2-03 / AP2-04 deposit pre-check (L11 / L12): pool_v4.deposit_precheck accepts a Fund in [cur, cur + K]
     with the inclusion margin and refuses one outside it or without a deposit (and names the anonymous-revert loss);
     a MakeWhole only for a credited (e, x), only exactly the owed amount, never past 10^13; the cycle's makewhole()
     sends nothing for a refused deposit, and the cycle and the close run the Fund pre-check before every v4 Fund
  K9 the v3 -> v4 close: gt_pool_close plans a v3 Rollover with the v3 spread targets and a v4 Unlock at ul_<t>

Each KAT has planted defects (MUTATIONS) that must be caught by an assertion; a crash does not count.
  python3 -I harness/kat/test_gt_pool_v4_r34.py      exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import hashlib, importlib.util, json, os, re, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATHS = {'v4': 'gametheory/contracts/r34/gt_pool_v4.bas', 'v3': 'gametheory/contracts/r34/gt_pool_v3.bas',
         'cap': 'dvm/r34_install_cap_test.go', 'cycle': 'playbooks/gt_pool_cycle.py', 'close': 'playbooks/gt_pool_close.py',
         'pv4': 'harness/gametheory/pool_v4.py', 'rec': 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json',
         'pa': 'harness/gametheory/pool_audit.py', 'gtlib': 'playbooks/gtlib.py'}


def text(over, key):
    return Path(over.get(key) or ROOT / PATHS[key]).read_text()


def load(over, key, name):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    sys.path.insert(0, str(ROOT / 'harness' / 'gametheory'))
    spec = importlib.util.spec_from_file_location(name, Path(over.get(key) or ROOT / PATHS[key]))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    if over.get(key) and key == 'pv4':       # a mutated copy outside the tree still reads the tree (pool_audit, records)
        m.ROOT, m.RT = ROOT, ROOT / 'harness' / 'runtime'
    return m


def functions(src):
    return {m.group(1): m.group(0) for m in re.finditer(r'(?s)Function (\w+)\(.*?End Function', src)}


def lines(body):
    """{line number: statement} of a function body (DVM-BASIC numbered lines)"""
    out = {}
    for ln in body.split('\n')[1:]:
        m = re.match(r'\s*(\d+)\s+(.*)$', ln)
        if m:
            out[int(m.group(1))] = m.group(2).strip()
    return out


_EXPR_OK = re.compile(r'^[\w\s+\-*/()<>=!&|%]*$')


def ev(expr, env):
    """evaluate a DVM integer/boolean expression over env (names, numbers, + - * / % comparisons, && ||)"""
    if not _EXPR_OK.match(expr):
        raise ValueError(f'unsupported expression {expr!r}')
    py = expr.replace('&&', ' and ').replace('||', ' or ').replace('/', '//')
    for name in re.findall(r'[A-Za-z_]\w*', py):
        if name not in env and name not in ('and', 'or'):
            raise ValueError(f'unknown name {name}')
    return eval(py, {'__builtins__': {}}, dict(env))  # noqa: S307 — restricted to the regex-checked expression


def _call(name, argexprs, env, calls):
    """run the internal function `name` of calls with the caller's store, block height and deposit; numeric arguments
    are evaluated in the caller's env, String arguments (the tag) are not modelled (keys are per-tag already)"""
    body = calls[name]
    params = [x.split()[0] for x in re.match(r'Function \w+\((.*?)\)', body).group(1).split(',') if x.strip()]
    types = [x.split()[1] for x in re.match(r'Function \w+\((.*?)\)', body).group(1).split(',') if x.strip()]
    args = [a.strip() for a in argexprs.split(',')] if argexprs.strip() else []
    sub = {'_store': env['_store'], '_bh': env.get('_bh'), '_value': env.get('_value')}
    for n, ty, a in zip(params, types, args):
        if ty == 'Uint64':
            sub[n] = ev(a, env)
    return run_fn(body, sub, calls)


def run_fn(body, env, calls=None, steps=200, stop=None):
    """interpret the IF/GOTO/LET/RETURN/DIM/STORE lines of one function; STORE/LOAD are tracked in env['_store'];
    a call of an internal function of `calls` (a statement such as snap(t, h), or tierf(..) inside an expression) runs
    its body on the same store. stop = a line number at which to return env (the part of credit() before its String
    keys)"""
    L = lines(body)
    order = sorted(L)
    i = 0
    store = env.setdefault('_store', {})
    while steps > 0 and i < len(order):
        steps -= 1
        if stop is not None and order[i] >= stop:
            return env
        st = L[order[i]]
        st2 = re.sub(r'LOAD\(p \+ "(\w+)"\s*\+\s*[tf]\)', lambda m: f'_ld_{env.get("p", "")}{m.group(1)}', st)
        st2 = re.sub(r'LOAD\("(\w+)"\s*\+\s*[tf]\)', lambda m: f'_ld_{m.group(1)}', st2)
        st2 = re.sub(r'LOAD\("(\w+)"\)', lambda m: f'_ld_{m.group(1)}', st2)
        st2 = st2.replace('BLOCK_HEIGHT()', '_bh').replace('DEROVALUE()', '_value')
        for k, v in store.items():
            env['_ld_' + k] = v
        if st2.startswith('DIM ') or st2.startswith('LET t = ') or 'EXISTS(' in st2 or 'SIGNER()' in st2:
            i += 1
            continue
        m = re.match(r'(\w+)\(([^()]*)\)$', st2)
        if m and calls and m.group(1) in calls:
            _call(m.group(1), m.group(2), env, calls)
            i += 1
            continue
        if calls:
            st2 = re.sub(r'\b(\w+)\(([^()]*)\)', lambda m: str(_call(m.group(1), m.group(2), env, calls)) if m.group(1) in calls else m.group(0), st2)
        m = re.match(r'LET (\w+) = "(\w*)"$', st2)
        if m:
            env[m.group(1)] = m.group(2)
            i += 1
            continue
        m = re.match(r'IF (.*) THEN GOTO (\d+)$', st2)
        if m:
            if ev(m.group(1), env):
                i = order.index(int(m.group(2)))
                continue
            i += 1
            continue
        m = re.match(r'LET (\w+) = (.*)$', st2)
        if m:
            env[m.group(1)] = ev(m.group(2), env)
            i += 1
            continue
        m = re.match(r'STORE\("(\w+)"(?:\s*\+\s*t)?, (.*)\)$', st2)
        if m:
            store[m.group(1)] = ev(m.group(2), env)
            i += 1
            continue
        m = re.match(r'RETURN (.*)$', st2)
        if m:
            return ev(m.group(1), env)
        raise ValueError(f'statement not modelled: {st}')
    raise ValueError('no RETURN reached')


# ───────────────────────────── KATs ─────────────────────────────
def k1(over):
    fn = functions(text(over, 'v4'))
    bad = []
    for name, body in fn.items():
        if re.search(r'STORE\("burned"', body):
            if name == 'Initialize':
                if 'STORE("burned", 0)' not in body or body.count('STORE("burned"') != 1:
                    bad.append('Initialize writes burned other than 0')
            elif name != 'inflow':
                bad.append(f'{name} writes burned')
        if 'inflow(' in body and name not in ('inflow', 'Register', 'Fund'):
            bad.append(f'{name} calls inflow (a burn path)')
    for name in ('Claim', 'Unlock', 'Lock', 'Rollover', 'Late'):
        if 'burned' in fn.get(name, '') or 'inflow(' in fn.get(name, ''):
            bad.append(f'{name} touches the burn')
    return not bad, bad or 'burn only in inflow(), called only by Register and Fund'


def k2(over):
    fn = functions(text(over, 'v4'))
    bad = []
    for name, body in fn.items():
        sends = re.findall(r'SEND_DERO_TO_ADDRESS\(([^,]+),', body)
        if any(x.strip() != 'SIGNER()' for x in sends):
            bad.append(f'{name} sends DERO to {sends}')
        if sends and 'LOAD("owner")' in body:
            bad.append(f'{name} sends DERO and reads owner')
    sw = fn.get('SweepAsset', '')
    if 'SEND_DERO_TO_ADDRESS' in sw or 'HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000")' not in sw:
        bad.append('SweepAsset can send DERO')
    ul = lines(fn.get('Unlock', ''))
    st = list(ul.values())
    need = ['IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900', 'STORE("s_" + t, 0)', 'SEND_DERO_TO_ADDRESS(SIGNER(), s)']
    if any(x not in st for x in need) or st.index('STORE("s_" + t, 0)') > st.index('SEND_DERO_TO_ADDRESS(SIGNER(), s)'):
        bad.append('Unlock does not zero the stake and pay it to the tag key')
    if any('owner' in fn.get(n, '') for n in ('Lock', 'Unlock', 'credit', 'Claim')):
        bad.append('an owner path in Lock/Unlock/credit/Claim')
    return not bad, bad or 'every DERO send pays SIGNER(); no owner path to stakes; SweepAsset refuses DERO'


def k3(over):
    PV = load(over, 'pv4', 'pv4_k3')
    fn = functions(text(over, 'v4'))
    tf = fn.get('tierf')
    if not tf:
        return False, 'no tierf'
    bad = []
    ul = 200000
    for r in (-5, 0, 1, 1999, 2000, 2001, 7999, 8000, 8001, 31999, 32000, 32001, 127999, 128000):
        h = ul - r
        got = run_fn(tf, {'u': ul, 'h': h})
        if got != PV.tier_f(ul, h) or (r <= 0 and got != 0):
            bad.append(f'remaining {r}: source {got}, rule {PV.tier_f(ul, h)}')
    cr = fn.get('credit', '')
    if 'LET wt = wt + s * tierf(LOAD(p + "ul_" + f), h) / 100' not in cr or 'IF c + LOAD("epochlen") > h THEN GOTO 120' not in cr:
        bad.append('credit does not scale the matured boost by tierf(ul_, h)')
    if 'LET s = 100' not in cr:
        bad.append('the boost is not capped at 100')
    return not bad, bad or 'tierf evaluated from the source equals tier_f on 14 boundaries; f = 0 from ul'


def k4(over):
    fn = functions(text(over, 'v4'))
    lk = fn.get('Lock', '')
    bad = []
    if 'IF T != 2000 && T != 8000 && T != 32000 && T != 128000 THEN GOTO 900' not in lk:
        bad.append('Lock does not check the tier')
    env = {'_store': {'s_': 0, 'ul_': 0, 'since_': 0, 'stk': 0, 'lkb': 0}, '_value': 5, '_bh': 1000, 'T': 128000}
    try:
        r1 = run_fn(lk, env, fn)
        ul1 = env['_store']['ul_']
        env.update(_value=1, _bh=1010, T=2000)
        r2 = run_fn(lk, env, fn)
        ul2 = env['_store']['ul_']
        if (env['_store'].get('ps_'), env['_store'].get('pul_'), env['_store'].get('psince_')) != (5, 129000, 1000):
            bad.append(f"the top-up does not keep the snapshot of the state before it: {env['_store']}")
        env.update(_value=1, _bh=1020, T=4000)
        r3 = run_fn(lk, env, fn)
        if (r1, r2, r3) != (0, 0, 1) or ul1 != 129000 or ul2 != 129000:
            bad.append(f'Lock evaluated: returns {(r1, r2, r3)}, ul {ul1} -> {ul2} (want 0,0,1 and 129000 twice)')
        if env['_store']['lkb'] != 5 * 128000 + (6 * 127990 - 5 * 127990) or env['_store']['stk'] != 6:
            bad.append(f"lkb {env['_store']['lkb']} / stk {env['_store']['stk']} not the committed increments")
        if env['_store'].get('since_') != 1010:
            bad.append('a top-up does not restart maturity')
    except ValueError as ex:
        bad.append(f'Lock not evaluable: {ex}')
    un = fn.get('Unlock', '')
    if 'IF BLOCK_HEIGHT() < LOAD("ul_" + t) THEN GOTO 900' not in un or 'STORE("stk", LOAD("stk") - s)' not in un:
        bad.append('Unlock does not wait for ul_ / book stk')
    return not bad, bad or 'Lock evaluated: extend-only, tier checked, lkb/stk/since booked; Unlock waits for ul_'


def k5(over):
    src = text(over, 'cap')
    bad = []
    m = re.search(r'"r34/gt_pool_v4\.bas":\s*(\d+)', src.split('var r34InstallTarget', 1)[-1].split('\n', 1)[0])
    if not m or int(m.group(1)) > 18500:
        bad.append(f'no r34/gt_pool_v4.bas install target <= 18500 ({m.group(1) if m else None})')
    if '"../gametheory/contracts/r34/*.bas"' not in src:
        bad.append('the install-cap test does not glob gametheory/contracts/r34/')
    if not re.search(r'r34InstallArgs = map\[string\]rpc\.Arguments\{"r34/gt_pool_v4\.bas": \{\{Name: "S"', src):
        bad.append('v4 is not installed with its S argument')
    return not bad, bad or 'install-cap entry, r34 glob and the S argument present'


def _tag(key):
    return hashlib.sha3_256(key).hexdigest()[:16]


class _FakeRun:
    def __init__(self):
        self.state = {}

    def save(self):
        pass


# R34f-P1-F2: derod's GetSC answer for a key absent at that topoheight (pr<h> before our proof's block: our proof)
_NOSC = {'valuesstring': ['NOT AVAILABLE err: key not found']}


def _sc_at(p, our=2000):
    """R34f-P2-F1: pr<h> absent before our proof's block (topoheight < our) and stored by it (topoheight >= our)."""
    return _NOSC if int((p or {}).get('topoheight', 0)) < our else {'valuesstring': ['1']}


def _fake_cycle(C, sv, tags, locks, network='sim', version=3):
    """a PoolCycle with no node or wallet: vars() answers sv, send() records the transfer, call() records the SC call
    (v4 MakeWhole also books the deposit in sv, as the contract would)"""
    c = object.__new__(C.PoolCycle)
    c.pool_version = version
    c.calls = []

    def call(n, key, entry, args=(), dero=0, asset=None):
        c.calls.append((n, key, entry, list(args), dero))
        if entry == 'MakeWhole':
            a = {x['name']: x['value'] for x in args}
            k = f"{a['e']}_{a['x']}"
            sv[f'mw{k}'] = str(int(sv.get(f'mw{k}', 0)) + int(dero))
            sv.setdefault(f'mp{k}', '0')
        return f'{len(c.calls):064x}'
    c.call = call
    c.sent, c.events = [], []
    c.tags, c.run = dict(tags), _FakeRun()
    c.lockex = {'locks': locks, 'epochs': []}
    c.a = type('A', (), {'network': network})()
    c.vars = lambda key: (dict(sv), 0)
    c.ev = lambda kind, **kw: c.events.append((kind, kw))
    c.bh_of = {}     # R34f-P1-F2: prove_call reads pr<h> at the topoheight before our tx's block (send records it)
    c.send = lambda n, p, what: (c.sent.append((n, p, what)), c.bh_of.__setitem__(f'{len(c.sent):064x}', 2000), f'{len(c.sent):064x}')[2]
    c.height = lambda: 3000      # R34c AP2-03/04: deposit_precheck reads the height (Fund window; MakeWhole ignores it)
    return c


def _ban_file(td, addrs=()):
    f = Path(td) / 'ban.json'
    f.write_text(json.dumps({'banned_sha256': [hashlib.sha256(a.encode()).hexdigest() for a in addrs] or ['0' * 64]}))
    os.environ['GT_BANNED_FILE'] = str(f)


def k6(over):
    PV = load(over, 'pv4', 'pv4_k6')
    bad = []
    t1, t2 = 'aaaa0001bbbbbbbb', 'aaaa0002bbbbbbbb'
    ext0 = {'contracts': [{'contract': 'pool', 'scid': 'aaaaaaaaaaaa', 'totals': {'external': {'accounts': 0}}}]}
    ext1 = {'contracts': [{'contract': 'pool', 'scid': 'aaaaaaaaaaaa', 'totals': {'external': {'accounts': 1}}}]}
    sv0 = {f'tag_{t1}': 'k', f's_{t1}': '0'}
    ok = PV.r4_gate(100000, 'm2', ext0, {'surplus_atomic': 200000}, sv0, [t1], range(1), tier=2000)
    if not ok.get('ok') or ok.get('operator_stake_with_external') != 0 or ok.get('label') != 'ours' or ok.get('externals_registered') != 0:
        bad.append(f'the clean case is not ok: {ok}')
    svx = {f'tag_{t1}': 'k', f's_{t1}': '500', 'tag_ffff000011112222': 'k'}
    reg = PV.r4_gate(1, 'm2', ext0, {'surplus_atomic': 9}, svx, [t1], range(1))
    if reg.get('ok') or reg.get('externals_registered') != 1 or reg.get('operator_stake_with_external') != 500:
        bad.append(f'a registered external: gate {reg.get("ok")}, registered {reg.get("externals_registered")}, '
                   f'operator stake {reg.get("operator_stake_with_external")} (want refused, 1, 500 measured)')
    reg0 = PV.r4_gate(1, 'm2', ext0, {'surplus_atomic': 9}, {f'tag_{t1}': 'k', 'tag_ffff000011112222': 'k'}, [t1], range(1))
    if reg0.get('ok') or reg0.get('externals_registered') != 1 or reg0.get('operator_stake_with_external') != 0:
        bad.append(f'a registered external with no operator stake: gate {reg0.get("ok")} (want refused)')
    for why, g in (('external account', PV.r4_gate(1, 'm2', ext1, {'surplus_atomic': 9}, sv0, [t1], range(1))),
                   ('external credit', PV.r4_gate(1, 'm2', ext0, {'surplus_atomic': 9}, {'W5_ffff000011112222': '100'}, [t1], range(4, 6))),
                   ('no surplus', PV.r4_gate(1, 'm2', ext0, {}, sv0, [t1], range(1))),
                   ('over surplus', PV.r4_gate(10, 'm2', ext0, {'surplus_atomic': 9}, sv0, [t1], range(1))),
                   ('tier 8000', PV.r4_gate(1, 'm2', ext0, {'surplus_atomic': 9}, sv0, [t1], range(1), tier=8000)),
                   ('no external record', PV.r4_gate(1, 'm2', None, {'surplus_atomic': 9}, sv0, [t1], range(1)))):
        if g.get('ok') or 'operator_stake_with_external' not in g:
            bad.append(f'{why}: gate {g.get("ok")}')
    # the verifier's example
    Wx = {f'o{i}': 200 for i in range(5)}
    Wx['x'] = 100
    n = PV.neutrality(Wx, {k: 1 for k in Wx}, [f'o{i}' for i in range(5)], 1000, 30)
    if n['owed'].get('x') != {'entitled': 90, 'counterfactual': 166, 'owed': 76} or n['operator_boost_weight'] != 500:
        bad.append(f"verifier example: {n['owed']} B {n['operator_boost_weight']} (want 90 / 166 / 76, B 500)")
    # exercise records from storage: paid -> PASS; unpaid -> refused; a stated net 0 -> refused; a contradicting r4
    ours = [f'aaaa000{i}bbbbbbbb' for i in range(1, 6)]
    x = 'cccc0001dddddddd'
    sv = {'cap': '30', 'P7': '1000', **{f's_{t}': '100000' for t in ours}}
    for t in ours:
        sv[f'W7_{t}'], sv[f'w7_{t}'] = '200', '1'
    sv[f'W7_{x}'], sv[f'w7_{x}'] = '100', '1'
    r4 = PV.r4_gate(5, 'm1', ext0, {'surplus_atomic': 9}, {f'tag_{t}': 'k' for t in ours}, ours, range(1), tier=2000)
    def rec(ep):     # a v3-style private-transfer make-whole (GT-B86: on v4 only the escrow counts, K13)
        return {'lock_exercise': {'pool_version': 3, 'locks': [{'who': 'm1', 'amount': 5, 'tier': 2000}], 'epochs': [ep],
                                  'neutrality': PV.summarize([ep]), 'r4': r4}}
    paid = PV.exercise_epoch(sv, 7, ours, [ours[0]], {x: 76}, {x: 'ab' * 32})
    if PV.check_exercise(rec(paid)):
        bad.append(f'a made-whole epoch is refused: {PV.check_exercise(rec(paid))}')
    if paid['owed'] != {x[:8]: 76} or paid['net_external_transfer_atomic'] != 0 or paid['operator_boost_weight'] != 500:
        bad.append(f"exercise_epoch: owed {paid['owed']} net {paid['net_external_transfer_atomic']}")
    unpaid = PV.exercise_epoch(sv, 7, ours, [ours[0]])
    if not any('short 76' in p for p in PV.check_exercise(rec(unpaid))):
        bad.append('an unpaid make-whole (76 owed) is accepted')
    lie = json.loads(json.dumps(unpaid))
    lie['net_external_transfer_atomic'], lie['owed'] = 0, {x[:8]: 0}
    if not PV.check_exercise(rec(lie)):
        bad.append('a stated owed 0 / net 0 is accepted (not recomputed)')
    wrong = json.loads(json.dumps(paid))
    wrong['owed'] = {x[:8]: 50}
    if not any('owed' in p and 'recomputed' in p for p in PV.check_exercise(rec(wrong))):
        bad.append('a wrong owed figure (paid in full) is accepted')
    r4bad = dict(r4, externals_registered=1)
    if not any('contradicts' in p for p in PV.check_exercise({'lock_exercise': {'pool_version': 4, 'locks': [], 'epochs': [], 'r4': r4bad}})):
        bad.append('an r4.ok that contradicts its own fields is accepted')
    if not PV.check_exercise({'lock_exercise': {'r4': {'label': 'ours'}}}):
        bad.append('check_exercise accepts a record without the r4 fields')
    # the cycle's makewhole on a fake cycle: pays 76 to the key that hashes to x's tag, once, never to a banned key
    C = load(over, 'cycle', 'cycle_k6')
    key = bytes(range(1, 34))
    xt = _tag(key)
    sv2 = {k.replace(x, xt): v for k, v in sv.items()}
    sv2[f'tag_{xt}'] = key.hex()
    with tempfile.TemporaryDirectory() as td:
        _ban_file(td)
        c = _fake_cycle(C, sv2, {f'm{i}': t for i, t in enumerate(ours, 1)}, [{'who': 'm1', 'amount': 5, 'tier': 2000}])
        ep = c.makewhole(7)
        ep2 = c.makewhole(7)
        G = load({}, 'gtlib', 'gtlib_k6')
        if len(c.sent) != 1:
            bad.append(f'makewhole sent {len(c.sent)} transfers for one owed epoch (want 1, then none on resume)')
        else:
            n_, p_, _ = c.sent[0]
            tr = p_['transfers'][0]
            if n_ != 'm1' or tr['amount'] != 76 or G.pool_tag(tr['destination']) != xt or G.address_key(tr['destination']) != key:
                bad.append(f'makewhole paid {tr.get("amount")} from {n_} to a key that is not the outsider\'s')
        if ep['net_external_transfer_atomic'] != 0 or ep2['paid'] != {xt[:8]: 76}:
            bad.append(f"makewhole record: net {ep['net_external_transfer_atomic']} resume paid {ep2['paid']}")
        bannedaddr = C.member_address(sv2, xt, 'sim')
        _ban_file(td, [bannedaddr])
        c3 = _fake_cycle(C, sv2, {f'm{i}': t for i, t in enumerate(ours, 1)}, [{'who': 'm1', 'amount': 5, 'tier': 2000}])
        try:
            c3.makewhole(7)
            bad.append('a banned make-whole destination was paid')
        except Exception as ex:  # noqa: BLE001
            if type(ex).__name__ != 'BannedAddress' or c3.sent:
                bad.append(f'banned destination: {type(ex).__name__}, sent {len(c3.sent)}')
    cy = text(over, 'cycle')
    for need in ("raise R4Refused('; '.join(gate['reasons']))", "self.lockex['epochs'].append(PoolCycle.makewhole_safe(self, e))", "return self.makewhole(e)",
                 "f'harness/runtime/gt_pool_lockex_{a.network}_{ts}.json'", "self.lockex['r4'] = gate"):
        if need not in cy:
            bad.append(f'cycle lacks: {need}')
    if 'r4_claim_withheld' in cy:
        bad.append('the cycle still withholds operator claims (not neutral, B1)')
    return not bad, bad or 'R4: 1 ok + 7 refusals (measured stake), verifier example 76 owed, 4 record checks, fake-cycle make-whole paid once to the tag key, banned refused'


def k7(over):
    PV = load(over, 'pv4', 'pv4_k7')
    rec = json.loads(text(over, 'rec'))
    bad = []
    p0 = PV.check_preflight(rec)
    if p0:
        bad.append(f'the committed record fails: {p0[:3]}')
    def cp():
        return json.loads(json.dumps(rec))
    t1 = cp()
    t1['storage']['lkb'] = int(t1['storage']['lkb']) + 1
    t2 = cp()
    for u in t2['unlocks']:
        if not u['ok']:
            u['ok'] = True
            u['returned'] = 1
    t3 = cp()
    for x in t3['weights']:
        if x['f'] == 25:
            x['f'] = 50
            break
    t4 = cp()          # a Lock without deposit recorded as accepted (the contract refuses it)
    t4['locks'].append({'who': 'm5', 'h': t4['locks'][-1]['h'], 'T': 2000, 'deposit': 0, 'ok': True, 's_before': 0, 'ul_before': 0,
                        's_after': 0, 'ul_after': 0, 'lkb_increment': 0})
    t5 = cp()
    t5['r4_drill']['boosted']['claims']['x1'] += 1
    t6 = cp()          # consistent figures, but the outside member is capped in both runs: no shortfall, nothing proven
    t6['r4_drill'] = {'ours': ['o1'], 'owed_atomic': 0,
                      'boosted': {'W': {'o1': 200, 'x1': 1000}, 'w': {'o1': 1, 'x1': 10}, 'P0': 1000, 'cap': 30, 'claims': {'x1': 300}},
                      'unboosted': {'W': {'o1': 100, 'x1': 1000}, 'w': {'o1': 1, 'x1': 10}, 'P0': 1000, 'cap': 30, 'claims': {'x1': 300}}}
    t7 = cp()
    t7['r4'] = {'operator_stake_with_external': 0}
    t8 = cp()
    t8['audit_input']['storage']['lkb'] = int(t8['audit_input']['storage']['lkb']) + 1
    t9 = cp()
    t9['audit_input'].pop('history')
    for why, t in (('lkb tampered', t1), ('early unlock ok', t2), ('tier factor', t3), ('a refused lock recorded ok', t4),
                   ('drill claim changed', t5), ('drill without shortfall', t6), ('r4 literal', t7),
                   ('audit-input lkb', t8), ('lock history dropped', t9)):
        if not PV.check_preflight(t):
            bad.append(f'{why} not refused')
    return not bad, bad or f"record PASS ({len(rec['locks'])} locks, {len(rec['weights'])} weight groups, drill owed {rec['r4_drill']['owed_atomic']}); 9 tampered copies refused"


def k8(over):
    v3, v4 = functions(text(over, 'v3')), functions(text(over, 'v4'))
    bad = []
    if text(over, 'v3') != (ROOT / 'gametheory/contracts/gt_pool.bas').read_text():
        bad.append('the v3 archive differs from gametheory/contracts/gt_pool.bas')
    changed = {'Initialize', 'Register', 'Lock', 'Unlock', 'credit', 'pproc', 'Late', 'Rollover', 'SweepAsset'}
    for n, b in v3.items():
        if n not in v4:
            bad.append(f'v4 drops {n}')
        elif n not in changed and v4[n] != b:
            bad.append(f'{n} differs from v3')
    # the revised v3 functions differ by exactly their named lines (the rest stays byte-identical)
    allowed = {'pproc': ['115 IF q != 112 + hvl(h) THEN GOTO 900'], 'Late': ['85 IF LOAD("rh_" + t) > h + LOAD("grace") THEN GOTO 900']}
    for n, add in allowed.items():
        if n in v3 and n in v4 and '\n'.join(x for x in v4[n].split('\n') if x not in add) != v3[n]:
            bad.append(f'{n} differs from v3 beyond the revision lines')
    extra = set(v4) - set(v3)
    if extra != {'tierf', 'hvl', 'Stage', 'ProveS', 'MakeWhole', 'ClaimMW', 'snap', 'DropStage'}:
        bad.append(f'v4 adds {sorted(extra)}')
    return not bad, bad or f'{len(v3) - len(changed)} functions byte-identical to v3'


def k9(over):
    C = load(over, 'close', 'close_k9')
    bad = []
    L, G = 400, 100
    sv3 = {'ver': '3', 'epochlen': str(L), 'grace': str(G), 'lockh': '2000', 'tag_aa': 'k1', 's_aa': '5000', 'since_aa': '1000', 'P10': '17'}
    tg = C.rollover_targets(sv3, (10 + 5) * L + G + 1, 10)        # before epoch 16 starts: from e + 6
    if sorted(tg) != list(range(16, 24)) or sum(tg.values()) != 17 or tg[16] != 17 // 8 + 17 % 8:
        bad.append(f'v3 spread targets {tg}')
    tg2 = C.rollover_targets(sv3, 30 * L + 5, 10)                 # later: from the next epoch
    if min(tg2) != 31:
        bad.append(f'late rollover starts at {min(tg2)}')
    sv4 = {'ver': '4', 'epochlen': str(L), 'grace': str(G), 'tag_aa': 'k1', 's_aa': '5000', 'since_aa': '1000', 'ul_aa': '33000'}
    if C.unlock_from(sv4, 'aa') != 33000 or C.unlock_from(sv3, 'aa') != 3000:
        bad.append(f'unlock_from v4 {C.unlock_from(sv4, "aa")} v3 {C.unlock_from(sv3, "aa")}')
    if C.precheck_unlock(sv4, 32998, 'aa', 'k1') is None or C.precheck_unlock(sv4, 33000, 'aa', 'k1') is not None:
        bad.append('v4 unlock window')
    mig = C.migration(sv3, 5000, {'aa': 'm2'})
    if not mig or mig['complete'] or mig['v3_pots_stay_in_v3'] != {'10': 17}:
        bad.append(f'migration {mig}')
    return not bad, bad or 'v3 spread targets, late start, v4 unlock at ul_, migration state'


def _pa(over):
    """pool_audit (a mutated copy too) with the tree's pool_v4 and playbook parser"""
    PA = load(over, 'pa', 'pa_k10')
    PV = load({}, 'pv4', 'pv4_k10')
    G = load({}, 'cycle', 'cycle_k10')
    PA._pv4 = lambda: PV
    PA._g = lambda: G
    return PA


def k10(over):
    PA = _pa(over)
    rec = json.loads(text({}, 'rec'))
    ai = rec['audit_input']
    blocks = {int(h): b for h, b in ai['blocks'].items()}
    gb = lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}}
    bad = []
    r = PA.audit_state(ai['storage'], int(ai['balance']), int(rec['epoch']), None, gb, history=ai['history'])
    if not r['ok'] or r['version'] != 4 or (r.get('v4') or {}).get('history') != 'replayed' or r['TW'] != rec['storage']['TW']:
        bad.append(f"the sim epoch: ok {r['ok']} v{r['version']} TW {r['TW']} problems {r['problems'][:2]}")
    h2 = json.loads(json.dumps(ai['history']))
    lk = [x for x in h2['events'] if x['kind'] == 'lock' and x['T'] == 128000][0]
    h2['events'].append({'member': lk['member'], 'h': lk['h'] + 5, 'kind': 'unlock'})
    r2 = PA.audit_state(ai['storage'], int(ai['balance']), int(rec['epoch']), None, gb, history=h2)
    if not any('before ul' in p for p in r2['problems']):
        bad.append('an Unlock before ul in the history is not refused')
    st = dict(ai['storage'], lkb=int(ai['storage']['lkb']) + 1)
    r3 = PA.audit_state(st, int(ai['balance']), int(rec['epoch']), None, gb, history=ai['history'])
    if not any('lkb' in p for p in r3['problems']):
        bad.append('an lkb one off is not refused')
    return not bad, bad or f"v4 audit PASS (proven {r['proven']}, TW {r['TW']}, lkb replayed); early Unlock and lkb + 1 refused"


_FAKE_E = """
LOCK_TIERS = {'v3': ((2000, 100),)%(v4)s}
def tier_max(remaining, tiers):
    if remaining <= 0:
        return 0
    return max([b for blocks, b in tiers if remaining >= blocks%(off)s] or [0])
def lock_tier_table_bound(tiers):
    return {'ok': all(b <= 100 for _, b in tiers)}
def lock_leverage(tables=None, **kw):
    return {'rows': [{'S': 100000}]}
def analyse(seed, params):
    return {'checks': [{'check': '[lock_tier_transfer_bound] x', 'ok': True}, {'check': '[lock_leverage] y', 'ok': %(gate)s}]}
"""


def k11(over):
    PV = load(over, 'pv4', 'pv4_k11')
    bad = []
    with tempfile.TemporaryDirectory() as td:
        rt = Path(td) / 'rt'
        rt.mkdir()
        (rt / 'gt_pool_v4_S_20261120.json').write_text(json.dumps({'S': 100000}))
        sz = Path(td) / 'sz.json'
        sz.write_text(json.dumps({'surplus_atomic': 250000}))
        def fake(name, v4=", 'v4': ((1, 25),)", off='', gate='True', body=None):
            f = Path(td) / f'{name}.py'
            f.write_text(body if body is not None else _FAKE_E % {'v4': v4, 'off': off, 'gate': gate})
            return str(f)
        cases = [('good', fake('good'), str(sz), 'PASS'),
                 ('tier_max off by one', fake('off', off=' + 1'), str(sz), 'FAIL'),
                 ('a lock gate fails', fake('gate', gate='False'), str(sz), 'FAIL'),
                 ('no v4 LOCK_TIERS', fake('nov4', v4=''), str(sz), 'PENDING'),
                 ('no lock gates', fake('none', body='def analyse(seed, params):\n    return {"checks": []}\n'), str(sz), 'PENDING'),
                 ('no surplus', fake('good2'), str(Path(td) / 'missing.json'), 'PENDING')]
        for why, e, s_, want in cases:
            got = PV.integration(e, s_, rt=rt)['status']
            if got != want:
                bad.append(f'{why}: {got} (want {want})')
    return not bad, bad or f'integration: {len(cases)} fake-econsim cases decided PASS / FAIL / PENDING as required'


def k12(over):
    C = load(over, 'cycle', 'cycle_k12')
    G = load({}, 'gtlib', 'gtlib_k12')
    bad = []
    key = bytes(range(7, 40))
    t = _tag(key)
    for net, hrp in (('mainnet', 'dero1'), ('sim', 'deto1')):
        a = C.member_address({f'tag_{t}': key.hex()}, t, net)
        if not a.startswith(hrp) or G.address_key(a) != key or G.pool_tag(a) != t:
            bad.append(f'{net}: {a[:6]}... does not round-trip to the key / tag')
    try:
        C.member_address({f'tag_{t}': bytes(range(8, 41)).hex()}, t, 'sim')
        bad.append('a stored key that does not hash to the tag was accepted')
    except ValueError:
        pass
    return not bad, bad or 'mainnet and sim addresses round-trip to the stored key and its tag; a mismatched key refused'


def k13(over):
    PV = load(over, 'pv4', 'pv4_k13')
    C = load(over, 'cycle', 'cycle_k13')
    bad = []
    ours = [f'aaaa000{i}bbbbbbbb' for i in range(1, 6)]
    key = bytes(range(1, 34))
    xt = _tag(key)
    sv = {'ver': '4', 'cap': '30', 'P7': '1000', f'tag_{xt}': key.hex(), **{f's_{t}': '100000' for t in ours}}
    for t in ours:
        sv[f'W7_{t}'], sv[f'w7_{t}'] = '200', '1'
    sv[f'W7_{xt}'], sv[f'w7_{xt}'] = '100', '1'
    ext0 = {'contracts': [{'contract': 'pool', 'scid': 'aaaaaaaaaaaa', 'totals': {'external': {'accounts': 0}}}]}
    r4 = PV.r4_gate(5, 'm1', ext0, {'surplus_atomic': 9}, {f'tag_{t}': 'k' for t in ours}, ours, range(1), tier=2000)

    def rec(ep):
        return {'lock_exercise': {'pool_version': 4, 'locks': [{'who': 'm1', 'amount': 5, 'tier': 2000}], 'epochs': [ep],
                                  'neutrality': PV.summarize([ep]), 'r4': r4}}
    with tempfile.TemporaryDirectory() as td:
        _ban_file(td)
        live = dict(sv)
        c = _fake_cycle(C, live, {f'm{i}': t for i, t in enumerate(ours, 1)}, [{'who': 'm1', 'amount': 5, 'tier': 2000}], version=4)
        c.vars = lambda key: (dict(live), 0)
        ep = c.makewhole(7)
        if c.sent:
            bad.append(f'v4 makewhole sent {len(c.sent)} private transfer(s)')
        mw = [x for x in c.calls if x[2] == 'MakeWhole']
        if len(mw) != 1 or mw[0][0] != 'm1' or mw[0][4] != 76 or {a['name']: a['value'] for a in mw[0][3]} != {'e': 7, 'x': xt}:
            bad.append(f'v4 makewhole calls {c.calls} (want one MakeWhole(7, x) of 76 from m1)')
        if (ep.get('escrow') or {}).get(xt[:8]) != {'mw': 76, 'mp': 0}:
            bad.append(f"the epoch record does not carry the escrow from storage: {ep.get('escrow')}")
        P = PV.check_exercise(rec(ep))
        if P:
            bad.append(f'a v4 escrow make-whole is refused: {P}')
        # a stated payment above the escrow, and a v4 epoch without escrow figures
        over_ = json.loads(json.dumps(ep))
        over_['escrow'][xt[:8]]['mw'] = 40
        if not any('short 36' in p for p in PV.check_exercise(rec(over_))):
            bad.append('a v4 make-whole stated above the on-chain escrow is accepted')
        none_ = json.loads(json.dumps(ep))
        none_['escrow'] = None
        if not any('without its escrow' in p for p in PV.check_exercise(rec(none_))):
            bad.append('a v4 epoch without escrow figures is accepted')
        # v3: the private transfer, unchanged
        c3 = _fake_cycle(C, dict(sv), {f'm{i}': t for i, t in enumerate(ours, 1)}, [{'who': 'm1', 'amount': 5, 'tier': 2000}], version=3)
        c3.makewhole(7)
        if len(c3.sent) != 1 or [x for x in c3.calls if x[2] == 'MakeWhole']:
            bad.append('the v3 make-whole path changed')
    fn = functions(text(over, 'v4'))
    mwf, cl = lines(fn.get('MakeWhole', '')), lines(fn.get('ClaimMW', ''))
    if 'IF EXISTS("W" + k) == 0 THEN GOTO 900' not in mwf.values() or 'IF DEROVALUE() == 0 THEN GOTO 900' not in mwf.values():
        bad.append('MakeWhole does not require a deposit for a credited (e, tag)')
    need = ['IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900', 'LET a = LOAD("mw" + k) - LOAD("mp" + k)', 'STORE("mp" + k, LOAD("mw" + k))',
            'SEND_DERO_TO_ADDRESS(SIGNER(), a)']
    st = list(cl.values())
    if any(x not in st for x in need) or st.index('STORE("mp" + k, LOAD("mw" + k))') > st.index('SEND_DERO_TO_ADDRESS(SIGNER(), a)'):
        bad.append('ClaimMW does not pay the tag key mw - mp after booking it')
    return not bad, bad or 'v4 make-whole = one MakeWhole(7, x) of 76 (no private transfer), escrow in the record, 2 bad records refused, v3 path unchanged'


def _varint_len(h):
    n = 1
    while h >= 0x80:
        h >>= 7
        n += 1
    return n


def k14(over):
    bad = []
    fn = functions(text(over, 'v4'))
    for h in (0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456, 7928000, 2 ** 35 - 1):
        env = {'h': h}
        got = run_fn(fn.get('hvl', ''), env)
        if got != _varint_len(h):
            bad.append(f'hvl({h}) = {got}, varint length {_varint_len(h)}')
    pp = lines(fn.get('pproc', ''))
    if pp.get(115) != 'IF q != 112 + hvl(h) THEN GOTO 900' or not (110 < 115 < min(k for k, v in pp.items() if 'credit(' in v)):
        bad.append('pproc has no start anchor before its credits')
    C = load(over, 'cycle', 'cycle_k14')
    rec = json.loads(text({}, 'rec'))
    blocks = rec['audit_input']['blocks']
    h0 = sorted(blocks, key=int)[0]
    b = blocks[h0]
    try:
        C.parse_block(b['blob'], int(b['txcount']), 10, h=int(h0))
    except Exception as ex:  # noqa: BLE001
        bad.append(f'the true layout refused with h: {ex}')
    for wrong in (int(h0) + 2 ** 21, 100):        # another varint length: the anchor must move
        try:
            C.parse_block(b['blob'], int(b['txcount']), 10, h=wrong)
            bad.append(f'parse_block accepted the block at h {wrong} (varint length {_varint_len(wrong)})')
        except ValueError:
            pass
    try:
        C.parse_block(b['blob'], int(b['txcount']), 10)
    except Exception as ex:  # noqa: BLE001
        bad.append(f'the v3 call (no h) changed: {ex}')
    PA = _pa(over)
    PA._g = lambda: C
    ai = json.loads(json.dumps(rec['audit_input']))
    raw = bytes.fromhex(ai['blocks'][h0]['blob'])
    ai['blocks'][h0]['blob'] = (raw[:10] + bytes([0x80]) + raw[10:]).hex()      # a byte shifts the layout by one
    res = PA.audit_state(ai['storage'], int(ai.get('balance', 0)), int(ai['epoch']), None,
                         lambda h: {'blob': ai['blocks'][str(h)]['blob'] if str(h) in ai['blocks'] else ai['blocks'][h]['blob'],
                                    'block_header': {'txcount': (ai['blocks'].get(str(h)) or ai['blocks'][h])['txcount']}},
                         history=ai.get('history'))
    if res['ok'] or not any('start anchor' in p for p in res['problems']):
        bad.append(f"pool_audit v4 did not FAIL a shifted layout: {res['problems'][:2]}")
    return not bad, bad or 'hvl = varint length at 12 boundaries; pproc anchors before crediting; parse_block(h=) and pool_audit v4 refuse a moved layout'


def k15(over):
    bad = []
    fn = functions(text(over, 'v4'))
    ro = lines(fn.get('Rollover', ''))
    if ro.get(70) != 'LET s = e + 6' or ro.get(75) != 'IF BLOCK_HEIGHT() < (e + 7) * LOAD("epochlen") + LOAD("grace") THEN GOTO 80' or ro.get(77) != 'LET s = cur + 1':
        bad.append(f'Rollover window lines {ro.get(70)} / {ro.get(75)} / {ro.get(77)}')
    C = load(over, 'close', 'close_k15')
    L, G, e = 400, 100, 10
    sv4 = {'ver': '4', 'epochlen': str(L), 'grace': str(G), f'P{e}': '17'}
    sv3 = dict(sv4, ver='3', lockh='2000')
    for bh, w3, w4 in (((e + 5) * L + G, e + 6, e + 6), ((e + 6) * L + 5, e + 7, e + 6), ((e + 7) * L + G - 1, e + 8, e + 6),
                       ((e + 7) * L + G, e + 8, e + 8), ((e + 9) * L + 3, e + 10, e + 10)):
        g3, g4 = min(C.rollover_targets(sv3, bh, e)), min(C.rollover_targets(sv4, bh, e))
        if (g3, g4) != (w3, w4):
            bad.append(f'rollover at {bh}: v3 from {g3} (want {w3}), v4 from {g4} (want {w4})')
    la = lines(fn.get('Late', ''))
    if la.get(85) != 'IF LOAD("rh_" + t) > h + LOAD("grace") THEN GOTO 900':
        bad.append('Late has no registration bound')
    if lines(fn.get('Register', '')).get(87) != 'STORE("rh_" + t, BLOCK_HEIGHT())':
        bad.append('Register does not store rh_')
    sw = fn.get('SweepAsset', '')
    if 'SEND_ASSET_TO_ADDRESS(r, amt, a)' not in sw or 'LET r = ADDRESS_RAW(to)' not in sw or 'SEND_ASSET_TO_ADDRESS(SIGNER()' in sw \
            or 'IF IS_ADDRESS_VALID(r) == 0 THEN GOTO 900' not in sw:
        bad.append('SweepAsset does not pay the named valid address')
    return not bad, bad or 'v4 Rollover window = planner (5 heights, v3 unchanged); Late bound rh_ <= h + grace; SweepAsset to ADDRESS_RAW(to)'


def k16(over):
    bad = []
    C = load(over, 'cycle', 'cycle_k16')
    raw = bytes(range(256)) * 60 + b'\x07' * 13
    calls = C.stage_calls(7000, 450, raw.hex(), 'ProveParent')
    st = [a for e, a in calls if e == 'Stage']
    joined = b''.join(bytes.fromhex({x['name']: x['value'] for x in a}['hx']) for a in st)
    last = {x['name']: x['value'] for x in calls[-1][1]}
    if joined != raw or any(len(bytes.fromhex({x['name']: x['value'] for x in a}['hx'])) > 6000 for a in st):
        bad.append('the staged parts do not join back to the block in parts of <= 6,000 bytes')
    if [{x['name']: x['value'] for x in a}['i'] for a in st] != list(range(len(st))):
        bad.append('stage indices not 0..n-1')
    if calls[-1][0] != 'ProveS' or last != {'h': 7000, 'ntx': 450, 'n': len(st), 'par': 1}:
        bad.append(f'the last staged call {calls[-1][0]} {last}')
    if {x['name']: x['value'] for x in C.stage_calls(7000, 450, raw.hex(), 'ProveBlock')[-1][1]}['par'] != 0:
        bad.append('a ProveBlock stages with par 1')
    try:
        C.stage_calls(1, 1, (b'\0' * (6000 * 64 + 1)).hex(), 'ProveBlock')
        bad.append('more than 64 parts accepted')
    except ValueError:
        pass
    for ver, ntx, want in ((4, 450, True), (4, 280, False), (3, 450, False)):
        c = _fake_cycle(C, {'pr7000': '1'}, {}, [], version=ver)
        c.daemon = lambda m, p=None: _sc_at(p) if m == 'DERO.GetSC' else {'blob': raw.hex(), 'block_header': {'txcount': ntx}}
        c.run.state['scids'] = {'pool': 'ab' * 32}
        c.a = type('A', (), {'network': 'sim', 'chunks': False})()
        c.ver, c.fees, c.proofs, c.proven = ver, [], [], set()
        c.gas_estimate = lambda n, scid, p: {'gasstorage': 100}
        c.balance = lambda n: 0
        c.fee_of = lambda n, txid: 1
        # R34d audit round 2 R2-A: prove_call re-reads pr<h> before every Stage (stage_stop), so pr<h> appears only
        # once the proof has been sent (as on the chain)
        c.vars = lambda key, c=c: ({'pr7000': '1'} if c.sent else {}, 0)
        c.prove_call('m1', 'ProveBlock', 7000)
        staged = any(x[2] == 'Stage' for x in c.calls)
        sent = c.sent[-1][1]['sc_rpc'][0]['value'] if c.sent else None
        if staged != want or (want and sent != 'ProveS') or (not want and sent != 'ProveBlock'):
            bad.append(f'v{ver} {ntx} txs: staged {staged}, proof entry {sent}')
    fn = functions(text(over, 'v4'))
    if 'STORE("x" + ITOA(h) + "_" + mytag() + "_" + ITOA(i), HEXDECODE(hx))' not in fn.get('Stage', '') \
            or 'LET k = "x" + ITOA(h) + "_" + mytag() + "_"' not in fn.get('ProveS', '') or 'IF i >= 64 THEN GOTO 900' not in fn.get('Stage', ''):
        bad.append("Stage / ProveS do not key the parts by the caller's tag")
    if 'IF pproc(h, b, ntx, id) != 0 THEN GOTO 900' not in fn.get('ProveS', ''):
        bad.append('ProveS does not run pproc')
    return not bad, bad or 'stage_calls joins back, <= 6,000-byte parts, ProveS last (par by entry), > 64 refused; v4 stages > 280 txs, v3 never'


def _k17_timeline(over):
    """[(label, source weight, rule weight, at-block weight)] over one member's timeline, Lock/Unlock/credit evaluated
    from the source and the rule from pool_v4 (snap_state over the replayed sequence)"""
    PV = load(over, 'pv4', 'pv4_k17')
    fn = functions(text(over, 'v4'))
    store = {'s_': 0, 'ul_': 0, 'since_': 0, 'stk': 0, 'lkb': 0, 'epochlen': 400, 'S': 100000, 'rh_': 0, 'grace': 100}
    seq, out = [], []

    def lock(bh, v, T):
        env = {'_store': store, '_value': v, '_bh': bh, 'T': T}
        if run_fn(fn['Lock'], env, fn) != 0:
            raise ValueError(f'Lock at {bh} refused')
        seq.append((bh, store['s_'], bh, store['ul_']))

    def unlock(bh):
        env = {'_store': store, '_value': 0, '_bh': bh}
        if run_fn(fn['Unlock'], env, fn) != 0:
            raise ValueError(f'Unlock at {bh} refused')
        seq.append((bh, 0, bh, store['ul_']))

    def credit(label, h, H):
        env = run_fn(fn['credit'], {'_store': store, 'h': h}, fn, stop=120)
        sn, ab = PV.snap_state(seq, h, H), PV.at_block(seq, h)
        out.append((label, env['wt'], PV.weight(sn[0], 100000, sn[1], sn[2], h, 400), PV.weight(ab[0], 100000, ab[1], ab[2], h, 400)))

    lock(1000, 100000, 128000)
    credit('matured block, no change', 1500, 1500)
    lock(1501, 1, 2000)
    credit('a 1-atomic top-up after the block', 1500, 1502)
    credit('a block mined after the top-up (maturity restart)', 1600, 1602)
    lock(2001, 1, 2000)
    lock(2001, 1, 2000)
    credit('two Locks in ONE block after the block', 2000, 2002)
    lock(2501, 1, 2000)
    lock(2600, 1, 2000)
    credit('L8: a second lock-change block', 2500, 2601)
    credit('an Unlock-free matured block', 3100, 3101)
    unlock(129000)
    credit('a boosted block proven after the Unlock', 128990, 129001)
    return out


def k17(over):
    bad = []
    try:
        tl = _k17_timeline(over)
    except (ValueError, KeyError) as ex:
        return False, [f'timeline not evaluable: {ex}']
    want = {'matured block, no change': 200, 'a 1-atomic top-up after the block': 200,
            'a block mined after the top-up (maturity restart)': 100, 'two Locks in ONE block after the block': 200,
            'L8: a second lock-change block': 100, 'an Unlock-free matured block': 200,
            'a boosted block proven after the Unlock': 125}
    for label, src, rule, ab in tl:
        if src != rule or src > ab or src != want[label]:
            bad.append(f'{label}: source {src}, rule {rule}, at-block {ab}, want {want[label]}')
    PV = load(over, 'pv4', 'pv4_k17r')
    rec = json.loads(text({}, 'rec'))
    if PV.check_preflight(rec):
        bad.append(f'the committed record fails: {PV.check_preflight(rec)[:2]}')
    t1 = json.loads(json.dumps(rec))
    for x in t1['weights']:
        x.pop('ph', None)
    if not PV.check_preflight(t1):
        bad.append('a record without proof heights passes')
    # synthetic sequences: a member that changed its lock in two blocks after h (contract: 100, at-block 200), one
    # top-up after h (200 exact), and a weight above the at-block weight
    sq = {'a': [(1000, 100000, 1000, 129000), (1501, 100001, 1501, 129000), (1600, 100002, 1600, 129000)],
          'b': [(1000, 100000, 1000, 129000), (1501, 100001, 1501, 129000)]}
    for ws, ok, why in (([{'who': 'a', 'h': 1500, 'ph': 1601, 'wt': 100}, {'who': 'b', 'h': 1500, 'ph': 1502, 'wt': 200}], True, 'the contract weights'),
                        ([{'who': 'a', 'h': 1500, 'ph': 1601, 'wt': 200}], False, 'L8: the at-block weight where the contract gives 100'),
                        ([{'who': 'b', 'h': 1500, 'ph': 1502, 'wt': 100}], False, 'the pre-fix proof-time weight'),
                        ([{'who': 'b', 'h': 1600, 'ph': 1602, 'wt': 200}], False, 'a weight above the at-block weight')):
        if (not PV.replay_weight_problems(sq, ws, 100000, 400)) != ok:
            bad.append(f'replay_weight_problems: {why} {"refused" if ok else "accepted"}')
    # the pre-fix contract weighed a block proven after its member's top-up unboosted: the rule must not
    seq = [(1000, 100000, 1000, 129000), (1501, 100001, 1501, 129000)]
    sn = PV.snap_state(seq, 1500, 1502)
    if PV.weight(sn[0], 100000, sn[1], sn[2], 1500, 400) != 200:
        bad.append('snap_state weighs the pre-fix proof-time state')
    return not bad, bad or f'{len(tl)} timeline credits evaluated from the source = snap_state rule, never above at-block (L8 = 100); record PASS, a record without ph refused'


def k18(over):
    bad = []
    fn = functions(text(over, 'v4'))
    ds = lines(fn.get('DropStage', ''))
    st = list(ds.values())
    if 'IF DEROVALUE() != 0 THEN GOTO 900' not in st or 'LET k = "x" + ITOA(h) + "_" + mytag() + "_" + ITOA(i)' not in st \
            or 'IF EXISTS(k) == 0 THEN GOTO 900' not in st or 'DELETE(k)' not in st or 'IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900' not in st:
        bad.append(f'DropStage does not delete only the caller\'s own existing part: {st}')
    if any('DELETE(' in b for n, b in fn.items() if n not in ('DropStage', 'ProveS')):
        bad.append('another function deletes storage')
    C = load(over, 'cycle', 'cycle_k18')
    sv = {'pr7000': '1', 'x7000_aa_0': 'q', 'x7000_aa_63': 'q', 'x7000_bb_0': 'q', 'x7001_aa_0': 'q', 'x7000_aa': 'q'}
    got = [(e, {x['name']: x['value'] for x in a}) for e, a in C.stage_leftovers(sv, 'aa')]
    if got != [('DropStage', {'h': 7000, 'i': 0}), ('DropStage', {'h': 7000, 'i': 63})]:
        bad.append(f'stage_leftovers {got}')
    raw = bytes(range(256)) * 60
    c = _fake_cycle(C, sv, {'m1': 'aa'}, [], version=4)
    c.daemon = lambda m, p=None: _sc_at(p) if m == 'DERO.GetSC' else {'blob': raw.hex(), 'block_header': {'txcount': 450}}
    c.run.state['scids'] = {'pool': 'ab' * 32}
    c.a = type('A', (), {'network': 'sim', 'chunks': False})()
    c.ver, c.fees, c.proofs, c.proven = 4, [], [], set()
    c.gas_estimate = lambda n, scid, p: {'gasstorage': 100}
    c.balance = lambda n: 0
    c.fee_of = lambda n, txid: 1
    c.vars = lambda key: ({**sv, **({'pr7002': '1'} if c.sent else {})}, 0)    # R2-A: pr<h> once the proof was sent
    c.prove_call('m1', 'ProveBlock', 7002)
    ents = [x[2] for x in c.calls]
    if ents[:2] != ['DropStage', 'DropStage'] or 'Stage' not in ents:
        bad.append(f'prove_call does not drop the leftovers before staging: {ents[:4]}')
    return not bad, bad or "DropStage deletes only the caller's existing part; stage_leftovers = 2 own parts at proven heights; prove_call drops them first"


def k19(over):
    bad = []
    fn = functions(text(over, 'v4'))
    ini = fn.get('Initialize', '')
    for S, ok in ((1, False), (24999, False), (25000, True), (10000000000000, True), (10000000000001, False)):
        env = {'_store': {}, '_value': 0, '_bh': 1, 'S': S}
        try:
            r = run_fn('\n'.join(x for x in ini.split('\n') if 'STORE(' not in x), env)
        except ValueError as ex:
            bad.append(f'Initialize not evaluable: {ex}')
            break
        if (r == 0) != ok:
            bad.append(f'Initialize(S = {S}) returns {r}')
    # AP1-05: the deposit caps are written without a wrapping sum
    if '62 IF DEROVALUE() > 10000000000000 - s THEN GOTO 900' not in fn.get('Lock', '') \
            or '70 IF DEROVALUE() > 10000000000000 - LOAD("mw" + k) THEN GOTO 900' not in fn.get('MakeWhole', ''):
        bad.append('the Lock / MakeWhole cap check is not the non-wrapping form (AP1-05)')
    if re.search(r'\+ DEROVALUE\(\) >', text(over, 'v4')):
        bad.append('a cap check adds DEROVALUE() (it can wrap)')
    C = load(over, 'cycle', 'cycle_k19')
    for S, ok in ((1, False), (24999, False), (25000, True)):
        try:
            C.install_args(4, S, None, 'sim')
            got = True
        except ValueError:
            got = False
        if got != ok:
            bad.append(f'install_args(S = {S}) accepted {got}')
    return not bad, bad or 'Initialize refuses S 1 / 24,999 / 10^13 + 1 and accepts 25,000 / 10^13; install_args the same'


def k20(over):
    bad = []
    PV = load(over, 'pv4', 'pv4_k20')
    sv = {'epochlen': '400', 'grace': '100', 'since_aa': '1501', 'b1500': 'x', 'b1501': 'x', 'b1400': 'x', 'pr1400': '1', 'b1300': 'x',
          'tip1451': 'y', 'b1600': 'x', 'since_bb': '0'}
    if PV.l8_pending(sv, 'aa', 1650) != [1300, 1450, 1500, 1501]:
        bad.append(f"l8_pending {PV.l8_pending(sv, 'aa', 1650)}")
    if PV.l8_pending(sv, 'aa', 1700) != [] or PV.l8_pending(sv, 'bb', 1650) != []:
        bad.append('l8_pending lists a closed window or a member that never locked')
    C = load(over, 'close', 'close_k20')
    C._pool_v4 = lambda: PV
    v4 = {**sv, 'ver': '4', 'tag_aa': 'k1', 's_aa': '5', 'ul_aa': '1600'}
    if C.precheck_unlock(v4, 1650, 'aa', 'k1') is None:
        bad.append('a v4 Unlock with pending provable heights is not deferred')
    if C.precheck_unlock({**v4, 'pr1300': '1', 'pr1450': '1', 'pr1500': '1', 'pr1501': '1'}, 1650, 'aa', 'k1') is not None:
        bad.append('a v4 Unlock without pending heights is deferred')
    return not bad, bad or 'l8_pending = the provable unproven heights <= since_; a v4 Unlock waits for them'


def k21(over):
    bad = []
    fn = functions(text(over, 'v4'))
    cr = fn.get('credit', '')
    if lines(cr).get(35) != 'IF LOAD("rh_" + f) > h + LOAD("grace") THEN GOTO 200':
        bad.append(f'credit line 35 is not the registration bound: {lines(cr).get(35)}')
    h = 8020
    for reg, want in ((h + 100, 100), (h + 101, None), (h - 5, 100), (h + 300, None)):
        store = {'s_': 0, 'ul_': 0, 'since_': 0, 'epochlen': 400, 'S': 100000, 'rh_': reg, 'grace': 100}
        try:
            env = run_fn(cr, {'_store': store, 'h': h}, fn, stop=120)
        except ValueError as ex:
            bad.append(f'credit not evaluable: {ex}')
            break
        if env.get('wt') != want:
            bad.append(f'credit of h {h} for a tag registered at {reg}: wt {env.get("wt")} (want {want})')
    PV = load(over, 'pv4', 'pv4_k21')
    if not PV.registered_by(h + 100, h, 100) or PV.registered_by(h + 101, h, 100):
        bad.append('registered_by boundary')
    rec = json.loads(text({}, 'rec'))
    if PV.check_preflight(rec):
        bad.append(f'the committed record fails: {PV.check_preflight(rec)[:2]}')
    t1 = json.loads(json.dumps(rec))
    who = t1['weights'][0]['who']
    t1['members'][who]['rh'] = int(t1['weights'][0]['h']) + 101
    if not any('AP2-01' in p and 'registered at' in p for p in PV.check_preflight(t1)):
        bad.append('a weight of a member registered after h + grace passes check_preflight')
    t2 = json.loads(json.dumps(rec))
    t2['members'][who].pop('rh', None)
    if not any('no registration height' in p for p in PV.check_preflight(t2)):
        bad.append('a member record without rh passes')
    PA = _pa(over)
    ai = rec['audit_input']
    blocks = {int(k): b for k, b in ai['blocks'].items()}
    gb = lambda x: {'blob': blocks[x]['blob'], 'block_header': {'txcount': blocks[x]['txcount']}}
    st = ai['storage']
    tag = sorted(k[4:] for k in st if k.startswith('tag_') and int(st.get(f'W{rec["epoch"]}_{k[4:]}', 0) or 0))[0]
    h0 = min(int(k) for k in blocks)
    late = dict(st, **{f'rh_{tag}': h0 + 101})
    r = PA.audit_state(late, int(ai['balance']), int(rec['epoch']), None, gb, history=ai['history'])
    if r['ok'] or not any(f'tag {tag}' in p for p in r['problems']):
        bad.append(f'pool_audit accepts storage that credits a tag registered after h + grace: {r["problems"][:2]}')
    lt = dict(late, **{f'l{h0}_{tag}': 1})
    r2 = PA.audit_state(lt, int(ai['balance']), int(rec['epoch']), None, gb, history=ai['history'])
    if not any('AP2-01: Late credit' in p for p in r2['problems']):
        bad.append('pool_audit accepts a Late credit of a registration after h + grace')
    return not bad, bad or 'credit line 35 evaluated: h + grace credited, h + grace + 1 refused; registered_by, check_preflight and pool_audit apply the same bound'


def k22(over):
    bad = []
    PV = load(over, 'pv4', 'pv4_k22')
    sv = {'epochlen': '400', 'K': '8', 'W7_xx': '100', 'mw7_xx': '0'}
    for args, ok, why in (((sv, 'Fund', 4000, 10), True, 'Fund in the current epoch'),
                          ((sv, 'Fund', 4000, 18), True, 'Fund K ahead'),
                          ((sv, 'Fund', 4000, 9), False, 'Fund of a past epoch'),
                          ((sv, 'Fund', 4000, 19), False, 'Fund beyond K'),
                          ((sv, 'Fund', 4385, 10), False, 'Fund inside the inclusion margin of the epoch end')):
        if (not PV.deposit_precheck(*args, amount=5)) != ok:
            bad.append(f'deposit_precheck: {why} {"refused" if ok else "accepted"}')
    if not PV.deposit_precheck(sv, 'Fund', 4000, 10, amount=0):
        bad.append('a Fund without a deposit accepted')
    if not any('anonymous' in p for p in PV.deposit_precheck(sv, 'Fund', 4000, 9, amount=5, ringsize=16)):
        bad.append('the anonymous-revert loss (L12) is not named')
    for kw, ok, why in ((dict(x='xx', amount=76, owed=76), True, 'the owed make-whole'),
                        (dict(x='yy', amount=76, owed=76), False, 'an uncredited tag'),
                        (dict(x='xx', amount=80, owed=76), False, 'more than owed'),
                        (dict(x='xx', amount=76, owed=0), False, 'nothing owed'),
                        (dict(x='xx', amount=76, owed=None), False, 'owed unknown')):
        if (not PV.deposit_precheck(sv, 'MakeWhole', 4000, 7, **kw)) != ok:
            bad.append(f'deposit_precheck MakeWhole: {why} {"refused" if ok else "accepted"}')
    if not any('nothing owed' in p for p in PV.deposit_precheck(sv, 'MakeWhole', 4000, 7, x='xx', amount=76, owed=0)):
        bad.append('a make-whole with nothing owed is not named as such (L11: it could never be returned)')
    if not PV.deposit_precheck(dict(sv, mw7_xx=str(10 ** 13 - 10)), 'MakeWhole', 4000, 7, x='xx', amount=76, owed=76):
        bad.append('a MakeWhole past 10^13 accepted')
    # the cycle's makewhole(): a deposit the pre-check refuses is never sent
    C = load(over, 'cycle', 'cycle_k22')
    C._pool_v4 = lambda: PV
    ours = [f'aaaa000{i}bbbbbbbb' for i in range(1, 6)]
    key = bytes(range(1, 34))
    xt = _tag(key)
    # R34d audit round 2 R2-C: makewhole sends only owed - mw, and mw >= owed reads as already deposited; so the 10^13
    # refusal is exercised with an owed above mw (a forged pot of 10^15: owed ~7.6 x 10^13) and mw 10 below 10^13
    live = {'ver': '4', 'cap': '30', 'P7': str(10 ** 15), f'tag_{xt}': key.hex(), f'mw7_{xt}': str(10 ** 13 - 10), **{f's_{t}': '100000' for t in ours}}
    for t in ours:
        live[f'W7_{t}'], live[f'w7_{t}'] = '200', '1'
    live[f'W7_{xt}'], live[f'w7_{xt}'] = '100', '1'
    with tempfile.TemporaryDirectory() as td:
        _ban_file(td)
        c = _fake_cycle(C, live, {f'm{i}': t for i, t in enumerate(ours, 1)}, [{'who': 'm1', 'amount': 5, 'tier': 2000}], version=4)
        c.vars = lambda key: (dict(live), 0)
        c.makewhole(7)
        if [x for x in c.calls if x[2] == 'MakeWhole'] or not any(k == 'makewhole_refused' for k, _ in c.events):
            bad.append(f'makewhole sent a deposit the pre-check refuses: {[x[2] for x in c.calls]}')
    for key_, pre, call in (('cycle', "deposit_precheck(c.vars('pool')[0], 'Fund'", "c.call(c.names[0], 'pool', 'Fund'"),
                            ('close', "deposit_precheck(self.vars('pool')[0], 'Fund'", "self.call(m, 'pool', 'Fund'")):
        t = text(over, key_)
        i, j = t.find(pre), t.find(call)
        if i < 0 or j < 0 or not 0 < j - i < 800:
            bad.append(f'{key_}: no Fund pre-check before the v4 Fund call')
    return not bad, bad or 'deposit_precheck: 5 Fund windows + no-deposit + anonymous note, 5 make-whole cases + 10^13; makewhole() refuses; cycle and close pre-check Fund'


KATS = [('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6), ('K7', k7), ('K8', k8), ('K9', k9),
        ('K10', k10), ('K11', k11), ('K12', k12), ('K13', k13), ('K14', k14), ('K15', k15), ('K16', k16),
        ('K17', k17), ('K18', k18), ('K19', k19), ('K20', k20), ('K21', k21), ('K22', k22)]
MUTATIONS = [  # (KAT, file key, old, new, what)
    ('K1', 'v4', '195 STORE("outC", LOAD("outC") + amt)\n', '195 STORE("outC", LOAD("outC") + amt)\n196 STORE("burned", LOAD("burned") + 1)\n', 'Claim burns'),
    ('K1', 'v4', '105 STORE("stk", LOAD("stk") - s)\n', '105 STORE("stk", LOAD("stk") - s)\n107 inflow(0, 0, "Ff")\n', 'Unlock calls inflow'),
    ('K2', 'v4', '110 SEND_DERO_TO_ADDRESS(SIGNER(), s)\n120 RETURN 0\n900 RETURN 1\nEnd Function\n\nFunction snap',
     '110 SEND_DERO_TO_ADDRESS(LOAD("owner"), s)\n120 RETURN 0\n900 RETURN 1\nEnd Function\n\nFunction snap', 'Unlock pays the owner'),
    ('K2', 'v4', '60 IF a == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900\n', '', 'SweepAsset may send DERO'),
    ('K3', 'v4', '10 IF u <= h THEN GOTO 90\n', '10 IF u < h THEN GOTO 90\n', 'f > 0 at h == ul'),
    ('K3', 'v4', '20 IF u - h > 32000 THEN GOTO 60\n', '20 IF u - h >= 32000 THEN GOTO 60\n', 'a tier boundary off by one'),
    ('K3', 'v4', '110 LET wt = wt + s * tierf(LOAD(p + "ul_" + f), h) / 100\n', '110 LET wt = wt + s\n', 'credit ignores the commitment (v3 boost)'),
    ('K3', 'pv4', '    if r > 8000:\n        return 75\n', '    if r > 8000:\n        return 70\n', 'the reference rule drifts from the source'),
    ('K4', 'v4', '72 IF u >= h + T THEN GOTO 76\n', '', 'a top-up shortens the commitment'),
    ('K4', 'v4', '50 STORE("since_" + t, h)\n', '', 'a top-up keeps the old maturity'),
    ('K4', 'v4', '79 snap(t, h)\n', '', 'Lock takes no snapshot (and keeps the old maturity)'),
    ('K4', 'v4', '90 IF BLOCK_HEIGHT() < LOAD("ul_" + t) THEN GOTO 900\n', '90 IF BLOCK_HEIGHT() < LOAD("since_" + t) THEN GOTO 900\n', 'Unlock before ul'),
    ('K5', 'cap', '"r34/gt_pool_v4.bas": 18500, "r34/gt_pool_v3.bas"', '"r34/gt_pool_v4.bas": 25000, "r34/gt_pool_v3.bas"', 'the v4 target above 18,500'),
    ('K5', 'cap', '"../gametheory/contracts/r34/*.bas"} {', '} {', 'the r34 sources not installed by the cap test'),
    ('K6', 'pv4', "    TWcf = TW - B\n", "    TWcf = TW\n", 'the counterfactual keeps the boost (owes nothing)'),
    ('K6', 'pv4', "    elif amount > cap:\n        reasons.append(f'amount {amount} above the sizing surplus {cap}')", "    elif False:\n        pass", 'the surplus cap not applied'),
    ('K6', 'pv4', "    if ext_reg:\n        reasons.append(", "    if False:\n        reasons.append(", 'a registered external does not close the gate'),
    ('K6', 'pv4', "    op_ext = operator_stake(sv or {}, our_tags) if ext_reg else 0\n", "    op_ext = 0\n", 'operator_stake_with_external back to a literal'),
    ('K6', 'pv4', "        if net:\n", "        if False:\n", 'an unpaid make-whole passes'),
    ('K6', 'pv4', "        if iv(owed.get(x), -1) != v['owed']:", "        if False:", 'owed not recomputed'),
    ('K6', 'pv4', "    if bool(r4.get('ok')) != (not want):", "    if False:", 'r4.ok not checked against its fields'),
    ('K6', 'cycle', "            elif key in done:                     # v3 (a private transfer storage cannot show): never pay twice",
     "            elif False:", 'a make-whole paid twice on resume (v3; v4 reads mw<e>_<x>, R34e R2-F2)'),
    ('K6', 'cycle', "            banguard.assert_allowed(addr, f'make-whole destination {x[:8]}')\n", "", 'no ban check on the make-whole destination'),
    ('K6', 'cycle', "{'destination': addr, 'amount': int(v['owed'])}", "{'destination': addr, 'amount': int(v['owed']) // 2}", 'half the owed paid'),
    ('K7', 'pv4', "    if lkb != iv(st.get('lkb')):", "    if False:", 'lkb never replayed'),
    ('K7', 'pv4', "        if (r is not None) != bool(lk.get('ok')):", "        if False:", 'lock acceptance never replayed'),
    ('K7', 'pv4', "    P += check_drill(rec.get('r4_drill'))\n", "", 'the make-whole drill not checked'),
    ('K7', 'pv4', "    P += check_audit_input(rec.get('audit_input'), rec)\n", "", 'pool_audit not run on the pre-flight'),
    ('K7', 'pv4', "        if v['owed'] != cu - cb or v['owed'] <= 0:", "        if False:", 'a drill without a shortfall proves neutrality'),
    ('K8', 'v4', '160 STORE("pr" + ITOA(h), 1)\n', '160 STORE("pr" + ITOA(h), 2)\n', 'a proof path changed'),
    ('K9', 'close', "    s0 = e + 6 if bh < (e + 6) * L else bh // L + 1\n", "    s0 = bh // L\n", 'v3 rollover into the current epoch (v2 rule)'),
    ('K9', 'close', "    if version(sv) >= 4:\n        return iv(sv.get('ul_' + t))\n", "", 'v4 unlock at since + lockh'),
    ('K10', 'pa', "    return _pv4().weight(s_, S, since_, ul_, h, epochlen, base)\n",      # R34e: pool_audit.state_weight
     "    return 100 + (min(100 * s_ // S, 100) if s_ and since_ + epochlen <= h else 0)\n", 'v4 weighed with the v3 boost (no tierf)'),
    # R34e-A1: the sim epoch's storage is exact for every credit, so pool_audit weighs it from storage and never reaches
    # the history branch; the 'stake at block time ignored' mutant moved to test_gt_pool_r34e (PE3, an L8-ambiguous credit)
    ('K10', 'pa', "            since = h          # R34c AP1-01", "            pass          # R34c AP1-01", 'the replay misses the Unlock snapshot height'),
    ('K10', 'pa', "            if not PV.unlock_ok(s, ul, h):", "            if False:", 'an Unlock before ul passes'),
    ('K10', 'pa', "        if scope is None and lkb != lkb_replayed:", "        if False:", 'lkb not replayed'),   # r34d AUD-P2 anchor
    ('K11', 'pv4', "        if bad:\n            fail.append(f'econsim.tier_max over the v4 table", "        if False:\n            fail.append(f'econsim.tier_max over the v4 table", 'the v4 tier table not compared'),
    ('K11', 'pv4', "        if bad_lk:\n", "        if False:\n", 'a failing lock gate passes'),
    ('K11', 'pv4', "    status = 'FAIL' if fail else ('PENDING' if pend else 'PASS')", "    status = 'FAIL' if fail else 'PASS'", 'a missing input reported as PASS'),
    ('K12', 'cycle', "    if gtlib.pool_tag(a) != tag:\n", "    if False:\n", 'a stored key not checked against the tag'),
    ('K13', 'cycle', "            if self.pool_version >= 4:      # R34 GT-B86", "            if False:      # R34 GT-B86", 'v4 make-whole back to a private transfer'),
    ('K13', 'pv4', "                got = min(got, mw)\n", "", 'a v4 payment above the escrow counts'),
    ('K13', 'pv4', "            P.append(f'{tag}: v4 epoch without its escrow figures (mw / mp from storage)')", "            pass", 'a v4 epoch without escrow passes'),
    ('K13', 'cycle', "        if self.pool_version >= 4:          # the escrow as the pool stores it after the deposits (GT-B86)\n            sv = self.vars('pool')[0]\n", "", 'the record keeps the escrow from before the deposit'),
    ('K13', 'v4', '40 IF EXISTS("W" + k) == 0 THEN GOTO 900\n', '', 'MakeWhole to an uncredited tag'),
    ('K13', 'v4', '110 STORE("mp" + k, LOAD("mw" + k))\n', '', 'ClaimMW never books the claim (paid twice)'),
    ('K14', 'v4', '10 IF h < 128 THEN GOTO 60\n', '10 IF h <= 128 THEN GOTO 60\n', 'hvl boundary off by one'),
    ('K14', 'v4', '115 IF q != 112 + hvl(h) THEN GOTO 900\n', '', 'no start anchor in pproc'),
    ('K14', 'cycle', "    if h is not None and q != 112 + varint_len(int(h)):", "    if False:", 'parse_block ignores the start anchor'),
    ('K14', 'pa', "            _, mbs = g.parse_block(b['blob'], int(b['block_header'].get('txcount', 0) or 0), m, h=h)", "            _, mbs = g.parse_block(b['blob'], int(b['block_header'].get('txcount', 0) or 0), m)", 'pool_audit v4 without the anchor'),
    ('K15', 'v4', '75 IF BLOCK_HEIGHT() < (e + 7) * LOAD("epochlen") + LOAD("grace") THEN GOTO 80\n', '75 IF BLOCK_HEIGHT() < s * LOAD("epochlen") THEN GOTO 80\n', 'v4 Rollover back to the v3 window'),
    ('K15', 'close', "        s0 = e + 6 if bh < (e + 7) * L + G else bh // L + 1\n", "        s0 = e + 6 if bh < (e + 6) * L else bh // L + 1\n", 'the planner keeps the v3 window on v4'),
    ('K15', 'v4', '85 IF LOAD("rh_" + t) > h + LOAD("grace") THEN GOTO 900\n', '', 'Late without the registration bound'),
    ('K15', 'v4', '70 SEND_ASSET_TO_ADDRESS(r, amt, a)\n', '70 SEND_ASSET_TO_ADDRESS(SIGNER(), amt, a)\n', 'SweepAsset pays the owner again'),
    ('K16', 'cycle', "    out.append(('ProveS', [arg_u('h', h), arg_u('ntx', ntx), arg_u('n', n), arg_u('par', 1 if entry.startswith('ProveParent') else 0)]))",
     "    out.append(('ProveS', [arg_u('h', h), arg_u('ntx', ntx), arg_u('n', n), arg_u('par', 0)]))", 'a staged parent proven as an anchored block'),
    ('K16', 'cycle', "        if self.pool_version >= 4 and ntx > HEX_MAX_TX:", "        if ntx > HEX_MAX_TX:", 'v3 stages too (no ProveS on v3)'),
    ('K16', 'cycle', "STAGE_PART = 6000 ", "STAGE_PART = 9000 ", 'parts above the measured 6,000-byte budget'),
    ('K16', 'v4', '50 STORE("x" + ITOA(h) + "_" + mytag() + "_" + ITOA(i), HEXDECODE(hx))\n', '50 STORE("x" + ITOA(h) + "_" + ITOA(i), HEXDECODE(hx))\n', 'staged parts shared between callers'),
    ('K17', 'v4', '56 IF c < h THEN GOTO 60\n', '56 IF 1 == 1 THEN GOTO 60\n', 'credit reads the proof-time state (AP1-01 back)'),
    ('K17', 'v4', '10 IF LOAD("since_" + t) >= h THEN GOTO 50\n', '', 'a second Lock in the same block overwrites the snapshot'),
    ('K17', 'v4', '95 snap(t, BLOCK_HEIGHT())\n', '', 'Unlock takes no snapshot'),
    ('K17', 'v4', '30 STORE("pul_" + t, LOAD("ul_" + t))\n', '30 STORE("pul_" + t, LOAD("ul_" + t) + 40000)\n', 'the snapshot keeps a longer commitment'),
    ('K17', 'pv4', "    if cur[1] < h:\n        return cur\n", "    return cur\n", 'the rule weighs the proof-time state'),
    ('K17', 'pv4', "        if iv(x['wt']) not in cands:", "        if False:", 'the record weights are not replayed'),
    ('K17', 'pv4', "        if ph < 0:\n            P.append(f\"weight {x['who']}@{h}: no proof height (ph)\")\n            continue\n", "        if ph < 0:\n            continue\n", 'a record without the proof height passes'),
    ('K18', 'v4', '50 IF EXISTS(k) == 0 THEN GOTO 900\n', '', 'DropStage of a missing part accepted'),
    ('K18', 'v4', '40 LET k = "x" + ITOA(h) + "_" + mytag() + "_" + ITOA(i)\n', '40 LET k = "x" + ITOA(h) + "_" + ITOA(i)\n', "DropStage deletes another stager's part"),
    ('K18', 'cycle', "and p[1] == tag and", "and", "stage_leftovers lists another member's parts"),
    ('K18', 'cycle', "        if f'pr{h}' in sv or over or h in set(int(x) for x in failed):\n", "        if True:\n", 'stage_leftovers drops parts of an unproven height'),
    ('K18', 'cycle', "            for de, da in stage_leftovers(self.vars('pool')[0], self.tags.get(prover, ''), self.height()):   # AP1-03 / AP3-02\n                self.call(prover, 'pool', de, da)\n", "", 'prove_call leaves the leftovers'),
    ('K19', 'v4', '15 IF S < 25000 || S > 10000000000000 THEN GOTO 900\n', '15 IF S == 0 || S > 10000000000000 THEN GOTO 900\n', 'Initialize accepts S = 1 (AP1-04 back)'),
    ('K19', 'cycle', "S_MIN = 25000 ", "S_MIN = 1 ", 'install_args accepts a dust S'),
    ('K19', 'v4', '62 IF DEROVALUE() > 10000000000000 - s THEN GOTO 900\n', '62 IF s + DEROVALUE() > 10000000000000 THEN GOTO 900\n', 'the wrapping Lock cap (AP1-05 back)'),
    ('K19', 'v4', '70 IF DEROVALUE() > 10000000000000 - LOAD("mw" + k) THEN GOTO 900\n', '70 IF LOAD("mw" + k) + DEROVALUE() > 10000000000000 THEN GOTO 900\n', 'the wrapping MakeWhole cap'),
    ('K20', 'pv4', "0 < h <= since and", "0 < h < since and", 'l8_pending misses the block of the last change'),
    ('K20', 'pv4', " and int(height) < (h // L + 1) * L + G)", ")", 'l8_pending lists closed windows'),
    ('K21', 'v4', '35 IF LOAD("rh_" + f) > h + LOAD("grace") THEN GOTO 200\n', '', 'a delayed proof credits a late registration (AP2-01 back)'),
    ('K21', 'v4', '35 IF LOAD("rh_" + f) > h + LOAD("grace") THEN GOTO 200\n', '35 IF LOAD("rh_" + f) > h + LOAD("grace") + 1 THEN GOTO 200\n', 'the credit bound off by one'),
    ('K21', 'pv4', "    return iv(rh) <= iv(h) + iv(grace, 100)", "    return iv(rh) < iv(h) + iv(grace, 100)", 'registered_by off by one'),
    ('K21', 'pv4', "        elif not registered_by(m.get('rh'), h, G):", "        elif False:", 'check_preflight ignores the registration bound'),
    ('K21', 'pv4', "        if 'rh' not in m:\n", "        if False:\n", 'a record without rh passes'),
    ('K21', 'pa', "                if not PV.registered_by(v.get(f'rh_{fl}', 0), h, G):      # R34c AP2-01: a non-member for h\n", "                if False:      # R34c AP2-01: a non-member for h\n", 'pool_audit credits a late registration'),
    ('K21', 'pa', "                    if f'l{h}_{fl}' in v:\n", "                    if False:\n", 'pool_audit accepts a Late credit of a late registration'),
    ('K22', 'pv4', "        if e < (h + margin) // L:", "        if e < h // L:", 'Fund pre-check without the inclusion margin'),
    ('K22', 'pv4', "        if e > h // L + K:", "        if False:", 'Fund beyond K accepted'),
    ('K22', 'pv4', "        elif amt != iv(owed):", "        elif False:", 'a make-whole above the owed amount accepted (L11)'),
    ('K22', 'pv4', "        if not x or f'W{e}_{x}' not in sv:", "        if not x:", 'a make-whole to an uncredited tag accepted'),
    ('K22', 'pv4', "        if owed is None or iv(owed) <= 0:", "        if False:", 'a make-whole with nothing owed accepted'),
    ('K22', 'pv4', "    if amt <= 0:\n", "    if False:\n", 'a deposit-free call accepted'),
    ('K22', 'pv4', "    elif P and iv(ringsize, 2) > 2:", "    elif False:", 'the anonymous-revert loss not named'),   # r34d AUD-P7 anchor
    ('K22', 'cycle', "                if bad:\n                    self.ev('makewhole_refused'", "                if False:\n                    self.ev('makewhole_refused'", 'makewhole sends a refused deposit'),
    ('K22', 'cycle', "bad = _pool_v4().deposit_precheck(c.vars('pool')[0], 'Fund', c.height(), e, amount=a.sponsor)", "bad = []", 'the cycle Funds without the pre-check'),
    ('K22', 'close', "bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Fund', self.height(), e, amount=self.a.sponsor)", "bad = []", 'the close Funds without the pre-check'),
    ('K20', 'close', "        if pend:\n            return f'prove heights {pend[:5]} first (gt_pool v4 L8)'\n", "", 'the close Unlocks with pending heights'),
]


def main():
    fails = 0
    for k, f in KATS:
        try:
            ok, why = f({})
        except Exception as ex:  # noqa: BLE001
            ok, why = False, f'{type(ex).__name__}: {ex}'
        print(f"{'ok  ' if ok else 'FAIL'} {k}: {why}")
        fails += not ok
    if fails:
        print(f'\nr34 gt_pool v4 KATs: {len(KATS) - fails}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    missed = 0
    with tempfile.TemporaryDirectory() as td:
        for i, (k, key, old, new, what) in enumerate(MUTATIONS):
            src = (ROOT / PATHS[key]).read_text()
            if src.count(old) != 1:
                print(f'MISSED {k}: target not found once ({what})')
                missed += 1
                continue
            mp = Path(td) / f'm{i}_{Path(PATHS[key]).name}'
            mp.write_text(src.replace(old, new, 1))
            try:
                ok, _ = dict(KATS)[k]({key: str(mp)})
            except Exception:  # noqa: BLE001 — a crash proves nothing
                ok = True
            caught = not ok
            missed += not caught
            print(f"{'CAUGHT' if caught else 'MISSED'} {k}: {what}")
    print(f'\nr34 gt_pool v4 KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
