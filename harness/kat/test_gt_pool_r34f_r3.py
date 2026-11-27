#!/usr/bin/env python3
"""test_gt_pool_r34f_r3.py — R34f closure round 3 (contracts/pool): KATs for the independent audit round 3 findings
R3-F1..F4 on the pool tooling (the contract gt_pool_v4.bas is unchanged). Inputs: in-memory fakes and the committed
sim pre-flight record harness/runtime/gt_pool_v4_sim_preflight_20261120.json (written by dvm
TestR34PoolV4SimPreflight; pseudonymized tags a5a5...01..05, 6 proven heights, every exec_h named).
  PF1 (F1) PoolCycle.prove_call: pr<h> already stored -> skipped before any estimate, nothing sent, h proven; pr<h>
      stored while the estimate runs (the estimate reverts) -> 'proven', not an error; nobody proved h and no
      estimate -> still RuntimeError 'no gas estimate', nothing sent (AP3-04)
  PF2 (F1) measure_epoch: a walk that raises RuntimeError / TxLost still runs Late, Claim and the audit, and returns
      the error; claimable: inside gt_pool_v4.bas Claim lines 40-45 only ((e+1)L+grace <= height, height + margin <
      (e+5)L+grace: R34f-P1-F1),
      only a credited (W) and unclaimed (no c) epoch of our own tags
  PF3 (F1) PoolCycle.claim_open sends Claim(e) for each claimable epoch and for nothing else; main() sweeps
      claim_open before the Rollover pass and measures through measure_epoch (read from main's AST)
  PF4 (F2) pool_audit --tags: an 8-hex label, an upper-case tag or an unregistered 16-hex tag is refused (exit 2); a
      registered 16-hex tag narrows the checks (exit 0 on the PASSing record); audit_state raises ValueError
  PF5 (F3) pool_v4.check_audit_input: the committed record passes; an UNVERIFIED audit result is refused; a history
      without exec_h for a proven height is refused
  PF6 (F4) pool_audit: a stale at_proof state-file record for a storage-exact credit is ignored (at_proof_ignored),
      the audit PASSes from storage; a genuine record is not listed
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
All inputs are in memory or committed; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_pool_r34f_r3.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import ast, copy, importlib.util, json, os, shutil, subprocess, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'audit': 'harness/gametheory/pool_audit.py', 'pv4': 'harness/gametheory/pool_v4.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
REC = 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json'
COPY_FILES = ['harness/round.json', REC]
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34f3_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pa34f3_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def rec_of(root):
    return json.loads((Path(root) / REC).read_text())


H = 40810


def fake(p, mode):
    """a v4 fake cycle for prove_call(ProveParent, H): 'proven' pr<H> stored from the start, 'race' stored once the
    estimate was asked (it reverts), 'none' never stored (the estimate reverts)"""
    st = {'ver': '4', 'epochlen': '400', 'grace': '100', f'pr{H}': '1', f'tip{H + 1}': 'ab' * 32}
    pre = {k: x for k, x in st.items() if k != f'pr{H}'}
    c = object.__new__(p.PoolCycle)
    c.evs, c.sent, c.est = [], [], 0

    def daemon(m, q=None):
        if m == 'DERO.GetGasEstimate':
            c.est += 1
            raise RuntimeError('DERO.GetGasEstimate: SC reverted')
        raise KeyError(m)

    c.daemon = daemon
    c.vars = lambda key: ((st if mode == 'proven' or (mode == 'race' and c.est) else pre), 0)
    c.ev = lambda kind, **kw: c.evs.append((kind, kw.get('when')))

    def send(*a, **k):
        c.sent.append(1)
        return 'ef' * 32
    c.send, c.balance, c.height, c.fee_of = send, (lambda n: 0), (lambda: H + 5), (lambda n, t: 0)
    c.pool_version, c.ver = 4, 4
    c.a = types.SimpleNamespace(chunks=False)
    c.addr, c.tags = {'m1': 'a'}, {'m1': '00' * 8}
    c.run = types.SimpleNamespace(state={'scids': {'pool': '00' * 32}})
    c.fees, c.proofs, c.proven, c.proof_h = [], [], set(), {}
    p.block_of = lambda c_, h, ids=(): {'block_header': {'txcount': 1}, 'blob': '00' * 200}
    p.entry_ids_of = lambda c_, h, e: set()
    return c


def pf1(root):
    p = mod(root, 'pool')
    det, ok = {}, True
    for mode in ('proven', 'race', 'none'):
        c = fake(p, mode)
        try:
            p.PoolCycle.prove_call(c, 'm1', 'ProveParent', H)
            raised = None
        except RuntimeError as ex:
            raised = str(ex)
        det[mode] = {'raised': raised, 'sent': len(c.sent), 'proven': H in c.proven, 'est': c.est, 'evs': c.evs}
    pv, rc, nn = det['proven'], det['race'], det['none']
    ok = (pv['raised'] is None and pv['sent'] == 0 and pv['proven'] and pv['est'] == 0 and ('proof_skip_proven', 'before') in pv['evs']
          and rc['raised'] is None and rc['sent'] == 0 and rc['proven'] and rc['est'] == 1 and ('proof_skip_proven', 'estimate') in rc['evs']
          and nn['raised'] is not None and 'no gas estimate' in nn['raised'] and nn['sent'] == 0 and not nn['proven'])
    return ok, det


def pf2(root):
    p = mod(root, 'pool')
    det, ok = {}, True
    for exc in (RuntimeError('ProveParent(1): no gas estimate'), p.gt_cycle.TxLost('lost')):
        calls = []

        class F:
            def ev(self, kind, **kw):
                calls.append(kind)

            def prove(self, e, L, _x=exc):
                calls.append('prove')
                raise _x

            def prove_follow(self, e, L, b):
                calls.append('follow')

            def prove_follow_events(self, e, L, b):
                calls.append('events')

            def late(self, e, L):
                calls.append('late')
                return [1]

            def claim(self, e, L, g):
                calls.append('claim')
                return {'m1': 5}

            def audit(self, e, m):
                calls.append('audit')
                return {'ok': True}
        try:                    # the pre-fix flow lets the walk's error out: asserted below, never a crash of the KAT
            r = p.measure_epoch(F(), types.SimpleNamespace(follow=False, anchor_source='headers', max_proofs=4), 7, 400, 100, 10)
        except RuntimeError as ex:
            r = (None, None, None, None)
            calls.append(f'escaped: {ex}')
        det[type(exc).__name__] = {'calls': calls, 'ret': [r[0], r[1], r[3]]}
        ok = ok and calls == ['prove', 'prove_failed', 'late', 'claim', 'audit'] and r[0] == [1] and r[1] == {'m1': 5} and bool(r[3])
    t, u = '11' * 8, '22' * 8
    v = {f'W7_{t}': '900', f'W8_{t}': '900', f'c8_{t}': '5', f'W9_{u}': '900', f'W70_{t}x': '1', 'TW7': '900'}
    L, G = 400, 100
    cl = {}
    M = p.window_margin()        # R34f-P1-F1: a Claim sent at tip H executes at H + 1 or later: the last tip is D - M - 1
    for k, x in {'early': 8 * L + G - 1, 'open': 8 * L + G, 'last': 12 * L + G - M - 1, 'margin': 12 * L + G - M,
                 'deadline_1': 12 * L + G - 1, 'closed': 12 * L + G}.items():
        try:                    # a key of another shape (W70_<t>x) must be ignored, never parsed: asserted below
            cl[k] = p.claimable(v, {'m1': t}, x, L, G)
        except ValueError as ex:
            cl[k] = f'raised: {ex}'
    det['claimable'] = cl
    ok = ok and cl == {'early': [], 'open': [(7, 'm1')], 'last': [(7, 'm1')], 'margin': [], 'deadline_1': [], 'closed': []}
    return ok, det


def pf3(root):
    p = mod(root, 'pool')
    t = '11' * 8
    st = {f'W7_{t}': '900', f'W6_{t}': '900', f'c6_{t}': '1', 'TW7': '900'}
    c = object.__new__(p.PoolCycle)
    c.members, c.tags, c.evs, sent = ['m1'], {'m1': t, 'm2': '22' * 8}, [], []
    c.vars = lambda key: (st, 0)
    c.height = lambda: 9 * 400 + 1
    c.ev = lambda kind, **kw: c.evs.append(kind)

    def call(n, key, entry, args=(), dero=0):
        sent.append((n, entry, [a['value'] for a in args]))
        st[f'c7_{t}'] = '77'
    c.call = call
    out = p.PoolCycle.claim_open(c, 400, 100)
    again = p.PoolCycle.claim_open(c, 400, 100)
    tree = ast.parse((Path(root) / PATHS['pool']).read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
    order = [n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, 'id', '') for n in ast.walk(main) if isinstance(n, ast.Call)]
    lines = {}
    for n in ast.walk(main):
        if isinstance(n, ast.Call):
            nm = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, 'id', '')
            lines.setdefault(nm, n.lineno)
    det = {'sent': sent, 'out': {f'{k[0]}/{k[1]}': x for k, x in out.items()}, 'again': len(again),
           'main': {k: lines.get(k) for k in ('claim_open', 'rollover_due', 'measure_epoch', 'prove', 'late')}}
    ok = (sent == [('m1', 'Claim', [7])] and out == {(7, 'm1'): 77} and again == {} and 'claim_open' in order
          and 'measure_epoch' in order and lines['claim_open'] < lines['rollover_due'] and 'late' not in order and 'prove' not in order)
    return ok, det


def pf4(root):
    PA = mod(root, 'audit')
    ai = rec_of(root)['audit_input']
    sf = TMP / f'state_{uuid.uuid4().hex[:6]}.json'
    sf.write_text(json.dumps(ai))
    t = 'a5a5a5a5a5a5a503'
    det, ok = {}, True
    for name, tags, want, why in (('none', None, 0, ''), ('full', t, 0, ''), ('label', t[:8], 2, 'not a 16-hex tag'),
                                  ('upper', t.upper(), 2, 'not a 16-hex tag'), ('unregistered', '0123456789abcdef', 2, 'not a registered tag'),
                                  ('mixed', f'{t},{t[:8]}', 2, 'not a 16-hex tag')):
        args = [sys.executable, '-I', str(Path(root) / PATHS['audit']), '--state-file', str(sf)] + (['--tags', tags] if tags is not None else [])
        r = subprocess.run(args, capture_output=True, text=True, cwd=str(root), timeout=1800)
        det[name] = [r.returncode, r.stdout.strip()[:120]]
        ok = ok and r.returncode == want and (want != 2 or ('refused' in r.stdout and why in r.stdout))
    try:
        PA.audit_state(ai['storage'], int(ai['balance']), int(ai['epoch']), [t[:8]], lambda h: {})
        det['audit_state'] = 'no raise'
        ok = False
    except Exception as ex:     # noqa: BLE001 — only the --tags refusal is the right answer; anything else is a miss
        det['audit_state'] = f'{type(ex).__name__}: {str(ex)[:80]}'
        ok = ok and isinstance(ex, ValueError) and str(ex).startswith('--tags refused')
    det['tags_refused'] = PA.tags_refused(ai['storage'], [t, t[:8], '0123456789abcdef'])
    ok = ok and len(det['tags_refused']) == 2
    return ok, det


def pf5(root):
    PV = mod(root, 'pv4')
    rec = rec_of(root)
    ai = rec['audit_input']
    p0 = PV.check_audit_input(ai, rec)
    a1 = copy.deepcopy(ai)
    a1['history']['exec_h'].pop(str(H))
    p1 = PV.check_audit_input(a1, rec)
    real = PV._pool_audit

    def patched():
        m = real()
        f = m.audit_state

        def audit_state(*a, **k):
            r = f(*a, **k)
            r.update(verdict='UNVERIFIED', ok=False, unverified=[f'{H}/a5a5a5a5: storage ambiguous'])
            return r
        m.audit_state = audit_state
        return m
    PV._pool_audit = patched
    try:
        p2 = PV.check_audit_input(ai, rec)
    finally:
        PV._pool_audit = real
    det = {'committed': p0, 'no_exec_h': p1, 'unverified': p2}
    ok = (p0 == [] and any('no exec_h' in x and str(H) in x for x in p1)
          and any('verdict UNVERIFIED, not PASS' in x for x in p2))
    return ok, det


def pf6(root):
    PA = mod(root, 'audit')
    ai = rec_of(root)['audit_input']
    blocks = {int(h): b for h, b in ai['blocks'].items()}
    gb = lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}}
    t = 'a5a5a5a5a5a5a505'               # s_ 0, since_ 0: storage-exact for every proven height
    sv = {f's_{t}': 100000, f'since_{t}': 30000, f'ul_{t}': 48000}
    stale = {str(H): {'H': H + 1, 'before': sv, 'after': sv}}
    genuine = {str(H): {'H': H + 1, 'before': {}, 'after': {}, 'tags': {t: True}}}
    det, ok = {}, True
    for name, ap in (('stale', stale), ('genuine', genuine)):
        r = PA.audit_state(ai['storage'], int(ai['balance']), int(ai['epoch']), None, gb, history=ai['history'], at_proof=ap)
        det[name] = {'verdict': r['verdict'], 'from': r['weighed_from'], 'ignored': r.get('at_proof_ignored'), 'problems': r['problems'][:2]}
    ok = (det['stale']['verdict'] == 'PASS' and det['stale']['from'] == {'storage': 54} and det['stale']['ignored'] == [f'{H}/{t[:8]}']
          and det['genuine']['verdict'] == 'PASS' and det['genuine']['ignored'] == [] and det['genuine']['from'] == {'storage': 54})
    return ok, det


KATS = [('PF1', pf1), ('PF2', pf2), ('PF3', pf3), ('PF4', pf4), ('PF5', pf5), ('PF6', pf6)]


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
    ('pool', "        if PoolCycle.proven_by_other(self, h, entry, 'before'):\n            return\n", "",
     'PF1 F1: prove_call does not re-read pr<h> before the estimate'),
    ('pool', "        if not est and PoolCycle.proven_by_other(self, h, entry, 'estimate'):", "        if False:",
     'PF1 F1: a reverted estimate on an already-proven h raises (the pre-fix RuntimeError)'),
    ('pool', "        if f'pr{h}' not in self.vars('pool')[0]:\n            return False\n        self.proven.add(h)",
     "        self.proven.add(h)", 'PF1 F1: every height is taken as proven by another prover'),
    ('pool', "    except (RuntimeError, gt_cycle.TxLost) as ex:\n        prove_error = f'{type(ex).__name__}: {ex}'[:300]\n",
     "    except (RuntimeError, gt_cycle.TxLost) as ex:\n        raise\n", 'PF2 F1: a failed walk skips Late, Claim and the audit (pre-fix)'),
    ('pool', "(e + 1) * L + G <= H and before_deadline(H, (e + 5) * L + G, margin)", "(e + 1) * L + G <= H <= (e + 5) * L + G", 'PF2 F1: claimable past the Claim deadline'),
    ('pool', "(e + 1) * L + G <= H and before_deadline(H, (e + 5) * L + G, margin)", "before_deadline(H, (e + 5) * L + G, margin)", 'PF2 F1: claimable before the claims open'),
    ('pool', "                if f'c{e}_{t}' not in v and (e + 1)", "                if (e + 1)", 'PF2/PF3 F1: a claimed epoch is claimed again'),
    ('pool', "            if k.startswith('W') and k.endswith(f'_{t}') and k[1:-len(t) - 1].isdigit():",
     "            if k.startswith('W') and t in k:", 'PF2 F1: claimable parses a foreign key as a credit'),
    ('pool', "            try:                    # R34f R3-F1: a credited epoch of ours whose Claim never ran is claimed while open\n"
             "                c.claim_open(epochlen, grace)\n",
     "            try:                    # R34f R3-F1: a credited epoch of ours whose Claim never ran is claimed while open\n"
             "                pass\n", 'PF3 F1: main never sweeps the open claims'),
    ('audit', "re.fullmatch(r'[0-9a-f]{16}', t)", "re.fullmatch(r'[0-9a-fA-F]{8,16}', t)", 'PF4 F2: an 8-hex label or upper case is accepted (pre-fix)'),
    ('audit', "        elif f'tag_{t}' not in v:\n", "        elif False:\n", 'PF4 F2: an unregistered 16-hex tag narrows the checks to nothing'),
    ('audit', "    if tags:                        # R34f R3-F2: never a vacuous narrowing (None / empty = every tag)\n",
     "    if False:\n", 'PF4 F2: audit_state does not refuse a bad --tags'),
    ('pv4', "    if res.get('verdict') != 'PASS':\n", "    if res.get('verdict') == 'FAIL':\n", 'PF5 F3: the gate passes an UNVERIFIED audit (pre-fix)'),
    ('pv4', "    if miss:\n        P.append(f'pre-flight history: no exec_h", "    if False:\n        P.append(f'pre-flight history: no exec_h",
     'PF5 F3: a history without exec_h passes the gate'),
    ('audit', "                if not storage_ambiguous(v, fl, h):     # storage is exact here (R34d AUD-P2 snapshot rule)\n",
     "                if rcand:\n                    cand = rcand\n                elif not storage_ambiguous(v, fl, h):     # storage is exact here (R34d AUD-P2 snapshot rule)\n",
     'PF6 F4: a state-file record is used before exact storage (pre-fix order)'),
    ('audit', "                        apig.append(f'{h}/{fl[:8]}')\n", "                        pass\n", 'PF6 F4: an ignored stale record is not reported'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:700]}")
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
    print(f'r34f pool audit-r3 KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
