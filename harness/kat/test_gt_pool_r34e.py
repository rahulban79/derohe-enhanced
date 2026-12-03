#!/usr/bin/env python3
"""test_gt_pool_r34e.py — R34e closure round 3 (contracts/pool): KATs for R3-P1, the tooling side of the R34d audit
round 3 finding on gt_pool v4 (the contract is unchanged at 0 findings). pool_audit weighed a proven block from storage
(or from the cycle's partial lock history with exec_h {}) instead of from the member state AT ITS PROOF, so a correct
epoch FAILed whenever the member changed its lock in two later blocks, and an outside member could cause that at will.
Inputs: harness/kat/data/r34e_pool_atproof.json, written by dvm TestR34ePoolR3AtProofVectors from gt_pool_v4.bas (four
shapes: outsider double top-up, own Unlock + re-Lock, a same-block Lock ahead of the proof, the proof ahead of it).
  PE1 state file: every vector PASSes with its at_proof record (CLI exit 0); the pre-fix weighing (storage only) gives
      a W that differs from the contract on the two auditor PoC shapes; without at_proof the verdict is UNVERIFIED
      (exit 4), never FAIL; a contract W 25 above the chain FAILs; the two same-block shapes need BOTH candidates (the
      state after H - 1 alone is wrong for one, the state after H alone for the other); a scoped history that holds
      only the re-Lock and no proof height (the cycle's old form) is never used to weigh (UNVERIFIED, not FAIL)
  PE2 RPC: pool_audit.audit() against a fake node built from the vectors (topoheight = height): PASS for all four,
      rpc_at_proof finds the proof block T = H by binary search; a failing at-proof read is UNVERIFIED
  PE3 cycle: PoolCycle.audit (the playbook's own audit) PASSes the outsider shape and the own Unlock + re-Lock shape;
      lock_history drops a history of ours that misses the Unlock (its replay ends at s 200,000, storage 100,000),
      keeps it when the run state holds the Unlock, and carries exec_h from the proofs the run observed (proof_h)
  PE4 the loop: an UNVERIFIED audit does not count toward the 3-failed-audits stop
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
All inputs are in memory or committed; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_pool_r34e.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, copy, importlib.util, io, json, os, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'audit': 'harness/gametheory/pool_audit.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory/contracts']
COPY_FILES = ['harness/round.json', 'harness/kat/data/r34e_pool_atproof.json']
VEC = 'harness/kat/data/r34e_pool_atproof.json'
TMP = Path(tempfile.mkdtemp(prefix='kat_gtpool34e_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
TAG = 'a5a5a5a5a5a5a5e1'


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'pool_v4', 'pool_audit', 'sizing', 'sc_node_read'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pe34_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def vectors(root):
    return {c['name']: c for c in json.loads((Path(root) / VEC).read_text())['cases']}


def gb_of(c):
    bl = c['blocks']
    return lambda h: {'blob': bl[str(h)]['blob'], 'block_header': {'txcount': bl[str(h)]['txcount'], 'topoheight': int(h)}}


def run_sf(PA, c, **kw):
    return PA.audit_state(c['storage'], int(c['balance']), int(c['epoch']), None, gb_of(c), **kw)


def pe1(root):
    PA = mod(root, 'audit')
    V = vectors(root)
    det, ok = {}, True
    for n, c in V.items():
        e, h = int(c['epoch']), int(next(iter(c['blocks'])))
        a = run_sf(PA, c, at_proof=c['at_proof'])
        none = run_sf(PA, c)
        bad = copy.deepcopy(c['storage'])
        bad[f'W{e}_{TAG}'] = int(bad[f'W{e}_{TAG}']) + 25
        bad[f'TW{e}'] = int(bad[f'TW{e}']) + 25
        tam = PA.audit_state(bad, int(c['balance']), e, None, gb_of(c), at_proof=c['at_proof'])
        S, L = int(c['storage']['S']), int(c['storage']['epochlen'])
        pre = 9 * PA.credit_weight(c['storage'], TAG, h, S, L)            # the pre-fix rule: storage only
        rec = c['at_proof'][str(h)]
        wb = 9 * PA.credit_weight(rec['before'], TAG, h, S, L)
        wa = 9 * PA.credit_weight(rec['after'], TAG, h, S, L)
        cw = int(c['storage'][f'W{e}_{TAG}'])
        p = TMP / f'pe1_{n}_{uuid.uuid4().hex[:6]}.json'
        p.write_text(json.dumps(c))
        q = TMP / f'pe1n_{n}_{uuid.uuid4().hex[:6]}.json'
        q.write_text(json.dumps({k: x for k, x in c.items() if k != 'at_proof'}))
        with contextlib.redirect_stdout(io.StringIO()):
            rc, rcn = PA.main(['--state-file', str(p)]), PA.main(['--state-file', str(q)])
        r = {'verdict': a['verdict'], 'no_at_proof': none['verdict'], 'tampered': tam['verdict'], 'contract_W': cw,
             'pre_fix_W': pre, 'before_W': wb, 'after_W': wa, 'cli': [rc, rcn]}
        good = (a['verdict'] == 'PASS' and a['ok'] and none['verdict'] == 'UNVERIFIED' and not none['problems']
                and tam['verdict'] == 'FAIL' and rc == 0 and rcn == 4)
        if n in ('outsider_double_topup', 'own_unlock_relock'):
            good = good and pre != cw and cw == 1125 and wb == cw
        if n == 'same_block_lock_before_proof':
            good = good and cw == 900 and wb != cw and wa == cw
        if n == 'same_block_lock_after_proof':
            good = good and cw == 1125 and wb == cw and wa != cw
        ok = ok and good
        det[n] = r
    # the cycle's old history form: our re-Lock only, no proof height -> never weighs (UNVERIFIED, not FAIL)
    c = V['own_unlock_relock']
    st = c['storage']
    run2 = {'events': [{'member': TAG, 'h': int(st[f'since_{TAG}']), 'kind': 'lock', 'value': 100000, 'T': 2000}],
            'exec_h': {}, 'scope': [TAG]}
    a2 = run_sf(PA, c, history=run2)
    det['run2_history'] = a2['verdict']
    ok = ok and a2['verdict'] == 'UNVERIFIED' and not a2['problems']
    return ok, det


class FakeNode:
    """a read-only node over one vector: topoheight = height; pr<h> stored from H on; the tag's keys are 'before' below
    H, 'after' at H and the final storage above H"""

    def __init__(self, c, fail_at_proof=False):
        self.c, self.h = c, int(next(iter(c['blocks'])))
        self.rec = c['at_proof'][str(self.h)]
        self.H = int(self.rec['H'])
        st = c['storage']
        self.top = max([self.H + 5] + [int(st.get(f'{k}{TAG}', 0) or 0) + 5 for k in ('since_', 'psince_')])
        self.fail, self.reads = fail_at_proof, []

    def state_at(self, x):
        if x < self.H:
            base = {k: v for k, v in self.c['storage'].items() if k != f'pr{self.h}'}
            base.update(self.rec['before'])
            return base
        if x == self.H:
            base = dict(self.c['storage'])
            base.update(self.rec['after'])
            return base
        return self.c['storage']

    def __call__(self, m, p):
        if m == 'DERO.GetInfo':
            return {'topoheight': self.top, 'height': self.top}
        if m == 'DERO.GetBlock':
            return gb_of(self.c)(int(p['height']))
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': {'height': int(p['topoheight'])}}
        if m == 'DERO.GetSC':
            if p.get('variables'):
                return {'stringkeys': self.c['storage'], 'balance': int(self.c['balance']), 'installed': True}
            x = int(p.get('topoheight') or self.top)
            if self.fail:
                raise RuntimeError('node unreachable')
            self.reads.append(x)
            s = self.state_at(x)
            return {'valuesstring': [str(s[k]) if k in s else 'NOT AVAILABLE err: leaf not found' for k in p.get('keysstring') or []],
                    'installed': True}
        raise RuntimeError(m)


def pe2(root):
    PA = mod(root, 'audit')
    det, ok = {}, True
    for n, c in vectors(root).items():
        node = FakeNode(c)
        PA.rpc = lambda url, m, p, node=node: node(m, p)
        a = PA.audit('http://fake/json_rpc', 'f' * 64, int(c['epoch']))
        fn = PA.rpc_at_proof(node, 'f' * 64, node.top)
        r = fn(node.h, [TAG])
        det[n] = {'verdict': a['verdict'], 'weighed_from': a['weighed_from'], 'T': r['T'], 'H': node.H, 'reads': len(node.reads)}
        ok = ok and a['verdict'] == 'PASS' and r['T'] == node.H and r['H'] == node.H and a['weighed_from'] == {'at_proof': 9}
    c = vectors(root)['outsider_double_topup']
    node = FakeNode(c, fail_at_proof=True)
    PA.rpc = lambda url, m, p: node(m, p)
    a = PA.audit('http://fake/json_rpc', 'f' * 64, int(c['epoch']))
    det['read_fails'] = a['verdict']
    ok = ok and a['verdict'] == 'UNVERIFIED' and not a['problems']
    return ok, det


def _fcycle(p, c, node, tags, lockex, proof_h=None):
    class F:
        pool_version = 4

        def __init__(self):
            self.tags, self.members, self.lockex, self.proven = tags, sorted(tags), lockex, set()
            self.run = type('R', (), {'state': {'scids': {'pool': 'f' * 64}}})()
            self.evs = []
            if proof_h is not None:
                self.proof_h = proof_h

        def vars(self, key):
            return c['storage'], int(c['balance'])

        def daemon(self, m, q=None):
            return node(m, q)

        def ev(self, k, **kw):
            self.evs.append((k, kw))
    F.lock_history = p.PoolCycle.lock_history
    return F()


def pe3(root):
    p = mod(root, 'pool')
    V = vectors(root)
    det = {}
    c = V['outsider_double_topup']                     # the tag is NOT ours: no history, weighed at its proof
    f = _fcycle(p, c, FakeNode(c), {}, None)
    au = p.PoolCycle.audit(f, int(c['epoch']), 0)
    det['outsider'] = {'verdict': au.get('verdict'), 'problems': au['problems'][:2], 'outside': au.get('outside_tags')}
    ok = au['ok'] and au.get('outside_tags') == [TAG[:8]]
    c = V['own_unlock_relock']                         # ours: Lock at h0, (Unlock at ul), re-Lock at ul + 90
    rec = c['at_proof'][str(int(next(iter(c['blocks']))))]
    h0, ul = int(rec['before'][f'since_{TAG}']), int(rec['before'][f'ul_{TAG}'])
    h, H = int(next(iter(c['blocks']))), int(rec['H'])
    locks = [{'who': 'm1', 'h': h0, 'amount': 100000, 'tier': 2000}, {'who': 'm1', 'h': ul + 90, 'amount': 100000, 'tier': 2000}]
    f1 = _fcycle(p, c, FakeNode(c), {'m1': TAG}, {'locks': locks})          # the Unlock (gt_pool_close) unseen
    hist1 = p.PoolCycle.lock_history(f1, c['storage'])
    au1 = p.PoolCycle.audit(f1, int(c['epoch']), 0)
    f2 = _fcycle(p, c, FakeNode(c), {'m1': TAG}, {'locks': locks, 'unlocks': [{'who': 'm1', 'h': ul}]}, proof_h={h: H})
    hist2 = p.PoolCycle.lock_history(f2, c['storage'])
    au2 = p.PoolCycle.audit(f2, int(c['epoch']), 0)
    det['own_missing_unlock'] = {'history': hist1, 'verdict': au1.get('verdict'), 'problems': au1['problems'][:2],
                                 'dropped': [k for k, _ in f1.evs if k == 'audit_history_dropped'][:1]}
    det['own_with_unlock'] = {'exec_h': (hist2 or {}).get('exec_h'), 'verdict': au2.get('verdict'), 'weighed_from': au2.get('weighed_from'),
                              'problems': au2['problems'][:2]}
    ok = (ok and hist1 is None and au1['ok'] and 'audit_history_dropped' in [k for k, _ in f1.evs]
          and hist2 is not None and hist2.get('exec_h') == {str(h): H} and au2['ok']
          and au2.get('weighed_from') == {'history': 9} and (au2.get('v4') or {}).get('history') == 'replayed+storage')
    return ok, det


def pe4(root):
    src = (Path(root) / PATHS['pool']).read_text()
    want = "fails = 0 if au['ok'] else (fails if au.get('verdict') == 'UNVERIFIED' else fails + 1)"
    return src.count(want) == 1, {'unverified_not_counted': src.count(want) == 1}


KATS = [('PE1', pe1), ('PE2', pe2), ('PE3', pe3), ('PE4', pe4)]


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
    ('audit', "    return {wb, credit_weight(a, t, h, S, epochlen, base)}\n", "    return {wb}\n",
     'PE1 R3-P1: a Lock in the proof\'s own block ahead of the proof is ignored (the state after H - 1 only)'),
    ('audit', "    return g(f'since_{t}') >= h and g(f'psince_{t}') >= h\n", "    return False\n",
     'PE1/PE2 R3-P1: L8-ambiguous storage weighed as if exact (the pre-fix FAIL)'),
    ('audit', "                Hx = exec_h.get(h)", "                Hx = exec_h.get(h, h)",
     'PE1 R3-P1: a history without the proof height weighs with H = h again'),
    ('audit', "                    hi = mid\n", "                    lo = mid\n",
     'PE2 R3-P1: rpc_at_proof does not find the proof block (reads the latest state)'),
    ('audit', "PV.snap_state(sq, h, H)", "(sq[-1][1:] if sq else (0, 0, 0))",      # moved from test_gt_pool_v4_r34 K10 (R34e-A1)
     'PE3 the stake at block time ignored in a history-weighed credit (the latest state used)'),
    ('audit', "            elif achievable(fixed[fl], pairs[fl], cw):", "            elif False:",
     'PE1 R3-P1: a same-block Lock order is resolved to one fixed side'),
    ('audit', "    verdict = 'FAIL' if bad else ('UNVERIFIED' if unver else 'PASS')", "    verdict = 'FAIL' if bad or unver else 'PASS'",
     'PE1 R3-P1: an unweighable credit is reported as a FAIL'),
    ('pool', "                            history=self.lock_history(v), at_proof=apf)", "                            history=self.lock_history(v), at_proof=None)",
     'PE3 R3-P1: the cycle audit never reads the state at the proof'),
    ('pool', "            if bad or got != tuple(sq[-1][1:]):", "            if False:",
     'PE3 R3-P1: a history of ours that misses an Unlock is still passed'),
    ('pool', "        ev += [{'member': self.tags[x['who']], 'h': x['h'], 'kind': 'unlock'} for x in self.lockex.get('unlocks') or []]\n", "",
     'PE3 R3-P1: lock_history leaves the Unlocks out'),
    ('pool', "        hist = {'events': ev, 'exec_h': {str(h): int(H) for h, H in sorted(getattr(self, 'proof_h', {}).items()) if H},",
     "        hist = {'events': ev, 'exec_h': {},", 'PE3 R3-P1: lock_history passes exec_h {} (the pre-fix form)'),
    ('pool', "(fails if au.get('verdict') == 'UNVERIFIED' else fails + 1)", "(fails + 1)",
     'PE4 R3-P1: an UNVERIFIED audit counts toward the 3-in-a-row stop'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:600]}")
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
    print(f'r34e pool KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
