#!/usr/bin/env python3
"""test_gt_require_nodes_r34h.py — KAT: two-node enforcement and outage handling (R34 GT-B102, D-GT-75, 2026-11-22: V5
always passed and ignored chain_agree; nodes_distinct counted every wallet including the sponsor; node 2 down made
AT.compute raise inside the round after Post; a verifier failure after Settle lost the cycle record; the GT-B16 drill
round had no detection entry).

  R1 node down -> refused, nothing sent: --require-nodes 2 with m3's node not answering raises NodesRefused before
     Post; not one contract call was made
  R2 two nodes up -> the round runs; out.nodes holds the REVEALERS only (never the sponsor), nodes_distinct 2,
     detection entry detection_capable True, node_assigned shows which wallet used the cycle's own node
  R3 nodes_distinct is counted over the planned revealers only: the sponsor alone on node 2 and both auditors on
     node 1 -> refused (1 < 2), nothing sent
  R4 chain_agree False (node 2 serves other block hashes) -> refused, nothing sent
  R5 a verifier that fails (an unknown --verifier-daemon) -> verify UNVERIFIABLE "the verifier failed", the round's
     record is returned whole
  R6 the GT-B16 drill round (wrong=True) carries its detection entry (nodes_distinct 2)
  R7 gt_cycle.main keeps the cycle record when a round is refused: rc 0, record() called with audits_refused
  R8 audit_security_gate V5 on mainnet: nodes_distinct 1 -> FAIL; 2 with a round chain_agree False -> FAIL; 2 and
     agreeing -> PASS; no cycle_audit record -> reported (ok None), not failed; the sim with 1 node -> PASS
Planted defects: the precheck is skipped; the sponsor is counted; chain_agree is ignored; a verifier failure raises;
the detection entry is dropped; V5 back to True; main does not catch the refusal; the record counts the sponsor.
All nodes are in-process fakes (harness/kat/test_gt_audit_security_r34.py sim kit); records only in temp directories.
  python3 -I harness/kat/test_gt_require_nodes_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
COPY_DIRS = ('harness/gametheory', 'playbooks', 'harness/kit')
COPY_FILES = ('harness/kat/test_gt_r34r3.py',)
_AS = {}


def kit():
    """the r34 WS3 sim kit (FakeAudit, FakeNode, _sim, _mod), loaded once from the real tree, read-only."""
    if 'm' not in _AS:
        spec = importlib.util.spec_from_file_location('gt_as34_kit_rn', ROOT / 'harness/kat/test_gt_audit_security_r34.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _AS['m'] = m
    return _AS['m']


def make_root(rel, text):
    d = Path(tempfile.mkdtemp(prefix='kat_reqn_r34h_'))
    for r in COPY_DIRS:
        shutil.copytree(ROOT / r, d / r, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    for r in COPY_FILES:
        (d / r).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / r, d / r)
    (d / rel).write_text(text)
    return d



def down_cls(K):
    class Down(K.FakeNode):
        def __call__(self, meth, p=None):
            raise OSError('connection refused (fake node down)')
    return Down


def forked_cls(K):
    class Forked(K.FakeNode):
        """serves other block hashes at every height (a fork / eclipse as the fingerprint sees it)"""
        def __call__(self, meth, p=None):
            r = super().__call__(meth, p)
            if meth == 'DERO.GetBlock':
                r = dict(r, block_header=dict(r['block_header'], hash=K._sha('fork' + str(p['height']))))
            return r
    return Forked


def nodes_of(K, b='ok'):
    R, c = K.real_rules_consts()
    txs, sc_bal, cps = K._flows_fixture(c)
    ch = K._chain(R, c, 800)
    cls = {'ok': K.FakeNode, 'down': down_cls(K), 'fork': forked_cls(K)}[b]
    return {'http://nodeA:1/json_rpc': K.FakeNode(ch, 1000, txs, sc_bal, cps), 'http://nodeB:2/json_rpc': cls(ch, 9000, txs, sc_bal, cps)}


def sim(K, root, nodes, daemons, need=2):
    gc, cy, sc = K._sim(root, nodes, names=('m1', 'm2', 'm3'), daemons=daemons)
    cy.a.require_nodes = need
    cy.daemon = lambda meth, p=None: nodes['http://nodeA:1/json_rpc'](meth, p)
    return gc, cy, sc


def refused(gc, cy):
    try:
        cy.audit_round(1, 15000)
        return False, 'not refused'
    except gc.NodesRefused as e:
        return cy.fees == [], str(e)[:200]


def kats(root):
    K = kit()
    out = []

    def run(name, fn):
        try:
            ok, det = fn()
            out.append((name, bool(ok), det, False))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, never a catch
            out.append((name, False, f'CRASH {type(e).__name__}: {e}', True))

    def r1():
        gc, cy, sc = sim(K, root, nodes_of(K, 'down'), {'m3': 'nodeB:2'})
        ok, why = refused(gc, cy)
        return ok and 'unreachable' in why, why

    def r2():
        gc, cy, sc = sim(K, root, nodes_of(K), {'m3': 'nodeB:2'})
        o = cy.audit_round(1, 15000)
        det = o.get('detection') or {}
        ok = (sorted(o.get('nodes') or {}) == ['m2', 'm3'] and o.get('nodes_distinct') == 2 and det.get('detection_capable') is True
              and o.get('node_assigned') == {'m1': False, 'm2': False, 'm3': True} and len(cy.fees) > 0)
        return ok, {'nodes': sorted(o.get('nodes') or {}), 'det': det, 'assigned': o.get('node_assigned')}

    def r3():
        gc, cy, sc = sim(K, root, nodes_of(K), {'m1': 'nodeB:2'})
        ok, why = refused(gc, cy)
        return ok and 'nodes_distinct 1 < 2' in why, why

    def r4():
        gc, cy, sc = sim(K, root, nodes_of(K, 'fork'), {'m3': 'nodeB:2'})
        ok, why = refused(gc, cy)
        return ok and 'chain_agree False' in why, why

    def r5():
        gc, cy, sc = sim(K, root, nodes_of(K), {'m3': 'nodeB:2'}, need=0)
        cy.a.verifier_daemon = 'nodeX:9'
        try:
            o = cy.audit_round(1, 15000)
        except Exception as e:  # noqa: BLE001 — the defect: the round (and the cycle record) is lost
            return False, f'raised {type(e).__name__}'
        v = o.get('verify') or {}
        ok = (v.get('verdict') == 'UNVERIFIABLE' and 'the verifier failed' in str((v.get('facts') or {}).get('why'))
              and 'verdict' in o and 'detection' in o and o.get('nodes_distinct') == 2)
        return ok, v

    def r6():
        gc, cy, sc = sim(K, root, nodes_of(K), {'m3': 'nodeB:2'})
        o = cy.audit_round(1, 15000, wrong=True)
        det = o.get('detection') or {}
        ok = o.get('drill_kind') == 'SPONSOR-WRONG' and det.get('nodes_distinct') == 2 and det.get('detection_capable') is True
        return ok, det

    def r7():
        gc = K._mod(root, 'cycle')
        seen = {}

        class Stub:
            def __init__(self, a):
                self.a, self.names, self.plan, self.fees, self.P = a, a.wallets.split(','), {'audits': 2, 'bounty': 15000}, [], {}
                self.run = types.SimpleNamespace(state={'scids': {}})

            def audit_round(self, task, bounty, wrong=False, drill=None):
                seen.setdefault('rounds', []).append(task)
                raise gc.NodesRefused('audit task 1: --require-nodes 2 refused before Post: x; nothing sent', {'nodes_distinct': 1})

            def record(self, start, res):
                seen['res'] = res
        for k in ('serve', 'ev', 'deploy', 'sweep_prize', 'sweep_audit', 'flush_withdraws'):
            setattr(Stub, k, lambda self, *a, **kw: None)
        Stub.height = lambda self: 100
        Stub.balance_h = lambda self, n: (10, 100)
        Stub.vars = lambda self, k: ({}, 0)
        gc.Cycle = Stub
        g = gc.gtlib
        keep = (g.ensure_bins, g.stop_proc)
        g.ensure_bins, g.stop_proc = (lambda *a, **k: None), (lambda *a, **k: None)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc = gc.main(['--network', 'sim', '--run-id', 'k', '--wallets', 'm1,m2,m3', '--contracts', 'audit',
                              '--require-nodes', '2'])
        finally:
            g.ensure_bins, g.stop_proc = keep
        res = seen.get('res') or {}
        ok = rc == 0 and seen.get('rounds') == [1] and (res.get('audits_refused') or [{}])[0].get('precheck') == {'nodes_distinct': 1} \
            and res.get('audits') == []
        return ok, {'rc': rc, 'res': res}

    def r8():
        spec = importlib.util.spec_from_file_location(f'asg_rn_{uuid.uuid4().hex[:6]}', Path(root) / 'harness/kit/audit_security_gate.py')
        g = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(g)
        tmp = Path(tempfile.mkdtemp(prefix='kat_reqn_gate_'))
        g.ROOT = tmp / 'root'
        (g.ROOT / 'harness/runtime').mkdir(parents=True)
        for rel in ('harness/gametheory', 'playbooks', 'harness/kit'):
            shutil.copytree(Path(root) / rel, g.ROOT / rel, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
        box = tmp / 'box'
        rt = box / 'harness/runtime'
        rt.mkdir(parents=True)

        def v5(net, doc):
            for f in rt.glob('gt_cycle_audit_*'):
                f.unlink()
            if doc is not None:
                (rt / f'gt_cycle_audit_{net}_20261122T000000.json').write_text(json.dumps(doc))
                # R35 GT-B126: mainnet V5 also reads the audit_verify verifier count (one seal over both nodes)
                (rt / f'gt_audit_verify_{net}.json').write_text(json.dumps({'verifier_nodes_distinct': doc.get('nodes_distinct')}))
            return next(c for c in g.gate(net, box)['checks'] if c['id'] == 'V5')['ok']
        one = v5('mainnet', {'nodes_distinct': 1, 'detection': [{'nodes_distinct': 1, 'chain_agree': True}]})
        dis = v5('mainnet', {'nodes_distinct': 2, 'detection': [{'nodes_distinct': 2, 'chain_agree': True},
                                                                 {'nodes_distinct': 2, 'chain_agree': False}]})
        two = v5('mainnet', {'nodes_distinct': 2, 'detection': [{'nodes_distinct': 2, 'chain_agree': True}]})
        none = v5('mainnet', None)
        sim1 = v5('sim', {'nodes_distinct': 1, 'detection': [{'nodes_distinct': 1, 'chain_agree': True}]})
        shutil.rmtree(tmp, ignore_errors=True)
        ok = one is False and dis is False and two is True and none is None and sim1 is True
        return ok, {'one': one, 'disagree': dis, 'two': two, 'none': none, 'sim': sim1}

    for name, fn in (('R1', r1), ('R2', r2), ('R3', r3), ('R4', r4), ('R5', r5), ('R6', r6), ('R7', r7), ('R8', r8)):
        run(name, fn)
    return out


MUTANTS = [
    ('playbooks/gt_cycle.py', "        if need:                        # R34 GT-B102", "        if False:                        # R34 GT-B102", 'the precheck is skipped'),
    ('playbooks/gt_cycle.py', "    rev = [fps[n] for n in planned if n in fps]", "    rev = list(fps.values())", 'the sponsor is counted'),
    ('playbooks/gt_cycle.py', "    if not ag:\n        why.append", "    if False:\n        why.append", 'chain_agree is ignored'),
    ('playbooks/gt_cycle.py', "        except Exception as e:  # noqa: BLE001 — R34 GT-B102: a verifier failure is UNVERIFIABLE; the record is kept",
     "        except ZeroDivisionError as e:", 'a verifier failure raises'),
    ('playbooks/gt_cycle.py', "        out['detection'] = {", "        out['_dropped'] = {", 'the detection entry is dropped'),
    ('harness/kit/audit_security_gate.py', "    v5 = None if nd is None else (out['detection_capable'] if network == 'mainnet' else True)   # R34 GT-B102",
     "    v5 = True", 'V5 back to True'),
    ('playbooks/gt_cycle.py', "            except NodesRefused as e:", "            except ZeroDivisionError as e:", 'main does not catch the refusal'),
    ('playbooks/gt_cycle.py', "            out['nodes'] = {n: sealed[n] for n in rev if n in sealed}", "            out['nodes'] = dict(sealed)",
     'the record counts the sponsor'),
]


def main():
    res = kats(ROOT)
    for k, ok, d, _c in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:400] if not ok else ''}")
    caught = 0
    for rel, a, b, why in MUTANTS:
        src = (ROOT / rel).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        d = make_root(rel, src.replace(a, b))
        try:
            r = kats(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        dead = any(not ok and not crash for _, ok, _, crash in r)
        if not dead and any(crash for *_, crash in r):
            print(f'  INVALID  {why}: only crashes {[d for _, _, d, c in r if c]}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}  [{','.join(k for k, ok, _, _ in r if not ok)}]")
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34h require-nodes KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
