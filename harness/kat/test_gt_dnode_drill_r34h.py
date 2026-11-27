#!/usr/bin/env python3
"""test_gt_dnode_drill_r34h.py — KAT: the lying-node drill D-NODE (R34 GT-B101, D-GT-75, 2026-11-22: every drill so
far planted a wrong sponsor ANSWER; none planted a wrong NODE, so "a node lies, the other auditors dissent, disp 1, C1
NODES-DISAGREE" had never run). Sim / in-process only: no mainnet, no testnet, no wallet.

  D1 audit_tasks.perturbed_rpc alters ONE value: the block hash of height `at` only (task 1), the GetSC balance by 1
     (task 3); every other call and height passes through; the wrapped node's own answer object is not changed
  D2 end to end through gt_cycle.audit_round and AT.compute: drill D-NODE on task 1, m1 (sponsor) and m2 on node 1
     (perturbed in process), m3 on node 2 -> no planted digest (planted_wrong False, drill_kind D-NODE), contract disp 1
     nd 1 nw 1, C1 NODES-DISAGREE, drill.ok True, a detection entry with nodes_distinct 2; audit_verify.drill_failed
     passes it (DRILL_EXPECT D-NODE = NODES-DISAGREE) and the standalone verify over [node 1 perturbed, node 2] labels
     the round a drill, not an alarm
  D3 (D-GT-76) mainnet D-NODE runs only after its in-process pre-flight (network 'inprocess', same drill argv) AND with
     an auditor on another node: no record, a 'sim' record, or no second-node auditor exit 2 before anything starts;
     audit_round on mainnet raises unless main() verified the pre-flight
  D4 (R34, mainnet round 7) the standalone re-verification on REAL nodes after an in-process lie reads DISPUTE-CORRECT
     (both nodes agree, the node-1 sponsor answer wrong, the node-2 dissent right): drill_failed passes it only with the
     dissent holding the truth, every verifier node on one truth and the cycle's drill.ok True; NODES-DISAGREE still passes
  --write-preflight FILE  after D1..D3 pass, run D2 in the mainnet shape (m1..m5, m3 / m5 on node 2) and write its passed
     round as the D-NODE pre-flight record (network 'inprocess'), outside the repository only
Planted defects: the perturbation is dropped (D2 reads VERIFIED, disp 0); perturbed_rpc alters nothing; D-NODE plants
a digest like D-ALL; a sim record passes as the D-NODE pre-flight; mainnet D-NODE without a second-node auditor;
audit_round runs mainnet D-NODE without the verified pre-flight.
  python3 -I harness/kat/test_gt_dnode_drill_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
COPY_DIRS = ('harness/gametheory', 'playbooks', 'harness/kit', 'gametheory/contracts')
COPY_FILES = ('harness/kat/test_gt_r34r3.py',)
_AS = {}


def kit():
    """the r34 WS3 sim kit (FakeAudit, FakeNode, _sim, _mod), loaded once from the real tree, read-only."""
    if 'm' not in _AS:
        spec = importlib.util.spec_from_file_location('gt_as34_kit_dn', ROOT / 'harness/kat/test_gt_audit_security_r34.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _AS['m'] = m
    return _AS['m']


def make_root(rel, text):
    d = Path(tempfile.mkdtemp(prefix='kat_dnode_r34h_'))
    for r in COPY_DIRS:
        shutil.copytree(ROOT / r, d / r, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    for r in COPY_FILES:
        (d / r).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / r, d / r)
    (d / rel).write_text(text)
    return d



def kats(root):
    K = kit()
    out = []

    def run(name, fn):
        try:
            ok, det = fn()
            out.append((name, bool(ok), det, False))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, never a catch
            out.append((name, False, f'CRASH {type(e).__name__}: {e}', True))

    def d1():
        AT = K._mod(root, 'at')
        base = {10: 'aa' * 32, 11: 'bb' * 32}

        def node(m, p=None):
            if m == 'DERO.GetBlock':
                return {'block_header': {'height': p['height'], 'hash': base[p['height']], 'reward': 5}}
            if m == 'DERO.GetSC':
                return {'balance': 7, 'stringkeys': {'k': 1}}
            return {'height': 99}
        keep = node('DERO.GetBlock', {'height': 10})
        w = AT.perturbed_rpc(node, 1, at=10)
        h10, h11 = w('DERO.GetBlock', {'height': 10}), w('DERO.GetBlock', {'height': 11})
        w3 = AT.perturbed_rpc(node, 3)
        ok = (h10['block_header']['hash'] != base[10] and len(h10['block_header']['hash']) == 64
              and h11['block_header'] == node('DERO.GetBlock', {'height': 11})['block_header']
              and h10['block_header']['reward'] == 5 and w('DERO.GetInfo') == {'height': 99}
              and w3('DERO.GetSC', {'scid': 'x'})['balance'] == 8 and w3('DERO.GetSC', {'scid': 'x'})['stringkeys'] == {'k': 1}
              and keep['block_header']['hash'] == base[10])
        return ok, {'h10': h10, 'h11': h11}

    st = {}

    def d2():
        R, c = K.real_rules_consts()
        nodes = K._nodes(R, c)
        gc, cy, sc = K._sim(root, nodes, names=('m1', 'm2', 'm3'), daemons={'m3': 'nodeB:2'})
        o = cy.audit_round(1, 15000, drill='D-NODE')
        v = o['verdict']
        av = K._mod(root, 'verify')
        ver = o.get('verify') or {}
        df = av.drill_failed('D-NODE', ver.get('verdict'), ver.get('facts'), (o.get('drill') or {}).get('ok'))
        AT = K._mod(root, 'at')
        lie = AT.perturbed_rpc(nodes['http://nodeA:1/json_rpc'], 1, at=o['from'])
        rec = {'results': {'audits': [{'audit_round': o['audit_round'], 'task': 1, 'drill_kind': 'D-NODE', 'drill': o.get('drill')}]}}
        doc = av.verify(sc.vars(), [o['audit_round']], [('node1', lie), ('node2', nodes['http://nodeB:2/json_rpc'])], [rec], floor=0)
        row = doc['rounds'][0]
        ok = (o.get('planted_wrong') is False and o.get('drill_kind') == 'D-NODE' and int(v['disp']) == 1
              and int(v['nd']) == 1 and int(v['nw']) == 1 and ver.get('verdict') == 'NODES-DISAGREE'
              and (o.get('drill') or {}).get('ok') is True and (o.get('detection') or {}).get('nodes_distinct') == 2
              and df is None and row['verdict'] == 'NODES-DISAGREE' and row['drill'] == 'D-NODE'
              and doc['alarms_not_drill'] == [] and doc['drill_failures'] == [])
        return ok, {'verdict': v, 'verify': ver.get('verdict'), 'drill': o.get('drill'), 'df': df, 'row': row['verdict']}

    def d3():
        """R34 (D-GT-76): mainnet D-NODE only after its IN-PROCESS pre-flight with the same drill argv and with an auditor
        on another node; a 'sim' record, no record, or no second-node auditor is refused before anything starts; inside
        audit_round mainnet still raises unless main() verified the pre-flight."""
        R, c = K.real_rules_consts()
        nodes = K._nodes(R, c)
        gc, cy, sc = K._sim(root, nodes, names=('m1', 'm2', 'm3'), daemons={'m3': 'nodeB:2'})
        o = cy.audit_round(1, 15000, drill='D-NODE')
        o['drill_argv'] = gc.drill_argv('D-NODE', None, 1, 2)
        tmp = Path(tempfile.mkdtemp(prefix='kat_dnode_pre_'))
        sim_rec, inp_rec = tmp / 'sim.json', tmp / 'inprocess.json'
        sim_rec.write_text(json.dumps({'network': 'sim', 'results': {'audits': [o]}}))
        inp_rec.write_text(json.dumps({'network': 'inprocess', 'results': {'audits': [o]}}))
        reached = []

        class Stop(Exception):
            pass

        def no_cycle(a):                     # nothing may start: a refused run that gets this far is stopped here
            reached.append(getattr(a, 'drill_preflight', None))
            raise Stop()
        gc.Cycle = no_cycle
        base = ['--network', 'mainnet', '--mainnet-confirm', '--drill', 'D-NODE', '--wallets', 'm1,m2,m3', '--audit-tasks', '1']
        rcs = {}
        for name, extra in (('none', []), ('sim', ['--drill-preflight', str(sim_rec)]),
                            ('inproc-no-node2', ['--drill-preflight', str(inp_rec)]),
                            ('inproc-node2', ['--drill-preflight', str(inp_rec), '--auditor-daemon', 'm3=127.0.0.1:20102'])):
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    rcs[name] = gc.main(base + extra)
                except Stop:
                    rcs[name] = 'reached the cycle'
        cy.a.network = 'mainnet'
        n0 = len(cy.fees)
        try:
            cy.audit_round(1, 15000, drill='D-NODE')
            raised = False
        except RuntimeError as e:
            raised = 'D-NODE' in str(e)
        shutil.rmtree(tmp, ignore_errors=True)
        ok = (rcs == {'none': 2, 'sim': 2, 'inproc-no-node2': 2, 'inproc-node2': 'reached the cycle'} and len(reached) == 1
              and raised and len(cy.fees) == n0)
        return ok, {'rcs': rcs, 'raised': raised}

    def d4():
        av = K._mod(root, 'verify')
        good = {'dissent_correct': True, 'node_truths': {'node1': 't' * 12, 'node2': 't' * 12}}
        r = {
            'pass': av.drill_failed('D-NODE', 'DISPUTE-CORRECT', good, True),
            'no_cycle_ok': av.drill_failed('D-NODE', 'DISPUTE-CORRECT', good, None),
            'two_truths': av.drill_failed('D-NODE', 'DISPUTE-CORRECT', dict(good, node_truths={'node1': 'a' * 12, 'node2': 'b' * 12}), True),
            'dissent_wrong': av.drill_failed('D-NODE', 'DISPUTE-CORRECT', dict(good, dissent_correct=False), True),
            'disagree': av.drill_failed('D-NODE', 'NODES-DISAGREE', {}, True),
            'verified': av.drill_failed('D-NODE', 'VERIFIED', good, True),
        }
        ok = (r['pass'] is None and r['disagree'] is None and all(r[k] for k in ('no_cycle_ok', 'two_truths', 'dissent_wrong', 'verified')))
        return ok, r

    for name, fn in (('D1', d1), ('D2', d2), ('D3', d3), ('D4', d4)):
        run(name, fn)
    return out


MUTANTS = [
    ('playbooks/gt_cycle.py', "            node_rpc = {n: (lie if daemons.get(n, self.net['daemon']) == self.net['daemon'] else r) for n, r in node_rpc.items()}",
     "            node_rpc = dict(node_rpc)", 'the perturbation is dropped'),
    ('harness/gametheory/audit_tasks.py', "                bh[field] = _alter(bh.get(field))", "                pass", 'perturbed_rpc alters nothing (blocks)'),
    ('playbooks/gt_cycle.py', "        plants = kind not in (None, 'D-NODE')", "        plants = kind is not None", 'D-NODE plants a digest'),
    ('playbooks/gt_cycle.py', "    want = 'inprocess' if kind == 'D-NODE' else 'sim'", "    want = 'sim'", 'a sim record passes as the D-NODE pre-flight'),
    ('playbooks/gt_cycle.py', "    if a.drill == 'D-NODE' and a.network == 'mainnet' and not any(", "    if False and not any(",
     'mainnet D-NODE runs without a second-node auditor'),
    ('playbooks/gt_cycle.py', "            pre_ok = self.a.network in ('sim', 'testnet') or (self.a.network == 'mainnet' and getattr(self.a, 'dnode_preflight_ok', False))",
     "            pre_ok = True", 'audit_round runs D-NODE on mainnet without the verified pre-flight'),
    ('harness/gametheory/audit_verify.py', "        if (facts or {}).get('dissent_correct') and len(truths) == 1 and cycle_ok is True:",
     "        if (facts or {}).get('dissent_correct'):", 'a real-node D-NODE pass ignores node agreement and the cycle check'),
]


def write_preflight(out):
    """R34 GT-B101 (D-GT-76): the D-NODE pre-flight record, from D2 in the MAINNET shape (m1 sponsor, m2 / m4 on node 1
    perturbed in process, m3 / m5 on node 2; task 1; 4 auditors), written only when that round passed. Returns rc."""
    import time as _t
    out = Path(out).resolve()
    if out == ROOT or ROOT in out.parents:
        print(f'refused: {out} is inside the repository (the pre-flight record lives outside it)')
        return 2
    K = kit()
    R, c = K.real_rules_consts()
    nodes = K._nodes(R, c)
    gc, cy, sc = K._sim(ROOT, nodes, names=('m1', 'm2', 'm3', 'm4', 'm5'), daemons={'m3': 'nodeB:2', 'm5': 'nodeB:2'})
    o = cy.audit_round(1, 15000, drill='D-NODE')
    ver = (o.get('verify') or {}).get('verdict')
    if not ((o.get('drill') or {}).get('ok') is True and ver == 'NODES-DISAGREE' and int(o['verdict']['disp']) == 1):
        print(f"refused: the mainnet-shaped in-process D-NODE round did not pass: drill {o.get('drill')} verify {ver} verdict {o.get('verdict')}")
        return 3
    o['drill_argv'] = gc.drill_argv('D-NODE', None, 1, 4)
    rec = {'network': 'inprocess', 'record': 'R34 GT-B101 D-NODE pre-flight (test_gt_dnode_drill_r34h --write-preflight: '
           'gt_cycle.audit_round over a fake audit contract, node 1 perturbed in process, node 2 honest)',
           'measured_at': _t.strftime('%Y-%m-%dT%H:%M:%S%z'), 'results': {'audits': [o]}}
    out.write_text(json.dumps(rec, indent=1, sort_keys=True, default=str) + '\n')
    print(f"wrote {out}: drill ok, C1 {ver}, verdict {o['verdict']}, argv {o['drill_argv']}")
    return 0


def main():
    if '--write-preflight' in sys.argv:
        res = kats(ROOT)
        if not all(ok for _, ok, _, _ in res):
            print('refused: a KAT failed; no pre-flight written')
            return 1
        return write_preflight(sys.argv[sys.argv.index('--write-preflight') + 1])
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
    print(f'r34h D-NODE drill KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
