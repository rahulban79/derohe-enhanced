#!/usr/bin/env python3
"""test_gt_mixed_source_r35a.py — KAT: mixed-source audits and the failover node's network identity (R35 GT-B132,
R35-GT7; harness/gametheory/cycle_audit.py read_provenance / mixed_source / --pin, harness/gametheory/gt_gate.py G36,
harness/kit/audit_security_gate.py V5, playbooks/gtlib.py rpc_read / node_network / verify_node_network).
Offline: every node is a fake; records live in a temp dir. Nothing is sent, nothing under the tree is written.

  M1 read_provenance: all reads on node 1 -> single source; node 1 failing after k reads (a fake through rpc_read)
     -> node 2 answers the rest, reads_by_node names both, mixed true; failed reads are counted, never as a node
  M2 mixed_source: a written audit with daemon.mixed; a pre-R35 audit with only a failover tally naming node 2; the
     live node-1-only audit in harness/runtime is NOT mixed
  M3 cycle_audit main: failover tally with a node-2 read -> daemon.mixed true, single_source false; --pin reads the
     declared daemon only (no failover call) and writes a single-source audit
  M4 G36: 5/5 measured with a mixed audit -> INFO naming the pinned re-read; the same audit unmixed -> PASS
  M5 V5: a two-node audit that is mixed -> not detection-capable (False on mainnet); unmixed -> True
  M6 node_network: mainnet (testnet false, network ''), testnet, simulator, unknown (no boolean testnet)
  M7 rpc_read: node 2 on testnet -> NetworkMismatch, logged, never failed over past; node 1 on a simulator ->
     refused before its answer is used; a GetInfo read verifies on its own answer (no extra call); each node is
     verified once per process (3 GetSC reads -> 1 identity GetInfo)
Planted defects: a mismatch accepted; the verification cache always hit; non-GetInfo reads unverified; an unknown
identity taken as mainnet; a mismatch failed over past; mixed never set; daemon.mixed ignored; the pre-R35 tally
ignored; failed reads counted as a node; G36 ignores mixed; V5 ignores mixed; --pin still fails over.
  python3 -I harness/kat/test_gt_mixed_source_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_mixed_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
F = {'gl': ROOT / 'playbooks/gtlib.py', 'ca': ROOT / 'harness/gametheory/cycle_audit.py',
     'gg': ROOT / 'harness/gametheory/gt_gate.py', 'sg': ROOT / 'harness/kit/audit_security_gate.py'}
N1, N2 = '127.0.0.1:10102', '127.0.0.1:20102'
MAIN = {'testnet': False, 'network': '', 'height': 7950000, 'topoheight': 7950000}
for sub in ('playbooks', 'harness/gametheory'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'kmx_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def fake_nodes(n1_ok_reads=10 ** 9, ident=None):
    """rpc(hp, method, params): node 1 answers its first n1_ok_reads non-identity reads then fails; ident: {hp: GetInfo}"""
    st = {'n1': 0, 'calls': []}
    ident = ident or {}

    def rpc(hp, m, p=None):
        st['calls'].append((hp, m))
        if m == 'DERO.GetInfo':
            return dict(ident.get(hp, MAIN))
        if hp == N1:
            st['n1'] += 1
            if st['n1'] > n1_ok_reads:
                raise RuntimeError(f'{m} at {hp}: connection refused')
        return {'from': hp}
    return rpc, st


def kats(src):
    out = []
    gl = load('gl', src['gl'])
    sys.modules['gtlib'] = gl
    ca = load('ca', src['ca'])
    ca._lib = lambda: (None, gl)

    def m1():
        one = ca.read_provenance({f'DERO.GetBlock@{N1}': 5, f'DERO.GetInfo@{N1}': 1}, N1)
        rpc, _ = fake_nodes(n1_ok_reads=3)
        log = ca._ReadCounts()
        for _ in range(6):
            gl.rpc_read('DERO.GetBlock', {'height': 1}, nodes=[N1, N2], rpc=rpc, log=log)
        mix = ca.read_provenance(log.counts, N1)
        failed = ca.read_provenance({f'DERO.GetBlock@{N1}': 4, 'DERO.GetBlock@None': 2}, N1)
        ok = (one['mixed'] is False and one['single_source'] is True and one['reads_by_node'] == {N1: 6}
              and mix['mixed'] is True and mix['single_source'] is False and mix['reads_by_node'] == {N1: 3, N2: 3}
              and failed['mixed'] is False and failed['reads_failed'] == 2 and failed['reads_by_node'] == {N1: 4})
        return ok, (one, mix, failed)
    out.append(('M1',) + tuple(guard(m1)))

    def m2():
        a = ca.mixed_source({'daemon': {'rpc': N1, 'mixed': True}})
        b = ca.mixed_source({'daemon': {'rpc': N1, 'failover_reads': {f'DERO.GetBlock@{N1}': 9, f'DERO.GetSC@{N2}': 1}}})
        live = json.loads((ROOT / 'harness/runtime/gt_cycle_audit_mainnet.json').read_text())
        c = ca.mixed_source(live)
        d = ca.mixed_source({'daemon': {'rpc': N1, 'failover_reads': {f'DERO.GetBlock@{N1}': 9}}})
        return (a is True and b is True and c is False and d is False), (a, b, c, d)
    out.append(('M2',) + tuple(guard(m2)))

    def run_main(pin, tally):
        m = load('ca', src['ca'])
        m._lib = lambda: (None, gl)
        tree = TMP / uuid.uuid4().hex[:6]
        (tree / 'harness/runtime').mkdir(parents=True)
        rdir = gl.GT_HOME / 'runs' / 'kat-mixed'
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / 'state.json').write_text(json.dumps({'scids': {'prize': 'ab' * 32}}))
        (rdir / 'events.jsonl').write_text('')
        stem = uuid.uuid4().hex[:6]
        rec = tree / 'harness/runtime' / f'gt_cycle_mainnet_{stem}.json'
        rec.write_text(json.dumps({'network': 'mainnet', 'run': 'kat-mixed', 'wallets': []}))
        m.ROOT, m.OUT = tree, tree / 'harness/runtime/gt_cycle_audit_mainnet.json'
        calls = []
        m.rpc = lambda meth, p, network='mainnet', daemon=None, failover=False: calls.append((meth, daemon, failover)) or {}
        m.chain_floor = lambda nrpc, net, daemon: (nrpc('DERO.GetInfo', None), 7498540)[1]
        m.wallet_addresses = lambda names, n: {}
        m.external_flows = lambda n, r: None
        m.audit = lambda *a, **k: {'rounds': [{'round': 1}], 'game_settled': True, 'sum_check': {'ok': True, 'not_played': []}}
        m._scread = lambda: type('S', (), {'read_vars': staticmethod(lambda *a, **k: {'stringkeys': {}})})()
        m.READS.counts.update(tally)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = m.main(['--record', str(rec), '--write', '--no-metrics', '--network', 'mainnet'] + (['--pin'] if pin else []))
        per = tree / 'harness/runtime' / f'gt_cycle_audit_mainnet_{stem}.json'
        return rc, (json.loads(per.read_text()) if per.exists() else {}), calls

    def m3():
        rc1, a1, c1 = run_main(False, {f'DERO.GetBlock@{N1}': 7, f'DERO.GetSC@{N2}': 1})
        rc2, a2, c2 = run_main(True, {})
        d1, d2 = a1.get('daemon') or {}, a2.get('daemon') or {}
        ok = (rc1 == 0 and d1.get('mixed') is True and d1.get('single_source') is False and d1.get('reads_by_node') == {N1: 7, N2: 1}
              and c1 and all(f for _, _, f in c1)
              and rc2 == 0 and d2.get('mixed') is False and d2.get('pinned') is True and d2.get('single_source') is True
              and c2 and all((d == N1 and f is False) for _, d, f in c2))
        return ok, (rc1, d1, c1[:2], rc2, d2, c2[:2])
    out.append(('M3',) + tuple(guard(m3)))

    def g36_root(mixed):
        r = TMP / uuid.uuid4().hex[:6]
        (r / 'harness/runtime').mkdir(parents=True)
        steps = {s: {'status': 'measured', 'evidence': 'harness/runtime/rec.json'} for s in
                 ('registered', 'mined_credited', 'roles_funded', 'contract_deployed', 'game_settled')}
        (r / 'harness/runtime/gt_mainnet_cycle.json').write_text(json.dumps({'steps': steps}))
        dm = {'rpc': N1, 'mixed': mixed, 'reads_by_node': {N1: 5, N2: 1} if mixed else {N1: 6}}
        (r / 'harness/runtime/gt_cycle_audit_mainnet.json').write_text(json.dumps(
            {'record': 'harness/runtime/rec.json', 'game_settled': True, 'sum_check': {'ok': True}, 'daemon': dm}))
        return r

    def m4():
        sys.modules['cycle_audit'] = ca
        gg = load('gg', src['gg'])
        a = gg.g36(g36_root(True))
        b = gg.g36(g36_root(False))
        return (a[0] == 'INFO' and 'mixed-source' in a[1] and '--pin --write' in a[1] and b[0] is True), (a, b)
    out.append(('M4',) + tuple(guard(m4)))

    def v5(mixed):
        sg = load('sg', src['sg'])

        def mod(rel, name):           # the real modules of this tree; ROOT below points the record globs at a temp dir
            if rel.endswith('cycle_audit.py'):
                return ca
            spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', ROOT / rel)
            mm = importlib.util.module_from_spec(spec)
            sys.path.insert(0, str((ROOT / rel).parent))
            spec.loader.exec_module(mm)
            return mm
        tree = TMP / uuid.uuid4().hex[:6]
        (tree / 'harness/runtime').mkdir(parents=True)
        (tree / 'harness/runtime/gt_cycle_audit_mainnet_20990101T000000.json').write_text(json.dumps(
            {'nodes_distinct': 2, 'detection': [{'chain_agree': True}],
             'daemon': {'rpc': N1, 'mixed': mixed, 'reads_by_node': {N1: 5, N2: 1} if mixed else {N1: 6}}}))
        (tree / 'harness/runtime/gt_audit_verify_mainnet.json').write_text(json.dumps(   # R35 merge with GT-B126: one seal, 2 nodes
            {'schema': 'gt_audit_verify/1 (r34 WS3)', 'rounds': [{'round': 0, 'verdict': 'VERIFIED', 'drill': None,
             'drill_failed': None, 'facts': {}}], 'summary': {'VERIFIED': 1}, 'alarms_not_drill': [], 'drill_failures': [],
             'measured_at': '2026-11-25T00:00:00+00:00', 'verifier_nodes_distinct': 2, 'verifier_chain_agree': True}))
        sg._mod = mod
        sg.ROOT = tree
        with contextlib.redirect_stdout(io.StringIO()):
            o = sg.gate('mainnet', box=TMP / 'nobox')
        c = next(x for x in o['checks'] if x['id'] == 'V5')
        return c['ok'], o['detection_capable'], o.get('mixed_source'), c['why']

    def m5():
        a, b = v5(True), v5(False)
        return (a[0] is False and a[1] is False and a[2] is True and 'mixed-source' in a[3]
                and b[0] is True and b[1] is True and b[2] is False), (a, b)
    out.append(('M5',) + tuple(guard(m5)))

    def m6():
        got = [gl.node_network(MAIN), gl.node_network({'testnet': True, 'network': ''}),
               gl.node_network({'testnet': True, 'network': 'Simulator'}), gl.node_network({'height': 1}),
               gl.node_network({'testnet': 'false'}), gl.node_network(None)]
        return got == ['mainnet', 'testnet', 'simulator', None, None, None], got
    out.append(('M6',) + tuple(guard(m6)))

    def m7():
        gl._NET_VERIFIED.clear()
        rpc, st = fake_nodes(n1_ok_reads=0, ident={N2: {'testnet': True, 'network': ''}})
        log = []
        try:
            gl.rpc_read('DERO.GetSC', {}, nodes=[N1, N2], rpc=rpc, log=log)
            a = 'read'
        except gl.NetworkMismatch:
            a = 'mismatch'
        except RuntimeError as ex:
            a = f'error {ex}'[:60]
        a_log = bool(log) and log[-1].get('network_mismatch') == N2 and log[-1]['ok'] is False
        a_used = (N2, 'DERO.GetSC') not in st['calls']
        gl._NET_VERIFIED.clear()
        rpc, st = fake_nodes(ident={N1: {'testnet': True, 'network': 'Simulator'}})
        try:
            gl.rpc_read('DERO.GetBlock', {}, nodes=[N1, N2], rpc=rpc, log=[])
            b = 'read'
        except gl.NetworkMismatch:
            b = 'mismatch'
        b_used = (N1, 'DERO.GetBlock') not in st['calls'] and not any(hp == N2 for hp, _ in st['calls'])
        gl._NET_VERIFIED.clear()
        rpc, st = fake_nodes()
        gl.rpc_read('DERO.GetInfo', None, nodes=[N1, N2], rpc=rpc, log=[])
        c = st['calls'] == [(N1, 'DERO.GetInfo')]
        gl._NET_VERIFIED.clear()
        rpc, st = fake_nodes()
        for _ in range(3):
            gl.rpc_read('DERO.GetSC', {}, nodes=[N1, N2], rpc=rpc, log=[])
        d = [m for _, m in st['calls']].count('DERO.GetInfo') == 1 and len(st['calls']) == 4
        return (a == 'mismatch' and a_log and a_used and b == 'mismatch' and b_used and c and d), (a, a_log, a_used, b, b_used, c, d, st['calls'])
    out.append(('M7',) + tuple(guard(m7)))
    return out


MUTANTS = [
    ('gl', "    if got != want:\n        raise NetworkMismatch(", "    if False:\n        raise NetworkMismatch(", 'a mismatch accepted'),
    ('gl', "    if _NET_VERIFIED.get(hp) == want:\n        return None", "    if True:\n        return None",
     'the verification cache always hit'),
    ('gl', "            if method != 'DERO.GetInfo':\n                verify_node_network(hp, rpc, network)\n", "",
     'non-GetInfo reads unverified'),
    ('gl', "    if not isinstance(info, dict) or not isinstance(info.get('testnet'), bool):\n        return None",
     "    if not isinstance(info, dict) or not isinstance(info.get('testnet'), bool):\n        return 'mainnet'",
     'an unknown identity taken as mainnet'),
    ('gl', "            del log[:-READ_LOG_MAX]\n            raise\n", "            del log[:-READ_LOG_MAX]\n            continue\n",
     'a mismatch failed over past'),
    ('ca', "    mixed = any(nd != declared for nd in by)", "    mixed = False", 'mixed never set'),
    ('ca', "    if d.get('mixed') is True:\n        return True", "    if False:\n        return True", 'daemon.mixed ignored'),
    ('ca', "    return bool(fr) and read_provenance(fr, d.get('rpc'))['mixed']", "    return False", 'the pre-R35 tally ignored'),
    ('ca', "        if node in (None, 'None'):", "        if False:", 'failed reads counted as a node'),
    ('gg', "        if cycle_audit.mixed_source(au):", "        if False:", 'G36 ignores mixed'),
    ('sg', "nd_eff >= 2 and vnd == nd and agree and not mixed)", "nd_eff >= 2 and vnd == nd and agree)", 'V5 ignores mixed'),
    ('ca', "if (a.daemon or a.pin) else", "if a.daemon else", '--pin still fails over'),
]


def main():
    base = {k: p.read_text() for k, p in F.items()}
    res = kats(base)
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(dict(base, **{key: base[key].replace(a, b)}))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        bad = [(k, d) for k, ok, d in r if ok is not True]
        if bad and all(str(d).startswith('CRASH') for _, d in bad):
            print(f'  INVALID  {why}: crash {bad[0][1][:120]}')
            continue
        caught += bool(bad)
        print(f"  {'caught  ' if bad else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a mixed-source / network identity KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · '
          f'planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
