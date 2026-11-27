#!/usr/bin/env python3
"""test_gt_send_sequence_r34i.py — KAT: the read-only failover (gtlib.rpc_read) is wired into the watcher / audit read
paths and refused inside every send path (R34 GT-B93, D-GT-75, 2026-11-22: gtlib had rpc_read + send_sequence but no
caller used them, so nothing stopped a read answered by node 2 from feeding a send on node 1). Offline: fake nodes
(gtlib.rpc_call patched in-process, restored after), fake cycles; nothing is sent, nothing is written to the tree.

  S1 gt_cycle Cycle.send: a failover read inside the transfer step raises ReadRefused (send runs in a send_sequence)
  S2 gt_cycle Cycle.call: a failover read inside the balance read before the send raises ReadRefused
  S3 gt_cycle Cycle.deploy: a failover read before the install send raises ReadRefused
  S4 gt_pool_cycle PoolCycle.install and prove_call run in a send_sequence
  S5 gt_sponsor cmd_run and S6 gt_watch poll run in a send_sequence
  S7 outside a sequence rpc_read answers (node 1 down -> node 2, logged) and the sequence stack is empty again after
     every path above, an exception included
  S8 cycle_audit.rpc(failover=True) on mainnet: node 1 down -> node 2 answers through rpc_read, counted per
     method@node; an explicit --daemon is never failed over
  S9 pool_census.read_one (default call): node 1 down -> GetInfo / GetSC from node 2, read_at.answered_by names it
  S10 gt_watch.tip_read for node 1's endpoint fails over to node 2; for another endpoint it reads that one only
Planted defects: each @sending decorator dropped (send / call / deploy), the decorator without its send_sequence, the
pool install / prove_call decorators dropped, gt_sponsor and gt_watch without their sequence, cycle_audit and
pool_census without the failover branch.
  python3 -I harness/kat/test_gt_send_sequence_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_sendseq_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
import gtlib  # noqa: E402

F = {'cy': ROOT / 'playbooks/gt_cycle.py', 'pc': ROOT / 'playbooks/gt_pool_cycle.py', 'sp': ROOT / 'playbooks/gt_sponsor.py',
     'gw': ROOT / 'playbooks/gt_watch.py', 'ca': ROOT / 'harness/gametheory/cycle_audit.py',
     'ps': ROOT / 'harness/gametheory/pool_census.py'}
N1, N2 = gtlib.READ_NODES


class Stop(Exception):
    pass


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'ks_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def probe():
    """a failover read: 'refused' (ReadRefused) inside a send sequence, else 'read'"""
    try:
        gtlib.rpc_read('DERO.GetInfo', None, rpc=lambda hp, m, p: {'height': 1, 'testnet': False}, log=[])   # R35 GT-B132: mainnet identity
        return 'read'
    except gtlib.ReadRefused:
        return 'refused'


def node1_down(hp, m, p=None, **kw):
    if hp == N1:
        raise RuntimeError(f'{m} at {hp}: connection refused')
    if m == 'DERO.GetInfo':
        return {'height': 7930500, 'topoheight': 7930500, 'prunedheight': 7930057, 'testnet': False, 'network': ''}
    if m == 'DERO.GetSC':
        return {'stringkeys': {'ver': '3'}, 'balance': 1}
    return {}


def cycle_fake(cy):
    c = object.__new__(cy.Cycle)
    c.names = ['m1', 'm2']
    c.a = types.SimpleNamespace(network='sim', run_id='kat')
    c.run = types.SimpleNamespace(state={'scids': {'attest': 'ab' * 32}}, save=lambda: None)
    c.t0, c.bh_of, c.fees, c._unresolved, c.gas_cache, c.addr = 0, {}, [], [], {}, {'m1': 'x', 'm2': 'y'}
    c.ev = lambda *a, **k: None
    c.wait_height = lambda h: None
    c.height = lambda: 100
    c.confirm_wait = lambda n, t: None
    c.fee_of = lambda n, t: 1
    c.gas_estimate = lambda *a: None
    return c


def kats(src):
    out, seen = [], {}
    cy = load('cy', src['cy'])
    # S1 send: the probe runs where the wallet transfer is made
    c = cycle_fake(cy)
    c.wallet = lambda n, m, p=None: (seen.__setitem__('S1', probe()), {'txid': 'aa' * 32})[1]
    c.wait_tx = lambda txid, timeout=1800: {'block_height': 5}
    try:
        c.send('m1', {}, 'attest.X')
    except Exception as e:  # noqa: BLE001
        seen['S1'] = f'{type(e).__name__}'
    out.append(('S1', seen.get('S1') == 'refused', seen.get('S1')))
    # S2 call: the probe in the balance read before the send
    c = cycle_fake(cy)
    c.balance = lambda n, scid=None: (seen.setdefault('S2', probe()), 0)[1]
    c.send = lambda n, p, what: 'bb' * 32
    try:
        c.call('m1', 'attest', 'X')
    except Exception as e:  # noqa: BLE001
        seen['S2'] = f'{type(e).__name__}: {e}'
    out.append(('S2', seen.get('S2') == 'refused', seen.get('S2')))
    # S3 deploy: the probe in the balance read before the install send (the real, listed gt_attest.bas)
    c = cycle_fake(cy)
    c.run.state['scids'] = {}
    saved = dict(cy.CONTRACTS)
    cy.CONTRACTS.clear()
    cy.CONTRACTS['attest'] = 'gt_attest.bas'
    c.balance = lambda n, scid=None: (seen.setdefault('S3', probe()), 0)[1]

    def stop(n, p, what):
        raise Stop(what)
    c.send = stop
    try:
        c.deploy()
    except Stop:
        pass
    except Exception as e:  # noqa: BLE001
        seen['S3'] = f'{type(e).__name__}: {e}'
    cy.CONTRACTS.clear()
    cy.CONTRACTS.update(saved)
    out.append(('S3', seen.get('S3') == 'refused', seen.get('S3')))
    # S4 the pool cycle: install and prove_call (the probe is their first step)
    sv = sys.modules.get('gt_cycle')
    sys.modules['gt_cycle'] = cy
    try:
        pc = load('pc', src['pc'])
    finally:
        if sv is not None:
            sys.modules['gt_cycle'] = sv
    p = object.__new__(pc.PoolCycle)
    p.names, p.code_versions, p.pool_version, p.beacon_version = ['m1'], {}, 3, 2
    p.run = types.SimpleNamespace(state={'scids': {}}, save=lambda: None)

    def stop4(n, q, what):
        seen.setdefault('S4i', probe())
        raise Stop(what)
    p.send = stop4
    try:
        p.install()
    except Stop:
        pass
    p.call = lambda *a, **k: (seen.setdefault('S4p', probe()), (_ for _ in ()).throw(Stop('call')))[1]
    p.send = lambda *a, **k: (seen.setdefault('S4p', probe()), (_ for _ in ()).throw(Stop('send')))[1]
    p.daemon = lambda *a, **k: (seen.setdefault('S4p', probe()), (_ for _ in ()).throw(Stop('daemon')))[1]
    p.vars = lambda *a, **k: (seen.setdefault('S4p', probe()), (_ for _ in ()).throw(Stop('vars')))[1]
    p.ev = lambda *a, **k: (seen.setdefault('S4p', probe()), None)[1]
    try:
        p.prove_call('m1', 'ProveBlock', 7930100)
    except Exception:  # noqa: BLE001 — any first step of prove_call stops the fake
        pass
    out.append(('S4', (seen.get('S4i'), seen.get('S4p')) == ('refused', 'refused'), (seen.get('S4i'), seen.get('S4p'))))
    # S5 gt_sponsor cmd_run, S6 gt_watch poll (the inner bodies replaced by the probe)
    sp = load('sp', src['sp'])
    sp._cmd_run = lambda a: probe()
    r5 = sp.cmd_run(types.SimpleNamespace())
    out.append(('S5', r5 == 'refused', r5))
    gw = load('gw', src['gw'])
    gw._poll = lambda *a, **k: probe()
    r6 = gw.poll(None, None, None, None, None, None, None, None)
    out.append(('S6', r6 == 'refused', r6))
    # S7 outside every sequence
    log = []
    try:
        r7 = gtlib.rpc_read('DERO.GetInfo', None, rpc=node1_down, log=log)
    except Exception as e:  # noqa: BLE001
        r7 = f'{type(e).__name__}'
    out.append(('S7', isinstance(r7, dict) and log and log[-1]['node'] == N2 and log[-1]['failover'] is True
                and gtlib.in_send_sequence() is None, (r7, log[-1:] if log else None, gtlib.in_send_sequence())))
    # S8 cycle_audit.rpc: failover on mainnet without --daemon; an explicit daemon reads that node only
    saved_call = gtlib.rpc_call
    gtlib.rpc_call = node1_down
    try:
        ca = load('ca', src['ca'])

        def no_http(*a, **k):
            raise ConnectionError('node 1 down (KAT: no HTTP)')
        ca.urllib = types.SimpleNamespace(request=types.SimpleNamespace(Request=lambda *a, **k: None, urlopen=no_http))
        try:
            got = ca.rpc('DERO.GetInfo', None, 'mainnet', None, failover=True)
        except Exception as e:  # noqa: BLE001
            got = f'{type(e).__name__}'
        try:
            pinned = ca.rpc('DERO.GetInfo', None, 'mainnet', N2, failover=True)
            pinned = 'read through rpc_read'
        except ConnectionError:
            pinned = 'pinned (urllib)'
        except Exception as e:  # noqa: BLE001
            pinned = f'{type(e).__name__}'
        out.append(('S8', isinstance(got, dict) and ca.READS.counts == {f'DERO.GetInfo@{N2}': 1} and pinned == 'pinned (urllib)',
                    (got, ca.READS.counts, pinned)))
        # S9 pool_census.read_one default call
        ps = load('ps', src['ps'])
        ps.node_rpc = lambda hp, m, p: no_http()
        seen9 = []
        ps.read_census = lambda call, scid, topo=None, scr=None: (seen9.append(call('DERO.GetSC', {'scid': scid, 'topoheight': topo})), {'state': 'ok'})[1]
        try:
            v = ps.read_one(N1, 'ab' * 32)
        except Exception as e:  # noqa: BLE001
            v = {'error': f'{type(e).__name__}: {e}'}
        out.append(('S9', (v.get('read_at') or {}).get('answered_by') == [N2] and seen9 and seen9[0].get('balance') == 1, v))
        # S10 gt_watch.tip_read
        t1 = gw.tip_read(f'http://{N1}/json_rpc', gtlib)
        other = []
        t2 = gw.tip_read('http://127.0.0.1:47102/json_rpc', gtlib, rpc=lambda hp, m, p: (other.append(hp), {'height': 9})[1])
        out.append(('S10', t1.get('prunedheight') == 7930057 and t2 == {'height': 9} and other == ['127.0.0.1:47102'],
                    (t1, t2, other)))
    finally:
        gtlib.rpc_call = saved_call
    out.append(('S7b', gtlib.in_send_sequence() is None, gtlib.in_send_sequence()))
    return out


DEC = "    @sending                                      # R34 GT-B93: no failover read inside a send\n"
PDEC = "    @gt_cycle.sending                             # R34 GT-B93: no failover read inside a send\n"
MUTANTS = [
    ('cy', DEC + "    def send(self, n, p, what):\n", "    def send(self, n, p, what):\n", 'Cycle.send not in a sequence'),
    ('cy', DEC + "    def call(self, n, key, entry, args=(), dero=0, asset=None):\n",
     "    def call(self, n, key, entry, args=(), dero=0, asset=None):\n", 'Cycle.call not in a sequence'),
    ('cy', DEC + "    def deploy(self):\n", "    def deploy(self):\n", 'Cycle.deploy not in a sequence'),
    ('cy', "        with gtlib.send_sequence(f'gt_cycle.{fn.__name__}'):\n", "        if True:\n",
     'the sending decorator opens no sequence'),
    ('pc', PDEC + "    def install(self):\n", "    def install(self):\n", 'PoolCycle.install not in a sequence'),
    ('pc', PDEC + "    def prove_call(self, prover, entry, h):\n", "    def prove_call(self, prover, entry, h):\n",
     'PoolCycle.prove_call not in a sequence'),
    ('sp', "    with gtlib.send_sequence('gt_sponsor.run'):\n", "    if True:\n", 'gt_sponsor run not in a sequence'),
    ('gw', "    with gtlib.send_sequence('gt_watch.poll'):\n", "    if True:\n", 'gt_watch poll not in a sequence'),
    ('ca', "    if failover and not daemon and network == 'mainnet' and m in gtlib.READ_FAILOVER_METHODS:\n",
     "    if False:\n", 'cycle_audit without the failover read'),
    ('ps', "    if hostport == gl.READ_NODES[0] and m in gl.READ_FAILOVER_METHODS:\n", "    if False:\n",
     'pool_census without the failover read'),
]


def main():
    srcs = {k: p.read_text() for k, p in F.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(dict(srcs, **{which: srcs[which].replace(a, b)})))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i send-sequence / failover wiring KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
