#!/usr/bin/env python3
"""test_node2_check_r36a.py — KAT: node2_check A9 'own_port' (R36 rft §7 B365, parent R35-B30).
harness/gametheory/node2_check.py own_ports / verdict / live; harness/gametheory/gt_gate.py G39.

  O1  own_ports: two configured ports that answer GetInfo on mainnet with different identities pass
  O2  node 1's port read for both roles (a configuration naming one port twice) FAILS; two ports answering with ONE
      identity (a bad --rpc-bind fallen back onto the other node's port) FAILS
  O3  a port that does not answer FAILS; a testnet / other-network answer FAILS
  O4  verdict re-derives A9 from the per-node fields (a record saying distinct True with one node unanswered fails)
  O5  live() over two fake nodes: the record carries own_port, A9 passes; node 2's port answering with node 1's
      identity fails A9 and only A9; the record holds ports and booleans only (no address)
  O6  G39 requires A9: a record without own_port is 'missing own_port', its detail names A9
Offline (fake RPC; the r34 KAT's FakeNode). Planted defects: live() reads node 1's port twice, the identity compare
dropped, the network check dropped, verdict ignoring a shared endpoint, A9 dropped from G39_REQUIRED.
  python3 -I harness/kat/test_node2_check_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import copy, datetime, importlib.util, json, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/node2_check.py'
GG = ROOT / 'harness/gametheory/gt_gate.py'


def _mod(path, name, src=None):
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else Path(path).read_text(), str(path), 'exec'), m.__dict__)
    return m


R34 = _mod(ROOT / 'harness/kat/test_gt_node2_r34.py', 'r34kat')


def gi(started, pruned, net='mainnet', testnet=False, ver='3.6.0-153.DEROHE.STARGATE+22102026.r35'):
    return {'version': ver, 'uptime': 2000000 - started, 'prunedheight': pruned, 'network': net, 'testnet': testnet,
            'topoheight': 7961000}


def kats(m, gg_src=None):
    out = []
    A, B = gi(1000, 7498540), gi(5000, 7930057)
    o1 = m.own_ports([('node1', '127.0.0.1:10102', A), ('node2', '127.0.0.1:20102', B)])
    out.append(('O1', o1['ok'] and o1['distinct'] and [n['rpc_port'] for n in o1['nodes']] == [10102, 20102], o1))
    twice = m.own_ports([('node1', '127.0.0.1:10102', A), ('node2', '127.0.0.1:10102', A)])
    fallen = m.own_ports([('node1', '127.0.0.1:10102', A), ('node2', '127.0.0.1:20102', dict(A))])
    out.append(('O2', not twice['ok'] and not fallen['ok'] and not fallen['distinct'], (twice, fallen)))
    down = m.own_ports([('node1', '127.0.0.1:10102', A), ('node2', '127.0.0.1:20102', None)])
    tnet = m.own_ports([('node1', '127.0.0.1:10102', A), ('node2', '127.0.0.1:20102', gi(5000, 7930057, 'testnet', True))])
    sim = m.own_ports([('node1', '127.0.0.1:10102', A), ('node2', '127.0.0.1:20102', gi(5000, 7930057, 'Simulator'))])
    out.append(('O3', not down['ok'] and not tnet['ok'] and not sim['ok'], (down, tnet, sim)))
    # the real mainnet shape: derod leaves `network` empty on mainnet (rpc_dero_getinfo.go), testnet false
    real = m.own_ports([('node1', '127.0.0.1:10102', gi(1000, 7498540, '')), ('node2', '127.0.0.1:20102', gi(5000, 7930057, ''))])
    out.append(('O7 the real mainnet GetInfo (network empty) passes', real['ok'], real))
    forged = copy.deepcopy(o1)
    forged['nodes'][1]['answered'] = False
    shared = copy.deepcopy(o1)
    shared['nodes'][1]['endpoint'] = 'shared'
    v_ok = m.verdict({'own_port': o1})[1].get('A9_own_port')
    v_f = m.verdict({'own_port': forged})[1].get('A9_own_port')
    v_s = m.verdict({'own_port': shared})[1].get('A9_own_port')
    out.append(('O4', v_ok is True and v_f is False and v_s is False, (v_ok, v_f, v_s)))

    top = 7930500
    r_ok = R34.run_live(m, R34.FakeNode(0, top, started=1000),
                        R34.FakeNode(7930057, top, peers=('198.51.100.7:18089',), started=5000, pruned=7930057))
    r_same = R34.run_live(m, R34.FakeNode(0, top, started=1000),
                          R34.FakeNode(7930057, top, peers=('198.51.100.7:18089',), started=1000, pruned=7498540))
    fails = [k for k, v in r_same['checks'].items() if not v]
    txt = json.dumps(r_ok.get('own_port'))
    out.append(('O5', r_ok['checks'].get('A9_own_port') is True and r_ok['ok'] and 'A9_own_port' in fails
                and not re.search(r'\b\d{1,3}(\.\d{1,3}){3}\b', txt), (r_ok.get('own_port'), fails)))

    G = _mod(GG, 'gg', gg_src)
    start = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc)
    rec = dict(r_ok, measured_at='2026-11-28T10:00:00+00:00')
    without = {k: v for k, v in rec.items() if k != 'own_port'}
    ok1, d1 = G.g39(ROOT, start=start, records=[('gt_node2_mainnet_20261128T100000.json', rec)])
    ok2, d2 = G.g39(ROOT, start=start, records=[('gt_node2_mainnet_20261128T100000.json', without)])
    out.append(('O6', 'A9_own_port' in G.G39_REQUIRED and 'A9 PASS' in d1 and not ok2 and 'missing own_port' in d2, (d1[-200:], d2[-200:])))
    return out


MUTANTS = [
    ('n2', "           'own_port': own_ports([('node1', main, i1), (role, n2, i2)]),          # R36 B365 A9\n",
     "           'own_port': own_ports([('node1', main, i1), (role, main, i1)]),          # R36 B365 A9\n",
     "live() reads node 1's port twice"),
    ('n2', "ids[0] != ids[1] and ", "", 'the identity compare dropped'),
    ('n2', "        net = net_matches(info, expect_network) if ans else False\n", "        net = ans\n", 'the network check dropped'),
    ('n2', "        return info.get('testnet') is not True and name in ('', 'mainnet')\n",
     "        return info.get('testnet') is not True and name == 'mainnet'\n", 'O7: the real mainnet shape (network empty) refused'),
    ('n2', "        return info.get('testnet') is not True and name in ('', 'mainnet')\n",
     "        return name in ('', 'mainnet', 'simulator')\n", 'O3: a testnet / simulator answer accepted as mainnet'),
    ('n2', "                                                 and n.get('endpoint') == 'own' for n in ns) and op.get('distinct') is True)",
     "                                                 for n in ns) and op.get('distinct') is True)", 'verdict ignores a shared endpoint'),
    ('gg', "                'A8_handover', 'A9_own_port')", "                'A8_handover')", 'A9 dropped from G39_REQUIRED'),
]


def main():
    src, gsrc = SRC.read_text(), GG.read_text()
    res = kats(_mod(SRC, 'n2c'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for where, a, b, why in MUTANTS:
        txt = src if where == 'n2' else gsrc
        if txt.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({txt.count(a)}x): {why}')
            continue
        try:
            if where == 'n2':
                r = kats(_mod(SRC, 'n2m', src.replace(a, b)))
            else:
                r = kats(_mod(SRC, 'n2c'), gsrc.replace(a, b))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36a node2_check A9 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
