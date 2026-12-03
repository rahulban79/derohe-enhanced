#!/usr/bin/env python3
"""test_shadow_ports_r34e.py — KAT: the fix_build_verify shadow nodes never take node 2's ports (R34e, 2026-11-21: the
candidate shadow derod was bound to 20102 / 20100 / 21011, node 2's RPC / getwork / P2P ports (node2_check R1), so a
shadow run with node 2 up would fail to bind and SHADOW_RPC would read node 2's answers as the candidate's).

  SP1 the ports of every shadow node (control and candidate) and SHADOW_RPC's port are disjoint from node 2's ports
      (as node2_check.py's docstring R1 names them) and from node 1's (10102 / 10100 / 11011)
  SP2 (R36 GT-B105) node 3's ports (node2_check.py's docstring R1b, the second 'rpc/p2p/getwork ports' triple) are
      disjoint from node 1's, node 2's and every shadow node's, and agree with node2_check.ROLES['node3']['ports']
Planted defects: the candidate back on 20102 / 20100 / 21011; the candidate on node 3's 50102 / 50100 / 51011; node 3
declared on the control shadow's 30102 / 31011 / 30100 (all must be caught).
  python3 -I harness/kat/test_shadow_ports_r34e.py      exit 0 pass · 1 fail
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
N2 = ROOT / 'harness/gametheory/node2_check.py'
NODE1 = {10102, 10100, 11011}


def declared(n2src=None):
    """every 'rpc/p2p/getwork ports (a / b / c)' triple of node2_check's docstring, in order (node 2, node 3)"""
    return [{int(x) for x in t} for t in re.findall(r'rpc/p2p/getwork ports \((\d+) / (\d+) / (\d+)\)',
                                                    n2src if n2src is not None else N2.read_text())]


def node2_ports(n2src=None):
    d = declared(n2src)
    return d[0] if d else set()


def node3_ports(n2src=None):
    d = declared(n2src)
    return d[1] if len(d) > 1 else set()


def roles_node3(n2src=None):
    m = re.search(r"'node3': \{'rpc': '127\.0\.0\.1:(\d+)', 'ports': \((\d+), (\d+), (\d+)\)",
                  n2src if n2src is not None else N2.read_text())
    return ({int(m.group(1))}, {int(x) for x in m.groups()[1:]}) if m else (set(), set())


def kat3(src, n2src=None):
    """SP2: node 3's ports apart from node 1's, node 2's and the shadow nodes'; docstring == ROLES."""
    shadow = set()
    for t in re.findall(r"'ports': \((\d+), (\d+), (\d+)\)", src):
        shadow |= {int(x) for x in t}
    n3, n2 = node3_ports(n2src), node2_ports(n2src)
    rpc3, roles3 = roles_node3(n2src)
    ok = (len(n3) == 3 and roles3 == n3 and rpc3 <= n3 and not (n3 & (shadow | n2 | NODE1)))
    return ok, {'node3': sorted(n3), 'clash': sorted(n3 & (shadow | n2 | NODE1))}


def kat(src):
    shadow = set()
    for t in re.findall(r"'ports': \((\d+), (\d+), (\d+)\)", src):
        shadow |= {int(x) for x in t}
    m = re.search(r"SHADOW_RPC = 'http://127\.0\.0\.1:(\d+)/json_rpc'", src)
    if m:
        shadow.add(int(m.group(1)))
    n2 = node2_ports()
    ok = bool(n2) and len(shadow) >= 6 and not (shadow & n2) and not (shadow & NODE1)
    return ok, {'shadow': sorted(shadow), 'node2': sorted(n2), 'clash': sorted(shadow & (n2 | NODE1))}


def main():
    src = FBV.read_text()
    ok, d = kat(src)
    print(f"{'ok  ' if ok else 'FAIL'} SP1 {d}")
    a = "'rpc': SHADOW_RPC, 'ports': (40102, 40100, 41011),"
    if src.count(a) != 1:
        print('  MUTANT ANCHOR LOST')
        return 1
    dead = not kat(src.replace(a, "'rpc': SHADOW_RPC, 'ports': (20102, 20100, 21011),"))[0]
    print(f"  {'caught  ' if dead else 'SURVIVED'} the candidate on node 2's ports")
    ok3, d3 = kat3(src)
    print(f"{'ok  ' if ok3 else 'FAIL'} SP2 {d3}")
    n2src = N2.read_text()
    b3 = 'rpc/p2p/getwork ports (50102 / 51011 / 50100)'
    if n2src.count(b3) != 1:
        print('  MUTANT ANCHOR LOST (node 3 ports)')
        return 1
    kills = [not kat3(src.replace(a, "'rpc': SHADOW_RPC, 'ports': (50102, 50100, 51011),"))[0],
             not kat3(src, n2src.replace(b3, 'rpc/p2p/getwork ports (30102 / 31011 / 30100)'))[0]]
    for k, why in zip(kills, ("the candidate on node 3's ports", "node 3 declared on the control shadow's ports")):
        print(f"  {'caught  ' if k else 'SURVIVED'} {why}")
    n_ok, n_dead = int(ok) + int(ok3), int(dead) + sum(kills)
    print(f"shadow ports KAT: {n_ok}/2 ok · planted defects caught {n_dead}/3")
    return 0 if n_ok == 2 and n_dead == 3 else 1


if __name__ == '__main__':
    sys.exit(main())
