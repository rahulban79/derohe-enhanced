#!/usr/bin/env python3
"""test_shadow_ports_r34e.py — KAT: the fix_build_verify shadow nodes never take node 2's ports (R34e, 2026-11-21: the
candidate shadow derod was bound to 20102 / 20100 / 21011, node 2's RPC / getwork / P2P ports (node2_check R1), so a
shadow run with node 2 up would fail to bind and SHADOW_RPC would read node 2's answers as the candidate's).

  SP1 the ports of every shadow node (control and candidate) and SHADOW_RPC's port are disjoint from node 2's ports
      (as node2_check.py's docstring R1 names them) and from node 1's (10102 / 10100 / 11011)
Planted defect: the candidate back on 20102 / 20100 / 21011 (must be caught).
  python3 -I harness/kat/test_shadow_ports_r34e.py      exit 0 pass · 1 fail
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
N2 = ROOT / 'harness/gametheory/node2_check.py'
NODE1 = {10102, 10100, 11011}


def node2_ports():
    m = re.search(r'rpc/p2p/getwork ports \((\d+) / (\d+) / (\d+)\)', N2.read_text())
    return {int(x) for x in m.groups()} if m else set()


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
    print(f"shadow ports KAT: {int(ok)}/1 ok · planted defects caught {int(dead)}/1")
    return 0 if ok and dead else 1


if __name__ == '__main__':
    sys.exit(main())
