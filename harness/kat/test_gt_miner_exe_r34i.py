#!/usr/bin/env python3
"""test_gt_miner_exe_r34i.py — KAT: mainnet and sim miners run different gt-dero-miner files, so they log apart (R34
GT-B34, 2026-11-22, mainnet epoch 19,853: the sim A/B miners and the mainnet earn miner ran one exe and shared
<exe>.log; its size rotation by one process left the earn miner writing to an unlinked inode, and the follow's
miner-log anchoring saw none of its finds after 19:45).

  M1 miner_exe('mainnet') is bin/gt-dero-miner; miner_exe('sim') is bin/gt-dero-miner-sim, byte-identical, executable
  M2 a rebuilt gt-dero-miner refreshes the sim copy (sha256 differs -> copied again); an unchanged one is not rewritten
  M3 miner_log(network) is <miner_exe>.log, so the two networks' logs differ
  M4 every sim miner start site (gt_playbook boot-miner / miners, gt_pool_cycle mine, gt_pool_close sim_miner) and the
     gt_pool_cycle --miner-log default use miner_exe / miner_log; the mainnet earn job keeps bin/gt-dero-miner
Planted defects: sim uses the mainnet exe; the copy is never refreshed; the --miner-log default is the mainnet log.
  python3 -I harness/kat/test_gt_miner_exe_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GL = ROOT / 'playbooks/gtlib.py'
SITES = {'playbooks/gt_playbook.py': 2, 'playbooks/gt_pool_cycle.py': 1, 'playbooks/gt_pool_close.py': 1}


def load(src=None):
    sys.path.insert(0, str(GL.parent))
    spec = importlib.util.spec_from_file_location('gl_minerexe_kat', GL)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(GL)
    exec(compile(src if src is not None else GL.read_text(), str(GL), 'exec'), m.__dict__)
    return m


def kats(g, cycle_src=None):
    out = []
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / 'gt-dero-miner').write_bytes(b'build-1')
        os.chmod(d / 'gt-dero-miner', 0o755)
        mn, sm = g.miner_exe('mainnet', d), g.miner_exe('sim', d)
        out.append(('M1', mn == d / 'gt-dero-miner' and sm == d / 'gt-dero-miner-sim' and sm.read_bytes() == b'build-1'
                    and os.access(sm, os.X_OK), (str(mn.name), str(sm.name))))
        ino = sm.stat().st_ino
        g.miner_exe('sim', d)
        same = sm.stat().st_ino == ino
        (d / 'gt-dero-miner').write_bytes(b'build-2')
        g.miner_exe('sim', d)
        out.append(('M2', same and sm.read_bytes() == b'build-2', (same, sm.read_bytes())))
        out.append(('M3', g.miner_log('sim', d).name == 'gt-dero-miner-sim.log' and g.miner_log('mainnet', d).name == 'gt-dero-miner.log',
                    (g.miner_log('sim', d).name, g.miner_log('mainnet', d).name)))
    bad = {f: (ROOT / f).read_text().count('gtlib.miner_exe(self.a.network)') for f in SITES}
    cyc = cycle_src if cycle_src is not None else (ROOT / 'playbooks/gt_pool_cycle.py').read_text()
    earn = (ROOT / 'playbooks/gt_earn.py').read_text()
    ok4 = (all(bad[f] == n for f, n in SITES.items()) and 'a.miner_log = str(gtlib.miner_log(a.network))' in cyc
           and "str(gtlib.BIN / 'gt-dero-miner')" in earn and 'miner_exe' not in earn)
    out.append(('M4', ok4, bad))
    return out


MUTANTS = [
    ("    if network == 'mainnet':\n        return main\n", "    return main\n", 'gtlib', 'sim uses the mainnet exe'),
    ("        if h(sim) != h(main):\n", "        if not sim.exists():\n", 'gtlib', 'the copy is never refreshed'),
    ("        a.miner_log = str(gtlib.miner_log(a.network))", "        a.miner_log = str(gtlib.BIN / 'gt-dero-miner.log')", 'cycle',
     'the --miner-log default is the mainnet log'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    gsrc, csrc = GL.read_text(), (ROOT / 'playbooks/gt_pool_cycle.py').read_text()
    caught = 0
    for a, b, where, why in MUTANTS:
        src = gsrc if where == 'gtlib' else csrc
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(gsrc.replace(a, b))) if where == 'gtlib' else kats(load(), csrc.replace(a, b))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i miner exe KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
