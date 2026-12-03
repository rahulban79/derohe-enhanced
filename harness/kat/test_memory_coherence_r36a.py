#!/usr/bin/env python3
"""test_memory_coherence_r36a.py — KAT: memory/launchd state coherence (R36 rft §7 B376) and the memory index size gate
(B372 HT-14). harness/kit/launchd_check.py, harness/kit/mirrorsync.py, tools/memory-mirror/sync_mirror.py.

  LC1 launchd judge, miner paused: loaded -> FAIL (bootout), RunAtLoad and not disabled -> FAIL (disable),
      disabled with RunAtLoad and not loaded -> ok; miner active and not loaded -> FAIL
  LC2 node 2: a plist outside ~/Library/LaunchAgents or not loaded -> FAIL; binds other than RPC 20102 / port 0 -> FAIL
  MC1 memory claims: the miner entry saying RESUMED while the registry says paused -> FAIL; B234 'landed' without the
      Interactive generator line -> FAIL; the node-2 entry without RPC 20102 -> FAIL; the tree's mirror agrees now
  MC2 REQUIRED_ENTRIES holds dero-node2-same-mac.md and the tree's mirror carries it
  MS1 mirrorsync: an index over tooling_intel.INDEX_TARGET_BYTES is drift (check() exit 5); at or under it, none
Planted defects: one per check (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_memory_coherence_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FILES = {'lc': ROOT / 'harness/kit/launchd_check.py', 'ms': ROOT / 'harness/kit/mirrorsync.py',
         'sm': ROOT / 'tools/memory-mirror/sync_mirror.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_memcoh_'))


def load(key, src=None):
    p = FILES[key]
    spec = importlib.util.spec_from_file_location(f'kmc_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    sys.modules[spec.name] = m
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


AG = '/u/Library/LaunchAgents'
GOOD_N2 = {'path': f'{AG}/io.dero.derod.node2.plist', 'plist': {'ProgramArguments': [
    'x/derod', '--rpc-bind=127.0.0.1:20102', '--p2p-bind=0.0.0.0:0', '--getwork-bind=127.0.0.1:0']}}


def ids_bad(res):
    return sorted(i for i, ok, *_ in res if not ok)


def lc1(M):
    L = M['lc']
    mk = lambda ral: {'io.dero.miner': {'path': f'{AG}/io.dero.miner.plist', 'plist': {'RunAtLoad': ral}}, 'io.dero.derod.node2': GOOD_N2}
    tr = {'miner': 'paused', 'node': 'active'}
    a = L.judge(tr, mk(False), {'io.dero.miner', 'io.dero.derod.node2'}, set())
    b = L.judge(tr, mk(True), {'io.dero.derod.node2'}, set())
    c = L.judge(tr, mk(True), {'io.dero.derod.node2'}, {'io.dero.miner'})
    d = L.judge({'miner': 'active', 'node': 'active'}, mk(True), {'io.dero.derod.node2'}, set())
    cmd = lambda r, i: next(x[3] for x in r if x[0] == i)
    ok = (ids_bad(a) == ['M1'] and 'bootout' in cmd(a, 'M1') and ids_bad(b) == ['M1'] and 'disable' in cmd(b, 'M1')
          and ids_bad(c) == [] and ids_bad(d) == ['M2'])
    return ok, (ids_bad(a), ids_bad(b), ids_bad(c), ids_bad(d))


def lc2(M):
    L = M['lc']
    tr = {'miner': 'paused', 'node': 'active'}
    mn = {'io.dero.miner': {'path': f'{AG}/io.dero.miner.plist', 'plist': {}}}
    out = L.judge(tr, {**mn, 'io.dero.derod.node2': {**GOOD_N2, 'path': '/u/node2/io.dero.derod.node2.plist'}},
                  {'io.dero.derod.node2'}, set())
    notl = L.judge(tr, {**mn, 'io.dero.derod.node2': GOOD_N2}, set(), set())
    wrong = {'path': GOOD_N2['path'], 'plist': {'ProgramArguments': ['--rpc-bind=127.0.0.1:20102', '--p2p-bind=0.0.0.0:21011']}}
    ports = L.judge(tr, {**mn, 'io.dero.derod.node2': wrong}, {'io.dero.derod.node2'}, set())
    good = L.judge(tr, {**mn, 'io.dero.derod.node2': GOOD_N2}, {'io.dero.derod.node2'}, set())
    ok = ids_bad(out) == ['N1'] and ids_bad(notl) == ['N1'] and ids_bad(ports) == ['N2'] and ids_bad(good) == []
    return ok, (ids_bad(out), ids_bad(notl), ids_bad(ports), ids_bad(good))


def mc1(M):
    L = M['lc']
    mem, tree = L.tree_memory(ROOT)
    reg = json.loads((ROOT / 'harness/round.json').read_text())
    tr = next(r for r in reg['rounds'] if r['id'] == reg['current'])['tracks']
    now = ids_bad(L.memory_coherence(tr, mem, tree))
    res_mem = dict(mem, **{L.MEM_MINER: mem[L.MEM_MINER].replace('description: Miner enhancements are PAUSED',
                                                                 'description: Miner enhancements are RESUMED')})
    resumed = ids_bad(L.memory_coherence({'miner': 'paused'}, res_mem, tree))
    nob = ids_bad(L.memory_coherence(tr, mem, dict(tree, launchd_main=tree['launchd_main'].replace('<string>Interactive</string>', ''))))
    nop = ids_bad(L.memory_coherence(tr, dict(mem, **{L.MEM_NODE2: mem[L.MEM_NODE2].replace('RPC 20102', 'RPC 2O1O2')}), tree))
    ok = now == [] and resumed == ['MC-miner'] and nob == ['MC-B234'] and nop == ['MC-node2']
    return ok, f'tree {now} resumed {resumed} no-B234 {nob} no-port {nop}'


def mc2(M):
    S = M['sm']
    ok = 'dero-node2-same-mac.md' in S.REQUIRED_ENTRIES and (ROOT / 'memory-mirror/dero-node2-same-mac.md').is_file()
    return ok, f'required {"dero-node2-same-mac.md" in S.REQUIRED_ENTRIES}'


def ms1(M):
    MS = M['ms']
    out = {}
    for tag, n in (('over', 9000), ('at', 8875)):
        d = TMP / f'ms1_{tag}'
        (d / 'memory-mirror').mkdir(parents=True, exist_ok=True)
        (d / 'memory-mirror/MEMORY.md').write_text('x' * n)
        (d / 'memory-mirror/MANIFEST.sha256').write_text('')
        T = types.SimpleNamespace(default_memory_dir=lambda: d / 'no-memory-here', INDEX_TARGET_BYTES=8875,
                                  mirror_drift=lambda a, b: (0, []))
        out[tag] = MS.check(d, T=T, required=())[0]
    tgt = MS.index_target(ROOT)
    return out == {'over': 5, 'at': 0} and tgt == 8875, f'{out} target {tgt}'


KATS = [('LC1', lc1), ('LC2', lc2), ('MC1', mc1), ('MC2', mc2), ('MS1', ms1)]


def kats(M, only=None):
    out = []
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, d = fn(M)
        except Exception as e:                                       # noqa: BLE001 — a crash is a failure
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((k, ok, d))
    return out


MUTANTS = [
    ('lc', "        ok = MINER not in loaded and not can_start\n", "        ok = not can_start\n", 'LC1: a loaded paused miner passes', 'LC1'),
    ('lc', "        can_start = bool(mp.get('RunAtLoad')) and MINER not in disabled\n",
     "        can_start = False\n", 'LC1: a RunAtLoad paused miner passes', 'LC1'),
    ('lc', "        can_start = bool(mp.get('RunAtLoad')) and MINER not in disabled\n",
     "        can_start = bool(mp.get('RunAtLoad'))\n", 'LC1: launchctl disable is ignored', 'LC1'),
    ('lc', "        in_agents = bool(n.get('plist')) and Path(n.get('path', '')).parent.name == 'LaunchAgents'\n",
     "        in_agents = bool(n.get('plist'))\n", 'LC2: a plist outside LaunchAgents passes', 'LC2'),
    ('lc', "            okp = ports == NODE2_PORTS\n", "            okp = True\n", 'LC2: node 2 ports not checked', 'LC2'),
    ('lc', "    res.append(('MC-miner', said is not None and said == tracks.get('miner'),\n",
     "    res.append(('MC-miner', said is not None,\n", 'MC1: memory says RESUMED while paused, unseen', 'MC1'),
    ('lc', "    res.append(('MC-B234', claims == landed,", "    res.append(('MC-B234', True,", 'MC1: B234 claim not checked', 'MC1'),
    ('lc', "    res.append(('MC-node2', all(mem_ports) and code_ok,", "    res.append(('MC-node2', code_ok,", 'MC1: node-2 port claim not checked', 'MC1'),
    ('sm', "                    'dero-node2-same-mac.md', 'dero-miner-track-paused.md')", "                    'dero-miner-track-paused.md')", 'MC2: node-2 entry not required', 'MC2'),   # R36: the L6 miner-track entry shares the line
    ('ms', "    return [f'MEMORY.md: index {n} B over the {limit} B target (HT-14): compact it, every pointer kept'] if n > limit else []\n",
     "    return []\n", 'MS1: the index size limit removed', 'MS1'),
    ('ms', "    req += index_size_drift(", "    req += 0 * index_size_drift(", 'MS1: check() never reads the size', 'MS1'),
]


def main():
    M = {k: load(k) for k in FILES}
    res = kats(M)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a memory-coherence KATs: a KAT failed · mutants not run')
        return 1
    srcs = {k: p.read_text() for k, p in FILES.items()}
    caught = 0
    for f, a, b, why, owner in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats({**M, f: load(f, srcs[f].replace(a, b))}, only={owner}))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    print(f'\nr36a memory-coherence KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main())
