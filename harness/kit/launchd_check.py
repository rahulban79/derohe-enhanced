#!/usr/bin/env python3
"""launchd_check.py (R36 B376) — round-open check: the launchd agents agree with the round's tracks. READ-ONLY.

R35 found the paused full-power miner agent with RunAtLoad (it would start at the next login while the miner track is
paused) and node 2's plist loaded from outside ~/Library/LaunchAgents. Nothing compared the agents with the registry.
This tool reads the two DERO plists (plutil), `launchctl list` and `launchctl print-disabled gui/<uid>`, and judges:

  M1  miner track 'paused'  -> io.dero.miner is not loaded, and it cannot start at login: disabled, or no RunAtLoad
  M2  miner track 'active'  -> io.dero.miner is loaded and not disabled
  N1  node track 'active'   -> io.dero.derod.node2's plist is in ~/Library/LaunchAgents and the agent is loaded
  N2  node 2's binds        -> --rpc-bind port 20102, --p2p-bind and --getwork-bind port 0 (the memory entry
                               dero-node2-same-mac and harness/gametheory/node2_check agree on them)
  MC  the memory mirror agrees: the miner-track entry states the registry's miner track, the B234 entry says 'landed'
      exactly when tools/launchd writes Interactive with its test, the node-2 entry states RPC 20102 and port-0 listeners
A failing check prints the exact command the USER runs (launchctl changes are user actions, never run here).

  python3 -I harness/kit/launchd_check.py [--json]     # exit 0 agree · 4 a check failed · 2 unreadable
KAT harness/kat/test_memory_coherence_r36a.py (LC1, LC2) on fixture states.
"""
import json, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
AGENTS = Path.home() / 'Library/LaunchAgents'
MINER, NODE2 = 'io.dero.miner', 'io.dero.derod.node2'
NODE2_PORTS = {'--rpc-bind': '20102', '--p2p-bind': '0', '--getwork-bind': '0'}


def read_plist(path):
    r = subprocess.run(['plutil', '-convert', 'json', '-o', '-', str(path)], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)


def bind_ports(args):
    """{flag: port} of the bind flags of a ProgramArguments list (the address part is never kept). Pure."""
    out = {}
    for a in args or []:
        k, eq, v = str(a).partition('=')
        if eq and k in NODE2_PORTS:
            out[k] = v.rsplit(':', 1)[-1]
    return out


def judge(tracks, agents, loaded, disabled, uid=501):
    """[(id, ok, detail, user command or '')]. tracks = registry tracks of the current round; agents = {label:
    {'path', 'plist'}} (plist None when absent); loaded = labels in `launchctl list`; disabled = labels disabled. Pure."""
    res = []
    m = agents.get(MINER) or {}
    mp = m.get('plist') or {}
    dom = f'gui/{uid}'
    if tracks.get('miner') == 'paused':
        can_start = bool(mp.get('RunAtLoad')) and MINER not in disabled
        ok = MINER not in loaded and not can_start
        cmd = ''
        if MINER in loaded:
            cmd = f'launchctl bootout {dom}/{MINER}'
        if can_start:
            cmd = (cmd + ' && ' if cmd else '') + f'launchctl disable {dom}/{MINER}'
        res.append(('M1', ok, f'miner paused: loaded {MINER in loaded}, RunAtLoad {bool(mp.get("RunAtLoad"))}, '
                              f'disabled {MINER in disabled}', cmd))
    elif tracks.get('miner') == 'active':
        ok = MINER in loaded and MINER not in disabled
        res.append(('M2', ok, f'miner active: loaded {MINER in loaded}, disabled {MINER in disabled}',
                    '' if ok else f'launchctl enable {dom}/{MINER} && launchctl bootstrap {dom} ~/Library/LaunchAgents/{MINER}.plist'))
    n = agents.get(NODE2) or {}
    if tracks.get('node') == 'active':
        in_agents = bool(n.get('plist')) and Path(n.get('path', '')).parent.name == 'LaunchAgents'
        ok = in_agents and NODE2 in loaded
        res.append(('N1', ok, f'node 2: plist in LaunchAgents {in_agents}, loaded {NODE2 in loaded}',
                    '' if ok else f'cp <node2 plist> ~/Library/LaunchAgents/{NODE2}.plist && launchctl bootstrap {dom} '
                                  f'~/Library/LaunchAgents/{NODE2}.plist'))
        if n.get('plist'):
            ports = bind_ports(n['plist'].get('ProgramArguments'))
            okp = ports == NODE2_PORTS
            res.append(('N2', okp, f'node 2 binds {ports} (want {NODE2_PORTS})',
                        '' if okp else 'fix the node 2 plist ProgramArguments, then launchctl kickstart -k '
                                       f'{dom}/{NODE2}'))
    return res


# R36 B376: the memory entries that state launchd / track facts must agree with the registry and the tree. Read from the
# in-repo mirror (memory-mirror/, the scrubbed copy); a disagreement names the entry to update (a memory edit is the
# round-close memory step, never this tool).
MEM_MINER, MEM_B234, MEM_NODE2 = 'dero-miner-track-paused.md', 'launchd-ecore-clamp.md', 'dero-node2-same-mac.md'


def _desc(text):
    m = re.search(r'^description:\s*(.*)$', text, re.M)
    return m.group(1) if m else ''


def memory_coherence(tracks, mem, tree):
    """[(id, ok, detail)] of the memory claims. mem = {entry name: text}; tree = {'launchd_main': text of
    tools/launchd/main.go, 'launchd_test': text of its test, 'node2_check': text of harness/gametheory/node2_check.py}.
    Pure."""
    res = []
    d = _desc(mem.get(MEM_MINER, ''))
    states = [w for w in re.findall(r'\b(PAUSED|RESUMED|ACTIVE)\b', d)]
    said = ('paused' if states[0] == 'PAUSED' else 'active') if states else None
    res.append(('MC-miner', said is not None and said == tracks.get('miner'),
                f'{MEM_MINER} says {said} (first state word of its description), registry says {tracks.get("miner")}'))
    b = mem.get(MEM_B234, '')
    claims = 'B234 landed' in b
    landed = ('<string>Interactive</string>' in tree.get('launchd_main', '') and
              'func TestR30ProcessTypeInteractive' in tree.get('launchd_test', ''))
    res.append(('MC-B234', claims == landed, f'{MEM_B234} says landed {claims}; tree: Interactive + its test {landed}'))
    n = mem.get(MEM_NODE2, '')
    mem_ports = ('RPC 20102' in n, bool(re.search(r'port 0', n)))
    code_ok = NODE2_PORTS == {'--rpc-bind': '20102', '--p2p-bind': '0', '--getwork-bind': '0'} and \
        "'127.0.0.1:20102'" in tree.get('node2_check', '')
    res.append(('MC-node2', all(mem_ports) and code_ok,
                f'{MEM_NODE2} RPC 20102 {mem_ports[0]}, listeners port 0 {mem_ports[1]}; launchd_check/node2_check {code_ok}'))
    return res


def tree_memory(root=ROOT):
    root = Path(root)
    rd = lambda p: (root / p).read_text(errors='replace') if (root / p).is_file() else ''
    mem = {n: rd(f'memory-mirror/{n}') for n in (MEM_MINER, MEM_B234, MEM_NODE2)}
    tree = {'launchd_main': rd('tools/launchd/main.go'), 'launchd_test': rd('tools/launchd/main_test.go'),
            'node2_check': rd('harness/gametheory/node2_check.py')}
    return mem, tree


def collect():
    uid = os.getuid()
    agents = {}
    for lab in (MINER, NODE2):
        p = AGENTS / f'{lab}.plist'
        agents[lab] = {'path': str(p), 'plist': read_plist(p) if p.exists() else None}
    ls = subprocess.run(['launchctl', 'list'], capture_output=True, text=True, timeout=30).stdout
    loaded = {l.split()[-1] for l in ls.splitlines()[1:] if l.split()}
    pd = subprocess.run(['launchctl', 'print-disabled', f'gui/{uid}'], capture_output=True, text=True, timeout=30).stdout
    disabled = {l.split('"')[1] for l in pd.splitlines() if '=> disabled' in l and l.count('"') >= 2}
    return agents, loaded, disabled, uid


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    try:
        reg = json.loads((ROOT / 'harness/round.json').read_text())
        cur = next(r for r in reg['rounds'] if r.get('id') == reg.get('current'))
        agents, loaded, disabled, uid = collect()
    except (OSError, ValueError, StopIteration, KeyError, subprocess.TimeoutExpired) as e:
        print(f'launchd_check: unreadable ({type(e).__name__}: {e})')
        return 2
    res = judge(cur.get('tracks') or {}, agents, loaded, disabled, uid)
    res += [(i, o, d, 'update the memory entry (round-close memory step), then mirrorsync --sync' if not o else '')
            for i, o, d in memory_coherence(cur.get('tracks') or {}, *tree_memory(ROOT))]
    if '--json' in argv:
        print(json.dumps([{'id': i, 'ok': o, 'detail': d, 'user_command': c} for i, o, d, c in res], indent=1))
    for i, o, d, c in res:
        print(f"{'ok  ' if o else 'FAIL'} {i} {d}" + (f'\n     USER ACTION: {c}' if c else ''))
    bad = [i for i, o, _, _ in res if not o]
    print(f"launchd_check {reg.get('current')}: {'agree' if not bad else 'DISAGREE ' + ','.join(bad)}")
    return 4 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
