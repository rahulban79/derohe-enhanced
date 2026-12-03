#!/usr/bin/env python3
"""test_node2_ops_r36.py — KAT: node-2 operations for the launchd era (child rft GT-B155, R36).

  N1 node2_check.launchd_check on forged `launchctl print` / `print-disabled` text: a running node-2 job with its plist
     in ~/Library/LaunchAgents, stdin /dev/null and the miner disabled passes with no warning; a plist loaded from
     outside LaunchAgents passes with a WARN and a user action; a stopped or unloaded job, a console (stdin not
     /dev/null) and an enabled miner while the miner track is paused each FAIL; with the track active the miner is not
     judged. The result carries no path.
  N2 launchctl_read runs only `launchctl print` / `print-disabled` (bootout, kickstart, bootstrap, disable refused
     before anything runs); launchd_main maps an unreadable print-disabled to exit 2 and a failed check to exit 4
  N3 sync_mirror.REQUIRED_ENTRIES names dero-node2-same-mac.md and dero-miner-track-paused.md
  N4 sync_mirror.track_coherence: the committed mirror is coherent with harness/round.json and node2_check's --n2 port;
     a miner entry that says RESUMED while the current round is paused, an entry missing, a node-2 entry naming another
     RPC port, and one that does not say P2P/getwork are off are each named
Planted defects: one per rule above (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_node2_ops_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRCS = {'n2c': ROOT / 'harness/gametheory/node2_check.py', 'sm': ROOT / 'tools/memory-mirror/sync_mirror.py'}
HOME = '/Users/katuser'

PRINT_OK = ('gui/501/io.dero.derod.node2 = {\n\tactive count = 1\n\tpath = ' + HOME +
            '/Library/LaunchAgents/io.dero.derod.node2.plist\n\ttype = LaunchAgent\n\tstate = running\n\n'
            '\tprogram = /opt/derod\n\tstdin path = /dev/null\n\tstdout path = /tmp/x.out\n}\n')
DISABLED_OK = 'disabled services = {\n\t\t"com.apple.x" => enabled\n\t\t"io.dero.miner" => disabled\n\t}\n'


def load(key, src=None):
    path = SRCS[key]
    spec = importlib.util.spec_from_file_location(f'k36n2_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


class P:
    def __init__(self, rc, out):
        self.returncode, self.stdout, self.stderr = rc, out, ''


def kats(n2c, sm):
    res = []
    r = n2c.launchd_check(PRINT_OK, DISABLED_OK, HOME, 'paused')
    res.append(('N1 healthy', r['ok'] and not r['warnings'] and not r['actions'] and HOME not in json.dumps(r), r))
    out_la = PRINT_OK.replace(HOME + '/Library/LaunchAgents/', HOME + '/derohe-persist/node2/launchd/')
    r = n2c.launchd_check(out_la, DISABLED_OK, HOME, 'paused')
    res.append(('N1 plist outside LaunchAgents: WARN + action', r['ok'] and len(r['warnings']) == 1 and len(r['actions']) == 1
                and r['node2_plist_in_launchagents'] is False and HOME not in json.dumps({k: r[k] for k in r if k != 'actions'}), r))
    sub = PRINT_OK.replace('/Library/LaunchAgents/', '/Library/LaunchAgents/old/')
    res.append(('N1 a subdirectory of LaunchAgents is not LaunchAgents',
                n2c.launchd_check(sub, DISABLED_OK, HOME, 'paused')['node2_plist_in_launchagents'] is False, None))
    for name, text, dis in (('stopped', PRINT_OK.replace('state = running', 'state = not running'), DISABLED_OK),
                            ('not loaded', None, DISABLED_OK),
                            ('console', PRINT_OK.replace('stdin path = /dev/null', 'stdin path = /dev/ttys001'), DISABLED_OK),
                            ('miner enabled', PRINT_OK, DISABLED_OK.replace('"io.dero.miner" => disabled', '"io.dero.miner" => enabled')),
                            ('miner absent', PRINT_OK, 'disabled services = {\n}\n')):
        r = n2c.launchd_check(text, dis, HOME, 'paused')
        res.append((f'N1 {name} FAILS', r['ok'] is False, r['checks']))
    r = n2c.launchd_check(PRINT_OK, DISABLED_OK.replace('=> disabled', '=> enabled'), HOME, 'active')
    res.append(('N1 track active: miner not judged', r['ok'] and r['checks']['miner_disabled'], r['checks']))
    # N2
    ran = []
    refused = 0
    for verb in ('bootout', 'kickstart', 'bootstrap', 'disable', 'enable', 'kill'):
        try:
            n2c.launchctl_read(['launchctl', verb, 'gui/501/io.dero.derod.node2'], run=lambda a: ran.append(a) or P(0, ''))
        except ValueError:
            refused += 1
    res.append(('N2 mutating verbs refused before running', refused == 6 and not ran, (refused, ran)))
    calls = []

    def fake(a):
        calls.append(a[1])
        return P(0, DISABLED_OK) if a[1] == 'print-disabled' else P(0, PRINT_OK)
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        rc_ok = n2c.launchd_main(run=fake, home=HOME, uid=501, root=ROOT)
        rc_bad = n2c.launchd_main(run=lambda a: P(1, ''), home=HOME, uid=501, root=ROOT)
        rc_fail = n2c.launchd_main(run=lambda a: P(0, DISABLED_OK) if a[1] == 'print-disabled' else P(113, 'Could not find'),
                                   home=HOME, uid=501, root=ROOT)
    res.append(('N2 launchd_main exit 0 / 2 / 4', (rc_ok, rc_bad, rc_fail) == (0, 2, 4) and set(calls) == {'print', 'print-disabled'},
                (rc_ok, rc_bad, rc_fail, buf.getvalue()[-300:])))
    # N3
    res.append(('N3 required entries', {'dero-node2-same-mac.md', 'dero-miner-track-paused.md'} <= set(sm.REQUIRED_ENTRIES)
                and not sm.required_missing(list(sm.REQUIRED_ENTRIES)), sm.REQUIRED_ENTRIES))
    # N4
    reg = json.loads((ROOT / 'harness/round.json').read_text())
    port = sm.node2_rpc_port(ROOT)
    ents = {n: (ROOT / 'memory-mirror' / n).read_text() for n in (sm.MINER_ENTRY, sm.NODE2_ENTRY)}
    res.append(('N4 committed mirror coherent', port == 20102 and sm.track_coherence(ents, reg, port) == [],
                (port, sm.track_coherence(ents, reg, port))))
    paused = {'current': 'rX', 'rounds': [{'id': 'rX', 'tracks': {'miner': 'paused'}}]}
    resumed = dict(ents)
    resumed[sm.MINER_ENTRY] = ents[sm.MINER_ENTRY].replace('Miner enhancements are PAUSED', 'Miner enhancements are RESUMED', 1)
    p = sm.track_coherence(resumed, paused, port)
    res.append(('N4 RESUMED while paused named', len(p) == 1 and sm.MINER_ENTRY in p[0], p))
    p = sm.track_coherence({sm.NODE2_ENTRY: ents[sm.NODE2_ENTRY]}, paused, port)
    res.append(('N4 a missing entry named', len(p) == 1 and 'not mirrored' in p[0], p))
    p = sm.track_coherence(ents, paused, 30102)
    res.append(('N4 another node-2 RPC port named', len(p) == 1 and '30102' in p[0], p))
    off = dict(ents)
    off[sm.NODE2_ENTRY] = (ents[sm.NODE2_ENTRY].replace('P2P and getwork listeners OFF', 'listeners on')
                           .replace('getwork/P2P off', 'getwork/P2P on'))
    p = sm.track_coherence(off, paused, port)
    res.append(('N4 listeners-off statement required', len(p) == 1 and 'off' in p[0], p))
    return res


MUTANTS = [
    ('n2c', "    checks['node2_running'] = state == 'running'\n", "    checks['node2_running'] = True\n", 'L1 running not required'),
    ('n2c', "    in_la = bool(path) and path.startswith(la) and '/' not in path[len(la):]\n", "    in_la = bool(path)\n",
     'L2 any plist path accepted'),
    ('n2c', "    checks['node2_console'] = (stdin == '/dev/null') if print_n2 else False\n",
     "    checks['node2_console'] = True\n", 'L3 console not judged'),
    ('n2c', "    miner_off = bool(disabled) and disabled.group(1) in ('disabled', 'true')\n", "    miner_off = True\n",
     'L4 an enabled miner accepted'),
    ('n2c', "    if miner == 'paused':\n        checks['miner_disabled'] = miner_off\n",
     "    if miner == 'paused':\n        checks['miner_disabled'] = True\n", 'L4 the paused track not enforced'),
    ('n2c', "    if len(argv) < 2 or argv[0] != 'launchctl' or argv[1] not in ('print', 'print-disabled'):\n",
     "    if len(argv) < 2:\n", 'a mutating launchctl verb runs'),
    ('n2c', "    if rc_d != 0:\n", "    if False:\n", 'an unreadable print-disabled passes'),
    ('sm', "                    'dero-node2-same-mac.md', 'dero-miner-track-paused.md')",
     "                    'dero-miner-track-paused.md',)", 'node-2 entry not required'),
    ('sm', "    elif want is None or got != want:\n", "    elif want is None:\n", 'the miner track not compared'),
    ('sm', "        if not n2_port or not re.search(r'\\bRPC\\s+' + str(n2_port) + r'\\b', n2):\n",
     "        if not n2_port:\n", 'the node-2 port not compared'),
    ('sm', "        if not re.search(r'P2P and getwork listeners OFF|getwork/P2P off', n2, re.I):\n",
     "        if False:\n", 'the listeners-off statement not required'),
    ('sm', "    if MINER_ENTRY not in entries:\n", "    if False:\n", 'a missing miner entry passes'),
]


def main():
    base = {k: p.read_text() for k, p in SRCS.items()}
    res = kats(load('n2c'), load('sm'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160] if (d is not None and not ok) else ''}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        mods = {k: load(k, base[k].replace(a, b) if k == key else None) for k in SRCS}
        try:
            dead = not all(ok for _, ok, _ in kats(mods['n2c'], mods['sm']))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 node-2 ops KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
