#!/usr/bin/env python3
"""test_gomut_portlock_r35f.py — KAT: R35 pipeline run 7 S4 (mutate) fixes in harness/intel/go_mutate.py and the
three run-7 mutation rows in harness/intel/go_mutations.json.

Run 7 (gomut_20261125T194935.json): 'control scratch-tree-0/1/2' INVALID, walletapi tests red UNMUTATED in 3 of 4
worktrees and green in the work tree (35.8 s). The walletapi simulator tests bind fixed ports (127.0.0.1:26000, :26223,
:26233), and the controls run every package in every worktree at the same moment. A collision during a mutation run
would also read CAUGHT for a reason the mutation did not cause.

  L1 file_binds_fixed_port: a daemon started from ParseArgs with --rpc-bind and a fixed port binds; a data-only
     loopback literal (p2p netgroup fixture), a :0 port and a bind flag with no ParseArgs do not
  L2 binds_fixed_port on this tree: walletapi, walletapi/rpcserver, cmd/simulator lock; p2p and cmd/derod/rpc (the
     two largest mutation packages, data-only literals) stay parallel
  L3 control_failures in 3 worktrees at once: a fixed-port package runs one worktree at a time; a free package
     still overlaps
  L4 run_mutation in 3 worktrees at once on a fixed-port package: one at a time
  L5 the run-7 rows: gm-grey-cap anchors the inlined cap in peer_add_gossip_batch (grey_admissible_locked has no
     caller); gm-r23bsec-http-reserved-guardoff is tested by TestR35GuardOffReservedRefusedBeforeBridge;
     gm-r35-remote-bridge-builtin pins remote_bridge_options; every anchor occurs once; both tests are registered
  L6 coherence_audit.audit (run-8 pages): an UNTRACKED harness/kat/*.py is audited as added, so the pre-commit regen
     gate fails an unregistered KAT (run 8 found test_gomut_portlock_r35f.py unregistered after regen had passed)
  L7 no Go test draws its port from a time-based range (run 10: getwork_fanout_test.go's 26900 + now%90 collided in
     two scratch worktrees, "bind: address already in use"); the scanner flags a planted fixture
Planted defects (exact source replacements, each anchor once): MUTANTS.
  python3 -I harness/kat/test_gomut_portlock_r35f.py      exit 0 all pass and all defects caught · 1 otherwise
"""
import importlib.util, json, re, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GM = ROOT / 'harness/intel/go_mutate.py'
CA = ROOT / 'harness/intel/coherence_audit.py'

WALLET_LIKE = '''package walletapi
const rpcport = "127.0.0.1:26000"
func start() { globals.Arguments, err = parser.ParseArgs(cl, []string{"--rpc-bind", rpcport, "--testnet"}, v) }
'''
DATA_ONLY = 'package p2p\nvar fixture = "127.0.0.1:11011"\n'
ZERO_PORT = 'package x\nfunc f() { parser.ParseArgs(cl, []string{"--rpc-bind", "127.0.0.1:0"}, v) }\n'
NO_PARSE = 'package x\nvar table = []string{"--rpc-bind", "0.0.0.0:10102"}\n'


def load(src, tag):
    d = Path(tempfile.mkdtemp(prefix='r35f-'))
    p = d / 'go_mutate.py'
    p.write_text(src)
    (d.parent / 'kit').mkdir(exist_ok=True)
    spec = importlib.util.spec_from_file_location(f'r35f_{tag}_{id(d)}', p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def tree(base, i, files):
    t = base / f'scratch-tree-{i}'
    for rel, text in files.items():
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        (t / rel).write_text(text)
    return t


class Overlap:
    """a fake go-test runner that records the peak number of concurrent runs per package. hold is seconds, or a
    {pkg: seconds} map (default 0.15). L3 holds the free package longer than the fixed one: with equal holds the
    serialised fixed runs stagger each worktree's free run by exactly one hold, so the free runs only touch at the
    edges and an overlap was seen only by scheduler jitter (R35 D-45: L3 read {'./free/': 1} once under load 9.7)."""
    def __init__(self, hold=0.15):
        self.mu, self.now, self.peak = threading.Lock(), {}, {}
        self.hold = hold if isinstance(hold, dict) else {}
        self.default = 0.15 if isinstance(hold, dict) else hold

    def __call__(self, argv, **kw):
        pkg = argv[2]
        with self.mu:
            self.now[pkg] = self.now.get(pkg, 0) + 1
            self.peak[pkg] = max(self.peak.get(pkg, 0), self.now[pkg])
        time.sleep(self.hold.get(pkg, self.default))
        with self.mu:
            self.now[pkg] -= 1
        return type('R', (), {'returncode': 0, 'stdout': 'ok  \tpkg\t0.1s\n', 'stderr': ''})()


def checks(m):
    res = []
    f = m.file_binds_fixed_port
    res.append(('L1', f(WALLET_LIKE) and not f(DATA_ONLY) and not f(ZERO_PORT) and not f(NO_PARSE),
                [f(WALLET_LIKE), f(DATA_ONLY), f(ZERO_PORT), f(NO_PARSE)]))
    m._FIXED_PORT_CACHE.clear()
    got = {p: m.binds_fixed_port(ROOT, p) for p in ('./walletapi/', './walletapi/rpcserver/', './cmd/simulator/',
                                                     './p2p/', './cmd/derod/rpc/')}
    res.append(('L2', got == {'./walletapi/': True, './walletapi/rpcserver/': True, './cmd/simulator/': True,
                              './p2p/': False, './cmd/derod/rpc/': False}, got))
    m._FIXED_PORT_CACHE.clear()
    m._PKG_LOCKS.clear()
    with tempfile.TemporaryDirectory(prefix='r35f-trees-') as td:
        trees = [tree(Path(td), i, {'fixed/a_test.go': WALLET_LIKE, 'free/b_test.go': DATA_ONLY}) for i in range(3)]
        todo = [({'pkg': './fixed/', 'test': 'TestA'}, ''), ({'pkg': './free/', 'test': 'TestB'}, '')]
        ov = Overlap({'./fixed/': 0.05, './free/': 0.6})
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda t: m.control_failures(t, todo, runner=ov), trees))
        res.append(('L3', ov.peak.get('./fixed/') == 1 and ov.peak.get('./free/', 0) >= 2, ov.peak))
        m._FIXED_PORT_CACHE.clear()
        m._PKG_LOCKS.clear()
        ov2 = Overlap()
        mut = {'id': 'x', 'file': 'fixed/a_test.go', 'pkg': './fixed/', 'test': 'TestA', 'find': 'rpcport', 'replace': 'rpcport'}
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda t: m.run_mutation(mut, WALLET_LIKE, {}, t, runner=ov2), trees))
        res.append(('L4', ov2.peak.get('./fixed/') == 1, ov2.peak))
    return res


def rows_check():
    spec = json.loads((ROOT / 'harness/intel/go_mutations.json').read_text())
    ids = {x['id']: x for x in spec['mutations']}
    g, h, b = ids.get('gm-grey-cap'), ids.get('gm-r23bsec-http-reserved-guardoff'), ids.get('gm-r35-remote-bridge-builtin')
    why, ok = [], bool(g and h and b)
    if ok:
        for x in (g, h, b):
            n = (ROOT / x['file']).read_text().count(x['find'])
            ok &= n == 1
            why.append(f"{x['id']} anchor x{n}")
        div = (ROOT / 'p2p/diversity.go').read_text()
        # R36 (B351 R36, lane L2): peer_add_gossip_batch calls grey_admissible_locked again (the O(1) running counter), so
        # gm-grey-cap anchors its per-netgroup cap there: the definition + that one call
        ok &= 'peer_add_gossip_batch' in div and 'groups[g] < MAX_GREY_PER_NETGROUP' in g['find']
        callers = sum(p.read_text().count('grey_admissible_locked(') for p in (ROOT / 'p2p').glob('*.go') if not p.name.endswith('_test.go'))
        ok &= callers == 2                                  # the definition and peer_add_gossip_batch
        ok &= h['test'] == 'TestR35GuardOffReservedRefusedBeforeBridge' and b['test'] == 'TestR35RemoteBridgeHasNoBuiltins'
        fbv = (ROOT / 'harness/pipeline/fix_build_verify.py').read_text()
        ok &= 'TestR35RemoteBridgeHasNoBuiltins|TestR35GuardOffReservedRefusedBeforeBridge' in fbv
        ok &= 'cmd/derod/rpc/r35_guardoff_layers_test.go' in fbv
        why.append(f'grey_admissible_locked( x{callers}')
    return ('L5', ok, why)


def untracked_kat_check(ca_src):
    """L6 on a throwaway git repo: base commit with empty registries, then an untracked KAT"""
    import subprocess
    with tempfile.TemporaryDirectory(prefix='r35f-ca-') as td:
        d = Path(td)
        src = d / 'ca.py'
        src.write_text(ca_src)
        spec = importlib.util.spec_from_file_location(f'r35f_ca_{id(src)}', src)
        ca = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ca)
        repo = d / 'repo'
        (repo / 'harness/loop').mkdir(parents=True)
        (repo / 'harness/kat').mkdir()
        g = lambda *a: subprocess.run(['git', '-C', str(repo), *a], capture_output=True, text=True, timeout=60)
        g('init', '-q')
        (repo / 'harness/areas.json').write_text(json.dumps({'areas': [{'kat_files': []}]}))
        (repo / 'harness/loop/STEP_BUDGETS.json').write_text('{"steps": {}}')
        g('add', '-A')
        g('-c', 'user.name=kat', '-c', 'user.email=kat@example.invalid', 'commit', '-qm', 'base')
        base = g('rev-parse', 'HEAD').stdout.strip()
        (repo / 'harness/kat/test_x_r99.py').write_text('print(1)\n')
        rows = ca.audit(repo, base)[0]
        got = rows.get('harness/kat/test_x_r99.py')
        return ('L6', bool(got) and got[1] == 'FAIL', got)


TIME_PORT = re.compile(r'\d{4,5}\s*\+\s*int\(time\.Now\(\)\.Unix\w*\(\)\s*%')


RETRY_EXEMPT = {  # file: the retry loop around its time-based draw (the miner track is paused: its test is not edited)
    'cmd/dero-miner/metrics_test.go': '\tfor i := 0; i < 20; i++ {\n\t\tport := 20000 + int(time.Now().UnixNano()%20000)\n',
}


def time_ports(texts):
    """{name: line} of every time-based port range in the given {name: Go text}. Pure."""
    return {n: i + 1 for n, t in texts.items() for i, l in enumerate(t.splitlines()) if TIME_PORT.search(l)}


def time_port_check(scan=None):
    scan = scan or time_ports
    fixture = {'fixture_test.go': 'func p() int {\n\treturn 26900 + int(time.Now().UnixNano()%90)\n}\n'}
    tree = {str(f.relative_to(ROOT)): f.read_text(errors='replace') for f in ROOT.glob('**/*_test.go')
            if 'vendor' not in f.parts and '.git' not in f.parts}
    found = scan(tree)
    # exempt: a draw inside a bind-retry loop moves on to another port when the first is taken (no false red)
    kept = {n: ln for n, ln in found.items() if n not in RETRY_EXEMPT}
    retry_ok = all(RETRY_EXEMPT[n] in tree.get(n, '') for n in RETRY_EXEMPT)
    return ('L7', not kept and retry_ok and bool(scan(fixture)),
            kept or (f'tree clean apart from {sorted(found)} (bind-retry loops), fixture flagged' if retry_ok
                     else 'an exempt file lost its bind-retry loop'))


CA_MUTANTS = [
    ("    added += [l for l in git(root, 'ls-files', '--others', '--exclude-standard', '--', 'harness/kat/').splitlines()\n"
     "              if l.endswith('.py') and l not in added]\n", '', 'untracked KATs not audited (L6)'),
]


MUTANTS = [
    ("            with port_lock(wt, pkg):                  # r35 (run-7 S4): fixed-port packages one worktree at a time\n",
     "            if True:\n", 'control_failures without the port lock (L3)'),
    ("        with port_lock(wt, m['pkg']):                 # r35 (run-7 S4): a port collision is not a caught mutation\n",
     "        if True:\n", 'run_mutation without the port lock (L4)'),
    ("    return 'ParseArgs(' in text and bool(BIND_FLAG.search(text)) and bool(FIXED_PORT.search(text))\n",
     "    return bool(FIXED_PORT.search(text))\n", 'any loopback literal locks (L1/L2: p2p and rpc serialised)'),
    ("FIXED_PORT = re.compile(r'\"(?:127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|\\[::1\\])?:[1-9]\\d{3,4}\"')\n",
     "FIXED_PORT = re.compile(r'\"(?:127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|\\[::1\\])?:\\d{1,5}\"')\n", 'a :0 port counts as fixed (L1)'),
    ("    if not binds_fixed_port(wt, pkg):\n        return contextlib.nullcontext()\n",
     "    return contextlib.nullcontext()\n", 'port_lock never locks (L3/L4)'),
]


def main():
    src = GM.read_text()
    ca_src = CA.read_text()
    res = checks(load(src, 'live')) + [rows_check(), untracked_kat_check(ca_src), time_port_check()]
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for a, r, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in checks(load(src.replace(a, r, 1), 'mut')))
        except Exception as e:                              # a mutant that breaks the module is caught too
            dead = True
            why += f' ({type(e).__name__})'
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    for a, r, why in CA_MUTANTS:
        if ca_src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({ca_src.count(a)}x): {why}')
            continue
        dead = not untracked_kat_check(ca_src.replace(a, r, 1))[1]
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    dead = not time_port_check(lambda texts: {})[1]          # planted: a scanner that finds nothing
    caught += dead
    print(f"  {'caught  ' if dead else 'SURVIVED'} time-port scanner blind (L7)")
    n_ok = sum(ok for _, ok, _ in res)
    print(f'r35f go_mutate port-lock KATs: {n_ok}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS) + len(CA_MUTANTS) + 1}')
    return 0 if n_ok == len(res) and caught == len(MUTANTS) + len(CA_MUTANTS) + 1 else 1


if __name__ == '__main__':
    sys.exit(main())
