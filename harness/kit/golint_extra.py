#!/usr/bin/env python3
"""golint_extra.py (R36 B354) — `go vet` shadow and staticcheck SA4006 on the pipeline's vet packages, offline.

B354 (R35-B19): p2p/chain_sync.go declared `pop_count :=` inside a branch, so the outer pop_count stayed 0 and the
rewind branch below it could never run. Plain `go vet` does not report a shadowed variable and nothing in the pipeline
looked for a dead store, so the defect sat in the tree for years. The two analyzers that do were not installed.

The user allowed one network step (R36): installing the two analyzers at the pinned versions below into `go env
GOPATH`/bin. Everything here is offline: the analyzers run from those binaries with GOPROXY=off (and -mod=vendor when the
tree vendors), and a binary whose embedded module version (`go version -m`) is not the pin is refused, so a silent
upgrade cannot change the finding set under the baseline.

The upstream tree has findings of its own (R36 measure on the 29 vet packages: shadow 245, SA4006 15, including the
chain_sync.go pop_count one, pinned unreachable by TestR35SyncRewindBranchUnreachable). They are the baseline
harness/loop/GOLINT_BASELINE.json, counted per (file, message without line numbers): a finding the baseline does not
hold, or one more of the same key than the baseline counts, is NEW and fails pipeline S2. A tool that cannot run (missing
binary, wrong version, a line that is neither a finding nor a package header, e.g. a compile error) fails too: an
analyzer that did not run is never read as clean.

  python3 -I harness/kit/golint_extra.py check PKG...           # exit 0 no new finding · 6 new findings · 2 tool refused
  python3 -I harness/kit/golint_extra.py baseline PKG... --write  # re-measure the baseline (only to record an upstream
                                                                  # change on purpose, never to hide a new finding)
  python3 -I harness/kit/golint_extra.py pins                     # the installed binaries against the pins
KAT harness/kat/test_golint_extra_r36a.py.
"""
import json, os, re, subprocess, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
BASELINE = 'harness/loop/GOLINT_BASELINE.json'
# tool -> (binary name, module path, pinned version); installed 2026-11-28 with
#   go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
#   go install golang.org/x/tools/go/analysis/passes/shadow/cmd/shadow@v0.53.0
PINS = {'staticcheck': ('staticcheck', 'honnef.co/go/tools', 'v0.8.2'),
        'shadow': ('shadow', 'golang.org/x/tools', 'v0.53.0')}
FINDING_RX = re.compile(r'^(?P<file>[^\s:][^:]*\.go):\d+:\d+: (?P<msg>.+)$')
LINE_RX = re.compile(r'\bat line \d+\b')


class Refused(Exception):
    """a tool that cannot be trusted to have run: missing, unpinned or erroring"""


def gobin(env=None):
    """the directory `go install` writes to: GOBIN, else `go env GOPATH`/bin."""
    env = dict(os.environ if env is None else env)
    if env.get('GOBIN'):
        return Path(env['GOBIN'])
    try:
        gp = subprocess.run(['go', 'env', 'GOPATH'], capture_output=True, text=True, timeout=60, env=env).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        gp = ''
    return Path((gp.split(os.pathsep)[0] if gp else str(Path.home() / 'go'))) / 'bin'


def mod_version(version_m_text, module):
    """the version of `module` on the `mod` line of `go version -m` output, else None. Pure."""
    for line in version_m_text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == 'mod' and parts[1] == module:
            return parts[2]
    return None


def check_pin(tool, binpath, version_m_text):
    """None when the binary is the pin, else the refusal text. Pure."""
    _, module, want = PINS[tool]
    if not Path(binpath).is_file():
        return f'{tool}: not installed at {Path(binpath).name} (install the pin: {module} {want})'
    got = mod_version(version_m_text, module)
    if got != want:
        return f'{tool}: installed version {got} is not the pin {want}'
    return None


def resolve(tool, env=None):
    """the pinned binary of `tool`; raises Refused."""
    p = gobin(env) / PINS[tool][0]
    try:
        vm = subprocess.run(['go', 'version', '-m', str(p)], capture_output=True, text=True, timeout=60).stdout \
            if p.is_file() else ''
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f'{tool}: go version -m failed ({type(e).__name__})')
    why = check_pin(tool, p, vm)
    if why:
        raise Refused(why)
    return p


def offline_env(cwd, base=None):
    """the environment the analyzers run under: no proxy, no checksum DB, vendored modules when the tree vendors. Pure."""
    env = dict(os.environ if base is None else base)
    env['GOPROXY'] = 'off'
    env['GONOSUMDB'] = env.get('GONOSUMDB', '')
    env['GOFLAGS'] = '-mod=vendor' if (Path(cwd) / 'vendor').is_dir() else '-mod=mod'
    return env


def key_of(file, msg):
    """the baseline key of one finding: file and message, line numbers folded (also 'at line N' inside the text). Pure."""
    return f'{file}: {LINE_RX.sub("at line N", msg.strip())}'


def parse(text, only=None):
    """(Counter of finding keys, [lines that are neither a finding nor a '#' package header]). `only`: the text every
    finding of the one check that ran carries (staticcheck's '(SA4006)'); a file:line line without it is odd too (a
    compile error has the same shape). Pure."""
    found, odd = Counter(), []
    for line in text.splitlines():
        s = line.rstrip()
        if not s or s.startswith('#'):
            continue
        m = FINDING_RX.match(s)
        if not m:
            odd.append(s)
            continue
        if only and only not in m.group('msg'):
            odd.append(s)                      # only one check runs: another file:line text is an error (compile)
            continue
        found[key_of(m.group('file'), m.group('msg'))] += 1
    return found, odd


def new_findings(current, base):
    """{key: how many more than the baseline} of `current` (Counter) against `base` ({key: count}). Pure."""
    return {k: n - int(base.get(k, 0)) for k, n in sorted(current.items()) if n > int(base.get(k, 0))}


def run_tool(tool, pkgs, cwd, timeout=900):
    """(Counter, odd lines) of one analyzer over `pkgs` in `cwd`; raises Refused."""
    env = offline_env(cwd)
    b = resolve(tool, env)
    if tool == 'shadow':
        argv, only = ['go', 'vet', f'-vettool={b}', *pkgs], 'shadows declaration'
    else:
        argv, only = [str(b), '-checks', 'SA4006', *pkgs], '(SA4006)'
    try:
        r = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f'{tool}: {type(e).__name__}: {e}')
    found, odd = parse(r.stdout + '\n' + r.stderr, only)
    if odd:
        raise Refused(f'{tool}: rc {r.returncode}, output that is not a finding: {odd[:3]}')
    if r.returncode not in (0, 1, 3):          # 0 clean; vet exits 1 and staticcheck 1 (or 3 since 2024) with findings
        raise Refused(f'{tool}: rc {r.returncode}')
    return found


def measure(pkgs, cwd=ROOT):
    """{'shadow': Counter, 'sa4006': Counter}; raises Refused."""
    return {'shadow': run_tool('shadow', pkgs, cwd), 'sa4006': run_tool('staticcheck', pkgs, cwd)}


def load_baseline(root=ROOT):
    return json.loads((Path(root) / BASELINE).read_text())


def verdict(measured, base):
    """(ok, {'shadow': {key: n}, 'sa4006': {...}}) — ok when neither analyzer has a NEW finding. Pure."""
    new = {k: new_findings(measured[k], base.get(k) or {}) for k in ('shadow', 'sa4006')}
    return not any(new.values()), new


def check(pkgs, cwd=ROOT):
    """(rc, summary dict) for the pipeline: rc 0 · 6 new findings · 2 refused. Reads files, runs the analyzers."""
    try:
        base = load_baseline(cwd)
    except (OSError, ValueError) as e:
        return 2, {'refused': f'baseline unreadable ({type(e).__name__}: {e})'}
    try:
        m = measure(pkgs, cwd)
    except Refused as e:
        return 2, {'refused': str(e)}
    ok, new = verdict(m, base)
    return (0 if ok else 6), {'shadow': sum(m['shadow'].values()), 'sa4006': sum(m['sa4006'].values()),
                              'pins': {t: v for t, (_, _, v) in PINS.items()}, 'new': new}


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    cmd, pkgs = argv[0], [a for a in argv[1:] if not a.startswith('--')]
    if cmd == 'pins':
        bad = 0
        for t in PINS:
            try:
                print(f'{t}: {resolve(t)} = {PINS[t][1]} {PINS[t][2]}')
            except Refused as e:
                print(f'REFUSED {e}')
                bad += 1
        return 2 if bad else 0
    if cmd == 'check':
        rc, s = check(pkgs)
        print(json.dumps(s, sort_keys=True))
        return rc
    if cmd == 'baseline':
        try:
            m = measure(pkgs)
        except Refused as e:
            print(f'REFUSED {e}')
            return 2
        doc = {'_doc': 'R36 B354 (harness/kit/golint_extra.py): the upstream findings of go vet -vettool=shadow and '
                       'staticcheck -checks SA4006 over the pipeline VET_PKGS, counted per (file, message with line numbers '
                       'folded). A finding not here, or more of one key, fails pipeline S2. Re-measure only to record an '
                       'upstream change on purpose.',
               'pins': {t: f'{mod} {v}' for t, (_, mod, v) in PINS.items()}, 'packages': pkgs,
               'shadow': dict(sorted(m['shadow'].items())), 'sa4006': dict(sorted(m['sa4006'].items()))}
        text = json.dumps(doc, indent=1, ensure_ascii=False) + '\n'
        if '--write' in argv:
            (ROOT / BASELINE).write_text(text)
            print(f'wrote {BASELINE}: shadow {sum(m["shadow"].values())}, sa4006 {sum(m["sa4006"].values())}')
        else:
            print(text, end='')
        return 0
    print(f'unknown command {cmd}')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
