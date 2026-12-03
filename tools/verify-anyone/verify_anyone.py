#!/usr/bin/env python3
"""verify_anyone.py: the read-only "verify anyone" kit for the game-theory contracts (R36 GT-B148).

Anyone can re-derive the outcome of a gt_pool epoch or a gt_audit round from public data. The kit needs no wallet, no
funds and no key, and it sends nothing. It is a fixed set of the repository's own verifiers, copied byte for byte, plus
one generated helper. See README.md.

  python3 -I tools/verify-anyone/verify_anyone.py bundle OUT       copy the kit into OUT (a new directory), then scan it
  python3 -I tools/verify-anyone/verify_anyone.py scan DIR         the privacy scan of a bundle (exit 6 on a finding)
  python3 -I OUT/verify_anyone.py pool-state FILE                  re-derive one gt_pool epoch from a state file
  python3 -I OUT/verify_anyone.py audit-record FILE                check a published gt_audit verification record
Exit 0 ok, 2 bad input, 3 a verification failed, 6 the scan found something private.
"""
import ast, hashlib, ipaddress, json, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# the verifiers and everything they import, as repository paths (copied unchanged)
MANIFEST = [
    'harness/gametheory/pool_audit.py', 'harness/gametheory/pool_v4.py', 'harness/gametheory/pool_ids.py',
    'harness/gametheory/sc_node_read.py', 'harness/gametheory/econsim.py', 'harness/gametheory/audit_verify.py',
    'harness/gametheory/audit_tasks.py', 'harness/gametheory/reward_intel.py', 'harness/kit/privkit.py',
]
# pool_audit parses blocks with playbooks/gt_pool_cycle.py parse_block. The kit carries only that function and the one
# it calls, extracted from the source by name (ast), so the parser stays the one the contract tooling uses.
SHIM = ('playbooks/gt_pool_cycle.py', ['varint_len', 'parse_block'])
KIT_FILES = ['verify_anyone.py', 'README.md']
IPV4 = re.compile(r'(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])')
# never an address of anyone: loopback, unspecified, the reserved block and the documentation / benchmark ranges
# (RFC 5737, RFC 2544) that test vectors use
IP_OK = [ipaddress.ip_network(n) for n in ('127.0.0.0/8', '0.0.0.0/32', '240.0.0.0/4', '192.0.2.0/24', '198.51.100.0/24',
                                          '203.0.113.0/24', '198.18.0.0/15')]
HOME_FORM = re.compile(r'(?<![\w/.~-])~/(?=[A-Za-z0-9._-])')
SCAN = [('a home path', re.compile(r'/(?:Users|home)/[A-Za-z0-9._-]+')), ('a home-relative path', HOME_FORM),
        ('a wallet address', re.compile(r'\bde[rt]o(?:1|i)[0-9a-z]{40,}')),
        ('a 64-hex id', re.compile(r'(?<![0-9a-fA-F])[0-9a-f]{64}(?![0-9a-fA-F])')),
        ('a private key word', re.compile(r'(?i)\b(?:seed phrase|mnemonic|spendkey|secret key)\s*[:=]'))]


def repo_root():
    """the repository root when run from tools/verify-anyone, else None (a bundle)."""
    r = HERE.parent.parent
    return r if (r / 'harness/gametheory/pool_audit.py').is_file() and HERE.name == 'verify-anyone' else None


def kit_root():
    """where the verifiers live: the repository, or the bundle this file sits in."""
    return repo_root() or HERE


def shim_source(root):
    src = (Path(root) / SHIM[0]).read_text(encoding='utf-8')
    tree = ast.parse(src)
    parts = []
    for name in SHIM[1]:
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
        parts.append(ast.get_source_segment(src, node))
    return ('"""gt_pool_cycle.py (verify-anyone kit): parse_block and varint_len, extracted unchanged from the '
            'repository\'s playbooks/gt_pool_cycle.py. Nothing else of the playbook is in the kit."""\n\n\n'
            + '\n\n\n'.join(parts) + '\n')


def scan(d):
    """[(file, kind, sample)] of every private-looking token in the files under d (IP_OK ranges are allowed). Pure
    apart from the reads."""
    out = []
    for f in sorted(Path(d).rglob('*')):
        if not f.is_file():
            continue
        t = f.read_text(encoding='utf-8', errors='replace')
        for kind, rx in SCAN:
            for m in rx.finditer(t):
                out.append((str(f.relative_to(d)), kind, m.group(0)[:24]))
        for m in IPV4.finditer(t):
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            if not any(ip in n for n in IP_OK):
                out.append((str(f.relative_to(d)), 'an IP address', m.group(0)))
    return out


def bundle(out):
    root = repo_root()
    if root is None:
        print('bundle runs from the repository (tools/verify-anyone)'); return 2
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        print(f'{out.name} exists and is not empty'); return 2
    sums, rew = {}, {}
    for rel in MANIFEST:
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        # a '~/' path in a comment or docstring names the operator's layout: '<home>/' in the copy (the code is unchanged;
        # the count per file is in MANIFEST.json, and the repository sha256 of the source beside it)
        t, n = HOME_FORM.subn('<home>/', (root / rel).read_text(encoding='utf-8'))
        dst.write_text(t, encoding='utf-8')
        sums[rel] = hashlib.sha256(dst.read_bytes()).hexdigest()[:16]
        if n:
            rew[rel] = {'home_forms': n, 'source_sha16': hashlib.sha256((root / rel).read_bytes()).hexdigest()[:16]}
    sh = out / SHIM[0]
    sh.parent.mkdir(parents=True, exist_ok=True)
    sh.write_text(shim_source(root), encoding='utf-8')
    sums[SHIM[0] + ' (extract)'] = hashlib.sha256(sh.read_bytes()).hexdigest()[:16]
    for f in KIT_FILES:
        shutil.copyfile(HERE / f, out / f)
    (out / 'MANIFEST.json').write_text(json.dumps({'files': sums, 'rewritten': rew, 'shim': {'from': SHIM[0], 'functions': SHIM[1]}},
                                                  indent=1) + '\n', encoding='utf-8')
    found = scan(out)
    for f, k, s in found:
        print(f'PRIVATE? {f}: {k} ({s})')
    print(f"bundle: {len(sums)} files -> {out.name} · scan {'clean' if not found else f'{len(found)} finding(s)'}")
    return 0 if not found else 6


def run(argv):
    r = subprocess.run([sys.executable, '-I'] + argv, cwd=kit_root(), capture_output=True, text=True, timeout=600)
    sys.stdout.write(r.stdout[-4000:])
    sys.stderr.write(r.stderr[-2000:])
    return r.returncode


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__); return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == 'bundle' and len(rest) == 1:
        return bundle(rest[0])
    if cmd == 'scan' and len(rest) == 1:
        found = scan(rest[0])
        for f, k, s in found:
            print(f'PRIVATE? {f}: {k} ({s})')
        print('scan: clean' if not found else f'scan: {len(found)} finding(s)')
        return 0 if not found else 6
    if cmd == 'pool-state' and len(rest) == 1:
        p = Path(rest[0]).resolve()
        if not p.is_file():
            print('no state file'); return 2
        rc = run(['harness/gametheory/pool_audit.py', '--state-file', str(p)])
        return 0 if rc == 0 else (2 if rc == 2 else 3)
    if cmd == 'audit-record' and len(rest) == 1:
        p = Path(rest[0]).resolve()
        if not p.is_file():
            print('no record'); return 2
        rc = run(['harness/gametheory/audit_verify.py', '--check', str(p)])
        return 0 if rc == 0 else 3
    print(__doc__); return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
