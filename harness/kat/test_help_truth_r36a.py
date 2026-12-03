#!/usr/bin/env python3
"""test_help_truth_r36a.py — KAT: CMD-07 help-text truth across the non-miner binaries (R36 rft §7 B366, R35-P11).
derod, dero-wallet-cli, explorer and simulator are BUILT (go build into a temp dir, nice 15; or DERO_HELP_TRUTH_BIN
names a dir holding them) and each is run with --help (stdin closed, no flag else: docopt prints and exits 0, before
any store, port or network is opened). Then, per binary:

  H1 no stale flag: every flag the help text names (Usage and Options, except --help / --version) is read by the code:
     a quoted "--flag" literal in a non-test .go file of the binary's own package tree or of the shared packages
     (SHARED); a flag whose Options line says "ignored" is exempt
  H2 the Usage line and the Options section name the same flags (a binary whose Usage says [options] is exempt)
  H3 a flag with a placeholder in both places states the same one
  H4 every flag the binary's own package tree reads is documented, except one the binary assigns itself
     (`["--flag"] =`) and INTERNAL (named, with why)
  H5 explorer: the defaults its Options state are the literals its code falls back to (they were 127.0.0.1:8080 and
     0.0.0.0:8081 until R36: an explorer with no flags dialled its own port as the daemon)
The --mining-threads half of B366 (dero-miner) is out: the miner track is paused by the user (rft §0.3).
Planted defects: a stale flag in a help text, a flag dropped from Options, a changed placeholder, the "ignored"
exemption widened to every flag, H4's self-assignment exemption widened, the explorer fallback back to 8081.
  python3 -I harness/kat/test_help_truth_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
BINS = {'derod': 'cmd/derod/', 'dero-wallet-cli': 'cmd/dero-wallet-cli/', 'explorer': 'cmd/explorer/', 'simulator': 'cmd/simulator/'}
SHARED = ('globals/', 'p2p/', 'blockchain/', 'walletapi/', 'rpc/', 'glue/', 'metrics/', 'config/', 'dvm/')
INTERNAL = {'--simulator': 'set by the simulator binary (cmd/simulator/simulator.go) that links the derod packages; not a user flag'}
FLAG = re.compile(r'(--[a-z0-9][\w-]*)(?:=<([^>]*)>)?')

CHECK = r'''
def parse_help(text):
    """(usage flags, {option flag: placeholder or None}, {usage flag: placeholder}, ignored option flags, uses [options])"""
    usage, uplace, opts, ignored, sec, generic = set(), {}, {}, set(), None, False
    for line in text.splitlines():
        t = line.strip()
        if t.startswith('Usage:'):
            sec = 'u'
            continue
        if t.startswith('Options:'):
            sec = 'o'
            continue
        if sec == 'u' and t:
            generic = generic or '[options]' in t
            for m in FLAG.finditer(t):
                usage.add(m.group(1))
                uplace[m.group(1)] = m.group(2)
        elif sec == 'o' and t.startswith('-'):
            m = re.match(r'(?:-\w\s+)?' + FLAG.pattern, t)
            if m:
                opts[m.group(1)] = m.group(2)
                if re.search(r'\bignored\b', t, re.I):
                    ignored.add(m.group(1))
    return usage, opts, uplace, ignored, generic


def code_flags(root, dirs, own):
    """({flag: [files]} named in dirs (non-test .go; cmd/ files only under own), {flag} assigned under own, {flag: [files]}
    read as a map index ["--flag"] under own: the docopt arguments map, not a console-command argument)"""
    reads, assigned, indexed = {}, set(), {}
    for d in dirs:
        for p in sorted((Path(root) / d).rglob('*.go')):
            rel = p.relative_to(root).as_posix()
            if rel.endswith('_test.go') or (rel.startswith('cmd/') and not rel.startswith(own)):
                continue
            t = p.read_text(errors='replace')
            for m in re.finditer(r'(\[)?"(--[a-z0-9][\w-]*)"(\]\s*=[^=])?', t):
                reads.setdefault(m.group(2), []).append(rel)
                if m.group(3) and rel.startswith(own):
                    assigned.add(m.group(2))
                if m.group(1) and rel.startswith(own):
                    indexed.setdefault(m.group(2), []).append(rel)
    return reads, assigned, indexed


def judge(name, text, root, own):
    usage, opts, uplace, ignored, generic = parse_help(text)
    reads, assigned, indexed = code_flags(root, list(SHARED) + [own], own)
    doc = (usage | set(opts)) - {'--help', '--version'}
    bad = []
    for f in sorted(doc):
        if f not in reads and f not in ignored:
            bad.append(f'H1 {name}: {f} is documented but no code reads it (stale)')
    if not generic:
        for f in sorted((usage ^ set(opts)) - {'--help', '--version'}):
            bad.append(f'H2 {name}: {f} is in {"Usage" if f in usage else "Options"} only')
    for f in sorted(usage & set(opts)):
        if uplace.get(f) and opts.get(f) and uplace[f] != opts[f]:
            bad.append(f'H3 {name}: {f} placeholder <{uplace[f]}> in Usage, <{opts[f]}> in Options')
    own_reads = set(indexed)
    for f in sorted(own_reads - doc - assigned - set(INTERNAL) - {'--help', '--version'}):
        bad.append(f'H4 {name}: {own}reads {f}, which the help text does not document')
    return bad
'''


def explorer_defaults(root, text):
    """H5: (Options placeholders, code fallbacks) of --daemon-address / --http-address."""
    src = (Path(root) / 'cmd/explorer/explorer.go').read_text()
    code = {'--daemon-address': (re.search(r'endpoint := "([^"]+)"', src) or [None, None])[1],
            '--http-address': (re.search(r'listen_address := "([^"]+)"', src) or [None, None])[1]}
    opts = {m.group(1): m.group(2) for m in re.finditer(r'^\s*(--daemon-address|--http-address)=<([^>]*)>', text, re.M)}
    return opts, code


def build(dst):
    for b, d in BINS.items():
        r = subprocess.run(['nice', '-n', '15', 'go', 'build', '-o', str(Path(dst) / b), './' + d.rstrip('/')], cwd=ROOT,
                           capture_output=True, text=True, timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f'go build {d}: {r.stderr[-300:]}')


def helps(bindir):
    out = {}
    for b in BINS:
        r = subprocess.run([str(Path(bindir) / b), '--help'], capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir())
        out[b] = (r.returncode, r.stdout)
    return out


def kats(ns, texts, root=ROOT, ex_src=None):
    out = []
    for b, own in BINS.items():
        rc, t = texts[b]
        bad = ns['judge'](b, t, root, own)
        out.append((f'H-{b}', rc == 0 and 'Usage:' in t and not bad, bad or rc))
    rc, t = texts['explorer']
    opts, code = explorer_defaults(root if ex_src is None else ex_src, t)
    out.append(('H5', opts == code and opts.get('--daemon-address') == '127.0.0.1:10102', (opts, code)))
    return out


TEXT_MUTANTS = [   # (binary, from, to, why): planted in the captured help text
    ('simulator', '[--noautomine] ', '', 'a flag the simulator reads dropped from Usage (H2 and, with the next, H4)'),
    ('derod', '  --log-compress ', '  --log-compressed-x  stale\n  --log-compress ', 'a stale flag in derod help'),
    ('dero-wallet-cli', '  --prompt ', '  --no-such-wallet-flag  stale\n  --prompt ', 'a stale flag in wallet-cli help'),
    ('simulator', '  --sync-node ', '  --sync-nodes ', 'a flag dropped from Options (renamed)'),
    ('simulator', '  --noautomine  ', '  ', 'a read flag undocumented in Options too (H4)'),
    ('explorer', '[--http-address=<0.0.0.0:8080>]', '[--http-address=<0.0.0.0:8081>]', 'a Usage placeholder changed'),
]
CHECK_MUTANTS = [
    ("        if f not in reads and f not in ignored:\n", "        if f not in reads and f not in ignored and False:\n", 'H1 dropped'),
    ("                if re.search(r'\\bignored\\b', t, re.I):\n", "                if True:\n", 'the ignored exemption widened'),
    ("    for f in sorted(own_reads - doc - assigned - set(INTERNAL) - {'--help', '--version'}):\n",
     "    for f in sorted(own_reads - doc - own_reads):\n", 'H4 exemptions widened to everything'),
]


def ns_of(src):
    ns = {'re': re, 'Path': Path, 'FLAG': FLAG, 'SHARED': SHARED, 'INTERNAL': INTERNAL}
    exec(compile(src, 'help_truth_check', 'exec'), ns)
    return ns


def main():
    bindir = os.environ.get('DERO_HELP_TRUTH_BIN')
    bindir = str(Path(bindir).resolve()) if bindir else None
    tmp = None
    if not bindir:
        tmp = tempfile.mkdtemp(prefix='kat_helptruth_')
        build(tmp)
        bindir = tmp
    try:
        texts = helps(bindir)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    res = kats(ns_of(CHECK), texts)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:400]}")
    caught = total = 0
    for b, a, z, why in TEXT_MUTANTS:
        total += 1
        if texts[b][1].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({texts[b][1].count(a)}x): {why}')
            continue
        mt = dict(texts)
        mt[b] = (texts[b][0], texts[b][1].replace(a, z))
        if b == 'simulator' and a == '  --noautomine  ':
            mt[b] = (mt[b][0], mt[b][1].replace('[--noautomine] ', ''))
        dead = not all(ok for _, ok, _ in kats(ns_of(CHECK), mt))
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    for a, z, why in CHECK_MUTANTS:
        total += 1
        if CHECK.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({CHECK.count(a)}x): {why}')
            continue
        # a check mutant is caught when it fails the real texts, or passes a planted text the real check fails
        clean = all(ok for _, ok, _ in kats(ns_of(CHECK.replace(a, z)), texts))
        missed = False
        for b, x, y, _ in TEXT_MUTANTS:
            mt = dict(texts)
            mt[b] = (mt[b][0], mt[b][1].replace(x, y))
            if b == 'simulator' and x == '  --noautomine  ':      # the H4 plant: gone from Usage AND Options
                mt[b] = (mt[b][0], mt[b][1].replace('[--noautomine] ', ''))
            if not all(ok for _, ok, _ in kats(ns_of(CHECK), mt)) and all(ok for _, ok, _ in kats(ns_of(CHECK.replace(a, z)), mt)):
                missed = True
        dead = (not clean) or missed
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    # the explorer fallback back to 8081 (source mutant, judged by H5 on a temp copy)
    total += 1
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / 'cmd/explorer').mkdir(parents=True)
        src = (ROOT / 'cmd/explorer/explorer.go').read_text()
        (Path(td) / 'cmd/explorer/explorer.go').write_text(src.replace('listen_address := "0.0.0.0:8080"', 'listen_address := "0.0.0.0:8081"'))
        dead = not all(ok for _, ok, _ in kats(ns_of(CHECK), texts, ex_src=td))
    caught += dead
    print(f"  {'caught  ' if dead else 'SURVIVED'} the explorer fallback back to 0.0.0.0:8081")
    good = all(ok for _, ok, _ in res) and caught == total
    print(f'r36a help-truth KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{total}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
