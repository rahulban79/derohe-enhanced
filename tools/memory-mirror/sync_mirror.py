#!/usr/bin/env python3
"""r25 (dero-rft §0.9 rule 5, B88): rebuild the scrubbed in-repo memory mirror from one private stamp.

  python3 -I tools/memory-mirror/sync_mirror.py --stamp <private stamp dir> --repo <repo root> [--pubscrub FILE]

Every *.md of the stamp goes through pubscrub.py (the publish scrubber: wallet prefix, e-mail, home paths, IPs, host
and app names) into a temporary directory. A scrubbed file that still carries a private-identifier shape
(harness/intel/tooling_intel.py private_hits: a home path, a scratchpad project dir name, an e-mail, a DERO address, a
non-reserved IPv4) is NOT mirrored: its manifest line says '-' and the run names it (by file name only). One extra
two rules run after pubscrub (redact): an e-mail shape is written '<e-mail>' (pubscrub rewrites the user's name inside
an address but leaves the address shape, so its own residual check failed on one memory file, 2026-11-03), and a
non-reserved IPv4 '<ip>' (pubscrub's IP scan misses an address that ends a sentence, '... 192.0.2.1.'). The mirror
directory is then replaced: files of an older sync that are no longer produced are removed. memory-mirror/MANIFEST.sha256
gets one line per source file: '<source sha256> <mirror sha256 or -> <file>' (the drift check reads it).

r27 (rft §0.9 rule 5, B88 residual): pubscrub's own residual check runs on ITS output, i.e. before the redact rules,
so every round reported 'pubscrub rc 1' for files whose residual redact() had already removed, or had never been
written to remove (the export tool's own names, the tool-signature trailer, the OS version): the residual was printed and
never driven to 0. Now redact() also rewrites those three shapes (the tool names are read from harness/loop/
TOOL_PATHS.json, so this published file never names the tool), and the residual is measured where it matters: pubscrub
runs a second time over the FINAL mirror bytes. A file whose final residual names a check outside RESIDUAL_ALLOW (each
allowed check carries its reason) is refused like a private hit. The run prints both return codes ('pubscrub rc raw X ·
final Y') and the final residual per file.

r28 (N28-06, R27 verifier advisory): the box's process census is matched case-insensitively. The export check's box-proc
shape is case-sensitive (one mixed-case spelling), so the lower-case daemon name of a memory reached the mirror. redact() now writes
every name of tooling_intel's 'box-proc' shape (case-insensitive, built from parts there) as PROC_WORD, and the same
shape is a private hit, so a name redact() missed is refused, and tooling_intel's mirror_drift counts it.

r34 WS1 (child rft §4 goal 6, §6 step G): REQUIRED_ENTRIES names the memory entries a mirror must carry (the child rft
mirror, the standing lock-supply objective O9 and, since the R34 integration, the value-to-miners, audit-integrity
and objective-coherence entries); every sync prints 'required entries k/n' and names a missing one;
with --require it also exits 1 like a refused file (the others are still mirrored). The gate is harness/kit/mirrorsync.py
--check, which reads the same list for this repository.

R35 B375 (cr-tools-mirror FX-07, FX-11): redact() also writes a LAN subnet with its host part elided ('a.b.c.x') as
'<lan-subnet>', every UUID (the front matter's originSessionId) as '<uuid>', a non-reserved IPv6 as '<ip>', the private
names of the out-of-repo terms file (privkit.private_terms: the host and user names, read at run time so no literal
enters the repository) as their placeholder, and this machine's login name as '<login>'; each shape is also a private
hit, so a file redact() missed is refused. A terms file that is present but unreadable stops the sync (exit 2). The
final residual fails closed: when the scrubber ran over at least one file and printed no report line, every file is
refused (exit 1) unless --allow-unmeasured (or DERO_MIRROR_ALLOW_UNMEASURED=1, for a stand-in scrubber in a KAT) is given.

R36 GT-B155: REQUIRED_ENTRIES also names the node-2 entry (dero-node2-same-mac.md) and the miner-track entry
(dero-miner-track-paused.md), and track_coherence() checks the mirrored entries against the tree: the miner entry's
stated track (its front-matter description: the first of PAUSED / RESUMED / ACTIVE) equals harness/round.json's current
round tracks.miner, and the node-2 entry names the RPC port node2_check reads (N2) and says node 2's P2P and getwork
listeners are off. Every sync prints 'track coherence k/n'; with --require an incoherent entry exits 1 too.

Exit 0 mirrored · 1 a file was refused for a private identifier or an unexplained residual (the others are still
mirrored) · 2 bad invocation.
"""
import argparse, ast, getpass, hashlib, importlib.util, json, os, re, subprocess, sys, tempfile
from pathlib import Path


EMAIL_RX = re.compile(rb'[\w.+-]+@[\w-]+\.[\w.]+')

# r26 (Part A; rft §1 R26 "scrub the 4 older memory-mirror files that name machine models"): machine models of the
# private setup are machine info (memory feedback-publish-privacy, 2026-11-03), and pubscrub rewrites only a few exact
# phrases of them (the export rules hold R10, not pubscrub). The facts stay (core counts, GPU, RAM); only the model
# names are generalised. Ordered: the longer phrase first. Lower-case identifiers (file names such as
# dero-miner-m1-ceiling, the compiler flag -mcpu=apple-m1) are code anchors and are kept.
MODEL_RULES = [
    (re.compile(r'(?:Apple )?(\*\*)?M1 Ultra Mac' ' Studio'), r'\1mining host'),
    (re.compile(r'(?:\bthe )?(?:Apple )?M1 Ultra'), 'the mining host'),
    (re.compile(r'Mac' ' Studio'), 'mining host'),
    (re.compile(r'(?:\bLAN )?MacBook(?: Pro)?'), 'second LAN machine'),
    (re.compile(r"\bM1's\b"), "hardware's"),
    (re.compile(r'\ban M1\b'), 'the chip'),
    (re.compile(r'\bM1 cores\b'), 'cores'),
    (re.compile(r'\bM1\b'), 'CPU'),
]


# r27: the residual shapes redact() did not cover before. The trailer and the link are written so that this file does not
# match the publish check for them; the OS version keeps the word 'macOS' and drops the number and the build.
SIG_RULES = [
    (re.compile(r'Co-Authored-By:\s*Claude\b[^\n"]*'), '<tool trailer>'),
    (re.compile(r'claude[.]ai/(?:code/)?artifact\S*'), '<tool link>'),
    (re.compile(r'\bmacOS \d{1,2}(?:\.\d+){1,2}(?: \([0-9A-Z]{4,8}\))?'), 'macOS <version>'),
]
TOOL_WORD = '<export tool>'
# R35 B375 (FX-07): the shapes tooling_intel's PRIVATE_RX now names 'ipv4-partial' and 'uuid'
PARTIAL_RX = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}[xX*](?![\w.])|(?<![\w.])(?:\d{1,3}\.){2}[xX*]\.[xX*](?![\w.])')
UUID_RX = re.compile(r'(?i)(?<![0-9a-f-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])')
PROC_WORD = '<system process>'      # r28 (N28-06)
# the pubscrub residual checks a mirror file may keep, with the reason (memory-mirror/ is never published, rft §0.9 rule 5)
RESIDUAL_ALLOW = {
    'ext-impl': 'names of external implementations are public facts; the GitHub copy excludes memory-mirror/',
    'ext-author': 'a public author name of an external implementation; the GitHub copy excludes memory-mirror/',
}
REQUIRED_ENTRIES = ('dero-game-theory-rft.md', 'dero-lock-supply-objective.md', 'dero-omv-value-to-miners.md', 'dero-audit-integrity-r34.md',
                    'dero-objective-coherence.md',   # r34 WS1 + integration (the standing R34 objectives)
                    'dero-node2-same-mac.md', 'dero-miner-track-paused.md')   # R36 B376 node 2 + GT-B155 the miner track
MINER_ENTRY, NODE2_ENTRY = 'dero-miner-track-paused.md', 'dero-node2-same-mac.md'
TRACK_WORDS = {'PAUSED': 'paused', 'RESUMED': 'active', 'ACTIVE': 'active'}


def entry_description(text):
    """the front-matter description of a memory entry ('' when absent). Pure."""
    m = re.search(r'^description:\s*(.*)$', text or '', re.M)
    return m.group(1).strip().strip('"') if m else ''


def stated_track(text):
    """'paused' / 'active' / None: the first PAUSED / RESUMED / ACTIVE word of the entry's description. Pure."""
    m = re.search(r'\b(PAUSED|RESUMED|ACTIVE)\b', entry_description(text))
    return TRACK_WORDS[m.group(1)] if m else None


def current_track(registry, track='miner'):
    """the current round's tracks[track] of a harness/round.json mapping (None when absent). Pure."""
    cur = (registry or {}).get('current')
    for r in (registry or {}).get('rounds') or []:
        if r.get('id') == cur:
            return (r.get('tracks') or {}).get(track)
    return None


def node2_rpc_port(repo):
    """the node-2 RPC port node2_check reads (its N2 default), read from the source text; None when absent."""
    try:
        src = (Path(repo) / 'harness/gametheory/node2_check.py').read_text()
    except OSError:
        return None
    m = re.search(r"ap\.add_argument\('--n2', default='[\d.]+:(\d+)'\)", src)
    return int(m.group(1)) if m else None


def track_coherence(entries, registry, n2_port):
    """R36 GT-B155: [problem, ...] of the mirrored track entries against the tree. entries: {name: text}. Pure."""
    out = []
    want = current_track(registry, 'miner')
    got = stated_track(entries.get(MINER_ENTRY, ''))
    if MINER_ENTRY not in entries:
        out.append(f'{MINER_ENTRY}: not mirrored')
    elif want is None or got != want:
        out.append(f'{MINER_ENTRY}: states the miner track {got} but the current round has {want}')
    n2 = entries.get(NODE2_ENTRY)
    if n2 is None:
        out.append(f'{NODE2_ENTRY}: not mirrored')
    else:
        if not n2_port or not re.search(r'\bRPC\s+' + str(n2_port) + r'\b', n2):
            out.append(f'{NODE2_ENTRY}: does not name node 2 RPC {n2_port} (node2_check --n2)')
        if not re.search(r'P2P and getwork listeners OFF|getwork/P2P off', n2, re.I):
            out.append(f'{NODE2_ENTRY}: does not state that node 2 runs with its P2P and getwork listeners off')
    return out


def required_missing(names, required=REQUIRED_ENTRIES):
    """the required entries absent from `names` (the files actually mirrored). Pure."""
    return [n for n in required if n not in set(names)]


RESIDUAL_LINE = re.compile(r'^(\S+) \d+ rules \[.*?\] residual (\{.*?\}) ips (.*)$')


def tool_terms(cfg):
    """the out-of-repo tool names a mirror file must not carry, from a TOOL_PATHS mapping {key: '~/dir/sub/file.py'}:
    every directory component under the home and the stem of every tool file except the scrubber's (pubscrub is a
    published name). Longest first, so a longer name is replaced before a name it contains. Pure."""
    out = set()
    for k, v in (cfg or {}).items():
        if k.startswith('_') or not isinstance(v, str):
            continue
        parts = [x for x in Path(v).parts if x not in ('~', '/', '')]
        if not parts:
            continue
        out.update(parts[:-1])
        if k != 'pubscrub':
            out.add(Path(parts[-1]).stem)
    return sorted(out, key=lambda x: (-len(x), x))


def tool_config(repo):
    try:
        return json.loads((Path(repo) / 'harness/loop/TOOL_PATHS.json').read_text())
    except (OSError, ValueError):
        return {}


def scrub_tools(t, terms):
    """r27: the tool names (tool_terms) -> TOOL_WORD, the tool-signature trailer and link, the OS version (SIG_RULES). Pure."""
    for w in terms:
        t = re.sub(r'(?<![\w-])' + re.escape(w) + r'(?![\w-])', TOOL_WORD, t)
    for rx, rep in SIG_RULES:
        t = rx.sub(rep, t)
    return t


def parse_residual(stdout):
    """{file name: {check: count, 'ip': [..]}} from pubscrub's per-file report lines; a file with an empty residual and no
    leaked address maps to {}. Pure."""
    out = {}
    for l in stdout.splitlines():
        m = RESIDUAL_LINE.match(l.strip())
        if not m:
            continue
        try:
            found = dict(ast.literal_eval(m.group(2)))
            ips = ast.literal_eval(m.group(3))
        except (ValueError, SyntaxError):
            found, ips = {'unparsed': 1}, []
        if isinstance(ips, (list, tuple)) and ips:
            found['ip'] = len(ips)
        out[os.path.basename(m.group(1))] = found
    return out


def final_residual(stdout):
    """parse_residual of the final pass, or None (not measured) when the scrubber printed no report line at all (a
    stand-in scrubber, or a scrubber without the report format): an unmeasured residual refuses nothing and is
    printed 'pending'. Pure."""
    return parse_residual(stdout) or None


def unexplained(found):
    """the residual checks of one file that RESIDUAL_ALLOW does not explain. Pure."""
    return {k: v for k, v in (found or {}).items() if k not in RESIDUAL_ALLOW}


def generalise_models(t):
    """machine-model names -> generic wording (MODEL_RULES). Pure."""
    for rx, rep in MODEL_RULES:
        t = rx.sub(rep, t)
    return t


def generalise_procs(t, T):
    """r28 (N28-06): every name of tooling_intel's case-insensitive 'box-proc' shape -> PROC_WORD; a tooling_intel
    without the shape (an older tree) changes nothing. Pure."""
    rx = dict(T.PRIVATE_RX).get('box-proc')
    return rx.sub(PROC_WORD, t) if rx is not None else t


def login_rules(names=None):
    """[(regex, '<login>')] for this machine's login name(s) (the home directory's name and getpass), as a whole word
    in any context (a short login also matches unrelated words: over-redaction of a never-published mirror is the safe
    side); names may be given for a KAT. No literal. Pure when names is given."""
    if names is None:
        names = {Path.home().name}
        try:
            names.add(getpass.getuser())
        except (KeyError, OSError):
            pass
    out = []
    for n in sorted({str(x).strip() for x in names if str(x).strip()}, key=lambda x: (-len(x), x)):
        if len(n) >= 2:
            out.append((re.compile(r'(?<![^\W_])' + re.escape(n) + r'(?![^\W_])'), '<login>'))
    return out


def private_rules(PK, login=None):
    """the private-name rules of the sync: privkit.private_terms() (placeholders such as 'my-node' / 'user'; raises
    PrivateTermsError on a present but unreadable terms file) + login_rules(login)."""
    return list(PK.private_terms()) + login_rules(login)


def priv_hits(text, priv):
    """[(kind, count)] of private-name rules still matching text (a name redact() missed); the '<placeholder>' tokens
    redact() wrote are not read (a login such as 'user' would match '<user>'). Pure."""
    text = re.sub(r'<[a-z][a-z -]*>', ' ', text)
    n = sum(len(rx.findall(text)) for rx, _ in priv)
    return [('private-name', n)] if n else []


def mirror_hits(T, priv):
    """the refusal test of a scrubbed file: tooling_intel's private shapes + the private names (priv_hits)."""
    return lambda x: T.private_hits(x) + priv_hits(x, priv)


def redact_extra(t, T, priv=(), PK=None):
    """R35 B375 (FX-07): the partial subnet, UUIDs, non-reserved IPv6 (PK = privkit) and the private names. Pure."""
    t = PARTIAL_RX.sub(lambda m: m.group(0) if T.IP_OK.match(m.group(0)) else '<lan-subnet>', t)
    t = UUID_RX.sub('<uuid>', t)
    if PK is not None:
        t = PK.IPV6.sub(lambda m: m.group(0) if not PK.ipv6_ok(m.group(1)) or PK.reserved(m.group(1)) else '<ip>', t)
    for rx, ph in priv:
        t = rx.sub(f'<{ph.strip("<>")}>', t)
    return t


def redact(b, T, terms=(), priv=(), PK=None):
    """the rules run after pubscrub: an e-mail shape -> '<e-mail>'; a non-reserved IPv4 (tooling_intel's shape, which
    also reads an address that ends a sentence) -> '<ip>'; r26: machine-model names generalised (MODEL_RULES); r28: the
    box's process names (generalise_procs); r27: the tool names, the tool-signature trailer/link and the OS version
    (scrub_tools). Pure."""
    b = EMAIL_RX.sub(b'<e-mail>', b)
    t = b.decode('utf-8', errors='replace')
    rx = dict(T.PRIVATE_RX)['ipv4']
    t = rx.sub(lambda m: m.group(0) if T.IP_OK.match(m.group(0)) or any(int(x) > 255 for x in m.group(0).split('.')) else '<ip>', t)
    t = generalise_models(t)
    t = generalise_procs(t, T)
    t = scrub_tools(t, terms)
    t = redact_extra(t, T, priv, PK)
    return t.encode('utf-8')


def load_privkit(repo):
    """the repository's harness/kit/privkit.py (the shared recogniser and the private terms)."""
    spec = importlib.util.spec_from_file_location('privkit_for_mirror', Path(repo) / 'harness/kit/privkit.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def load_tooling(repo):
    spec = importlib.util.spec_from_file_location('tooling_intel_for_mirror', Path(repo) / 'harness/intel/tooling_intel.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def sha(b):
    return hashlib.sha256(b).hexdigest()


def plan(stamp_files, scrubbed, hits, residual=None):
    """{name: mirror bytes or None} and the refused names: a scrubbed file with a private hit is refused; r27: so is a
    file whose final residual (residual = {name: found}, None = not measured) has a check RESIDUAL_ALLOW does not
    explain, or that the final pass did not report on. Pure."""
    keep, refused = {}, []
    for n in sorted(stamp_files):
        b = scrubbed.get(n)
        if (b is None or hits(b.decode('utf-8', errors='replace'))
                or (residual is not None and (n not in residual or unexplained(residual[n])))):
            keep[n] = None
            refused.append(n)
        else:
            keep[n] = b
    return keep, refused


def manifest_lines(stamp_files, keep):
    """'<source sha> <mirror sha or -> <file>' per source file, sorted. Pure."""
    return [f"{sha(stamp_files[n])} {sha(keep[n]) if keep.get(n) is not None else '-'} {n}" for n in sorted(stamp_files)]


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('--stamp', required=True)
    ap.add_argument('--repo', required=True)
    ap.add_argument('--require', action='store_true', help='r34 WS1: exit 1 when a REQUIRED_ENTRIES file is not mirrored')
    ap.add_argument('--pubscrub', default=None, help='default: harness/loop/TOOL_PATHS.json "pubscrub" of --repo')
    ap.add_argument('--allow-unmeasured', action='store_true',
                    help='R35: a scrubber that prints no report line (a stand-in) does not refuse every file')
    a = ap.parse_args(argv)
    stamp, repo = Path(a.stamp), Path(a.repo)
    if a.pubscrub is None and (repo / 'harness').is_dir():
        tp = load_tooling(repo).tool_path('pubscrub', repo)
        a.pubscrub = str(tp) if tp else ''
    if not stamp.is_dir() or not (repo / 'harness').is_dir() or not Path(a.pubscrub).is_file():
        print('sync_mirror: --stamp, --repo or --pubscrub not found')
        return 2
    T = load_tooling(repo)
    terms = tool_terms(tool_config(repo))
    try:
        PK = load_privkit(repo)
        priv = private_rules(PK)
    except (OSError, ValueError, ImportError) as e:      # PrivateTermsError is a ValueError
        print(f'sync_mirror: refusing to sync: {e}')
        return 2
    allow_unmeasured = a.allow_unmeasured or os.environ.get('DERO_MIRROR_ALLOW_UNMEASURED') == '1'
    src = {p.name: p.read_bytes() for p in sorted(stamp.glob('*.md'))}
    scrubbed = {}
    with tempfile.TemporaryDirectory(prefix='r25mirror-') as d:
        r = subprocess.run([sys.executable, '-I', a.pubscrub, d, *[str(stamp / n) for n in src]], capture_output=True, text=True, timeout=1800)
        for n in src:
            p = Path(d) / n
            if p.exists():
                scrubbed[n] = redact(p.read_bytes(), T, terms, priv, PK)
    # r27: the residual of the FINAL bytes (a second pubscrub pass over the redacted files)
    with tempfile.TemporaryDirectory(prefix='r27mirror-') as d2:
        fin, chk = Path(d2) / 'final', Path(d2) / 'check'
        fin.mkdir()
        chk.mkdir()
        for n, b in scrubbed.items():
            (fin / n).write_bytes(b)
        r2 = subprocess.run([sys.executable, '-I', a.pubscrub, str(chk), *[str(fin / n) for n in sorted(scrubbed)]],
                            capture_output=True, text=True, timeout=1800)
        residual = final_residual(r2.stdout)
    unmeasured = residual is None and bool(scrubbed) and not allow_unmeasured
    if unmeasured:      # R35 B375 (FX-11): an unmeasured final residual refuses every file (fail closed)
        residual = {}
    keep, refused = plan(src, scrubbed, mirror_hits(T, priv), residual)
    out = repo / T.MIRROR
    if out.exists():
        for p in out.iterdir():
            if p.is_file():
                p.unlink()
    out.mkdir(exist_ok=True)
    for n, b in keep.items():
        if b is not None:
            (out / n).write_bytes(b)
    (out / T.MANIFEST).write_text('\n'.join(manifest_lines(src, keep)) + '\n')
    left = {n: f for n, f in sorted((residual or {}).items()) if f}
    print(f'sync_mirror: {sum(1 for b in keep.values() if b is not None)} mirrored, {len(refused)} refused for a private '
          f'identifier or an unexplained residual {refused}, pubscrub rc raw {r.returncode} · final {r2.returncode}, '
          f"final residual {(left or 0) if residual is not None and not unmeasured else 'pending (no report line)'}"
          + (' · REFUSED ALL: the scrubber printed no report line (--allow-unmeasured for a stand-in)' if unmeasured else '')
          + (f" (allowed: {sorted({k for f in left.values() for k in f if k in RESIDUAL_ALLOW})})" if left else ''))
    miss = required_missing([n for n, b in keep.items() if b is not None])
    print(f'sync_mirror: required entries {len(REQUIRED_ENTRIES) - len(miss)}/{len(REQUIRED_ENTRIES)}'
          + (f' · required missing {miss}' if miss else ''))
    mirrored = {n: b.decode('utf-8', 'replace') for n, b in keep.items() if b is not None}
    try:
        registry = json.loads((repo / 'harness/round.json').read_text())
    except (OSError, ValueError):
        registry = {}
    incoherent = track_coherence(mirrored, registry, node2_rpc_port(repo))
    print(f'sync_mirror: track coherence {2 - min(2, len({p.split(":")[0] for p in incoherent}))}/2'
          + (f' · {incoherent}' if incoherent else ''))
    return 1 if refused or ((miss or incoherent) and a.require) else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
