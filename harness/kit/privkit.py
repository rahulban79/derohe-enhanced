#!/usr/bin/env python3
"""r24 privkit: the privacy rules shared by the consensus observatory and the miners that read the derod log.

Before r24 the console-error triage (miners/mine_triage.py), the log bridge (miners/mine_logbridge.py) and the node
intelligence rows (miners/mine_intel.py) copied the peer addresses they read from derod's console and log into
harness/model/raw/*.json, so dero-src-arch.html and harness/model/verified.json carried peer IPv4 literals (found by the
r24 consensus-network verifier). This module is the single place that decides what an address may look like in a
tracked output:

  pseudonymise_obj(doc, salt)   every non-reserved IPv4 in every string becomes 'peer-' + 8 hex of
                                blake2b(salt | 'ip' | address): the SAME pseudonym peer_intel.py gives that peer, so a
                                peer in the console triage and in the peer observatory reads the same (the salt is
                                ~/derohe-persist/peer_intel_private/salt, 0600, never in a repository)
  mask(text)                    a salt-free form for anchor matching: every non-reserved IPv4 and every peer-xxxxxxxx
                                pseudonym becomes one token, so a pseudonymised quote still resolves on the raw log
                                line it was taken from (gen_deroarch.resolve_ev / verify_deroarch fall back to it only
                                when the exact match fails)
  page_ip_leaks(text, allowed)  the IPv4 literals of a generated page that are neither reserved (loopback, unspecified,
                                RFC 5737/2544 test ranges, reserved 240/4) nor code literals of the tree (`code_literal_ips`: an
                                address written in a tracked .go file is quoted from source, not observed)
  prune_private(dir, ...)       the private raw captures: keep the newest N runs and at most max_bytes, every
                                directory 0700 and every file 0600 (the observatories call it after each capture)

R35 B375 (HK-04, HK-05, FX-GT-11): one shared recogniser.
  IPV6 / reserved()             IPv6 is recognised next to IPv4 (bracketed [addr]:port, compressed forms, IPv4-mapped
                                ::ffff:a.b.c.d) and pseudonymised, masked and leak-scanned like IPv4; reserved IPv6 =
                                loopback ::1, unspecified ::, link-local fe80::/10 and the documentation net 2001:db8::/32
  ADDR_RX / ADDR_PREFIX_RX /    the DERO address shapes every harness emitter refuses (de[rt]o1 AND integrated de[rt]oi1,
  HEX_KEY_RX / PRIV_RX          any letter case) and a 64/66-hex id or key in any case; the 16 intel / gametheory tools
                                that had their own lower-case de[rt]o1 regexes import these
  private_terms()               fails closed: an absent terms file is the public-checkout case ([] + host name), a file
                                that is present but unreadable or not a JSON object raises PrivateTermsError

Read-only on the repository; prune_private only deletes inside the private directory it is given.
"""
import hashlib, ipaddress, os, re, subprocess
from pathlib import Path

PEER_PRIVATE = Path(os.environ.get('DERO_PEER_PRIVATE') or (Path.home() / 'derohe-persist' / 'peer_intel_private'))
IPV4 = re.compile(r'(?<![\w])(?<!\d\.)((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\w]|\.\d)')
PSEUDO = re.compile(r'\bpeer-[0-9a-f]{8}\b')
TOKEN = '<peer>'
TEST_NETS = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '198.18.0.0/15',
                                                 '240.0.0.0/4')]   # 240/4: reserved (RFC 1112); export scanners treat 233.252/24 as global
SKIP_KEYS = ('file', 'abs', 'path', 'emitter', 'where')
# R35 B375 (HK-04): an IPv6 candidate (2..7 colons, hex groups, an optional IPv4 tail); ipaddress decides validity, so a
# clock time (10:20:30), a MAC address or a Go/C++ scope (pkg::name) is never taken for an address
IPV6 = re.compile(r'(?<![\w:.+/])((?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?)(?![\w:]|\.\d)')
TEST_NETS6 = [ipaddress.ip_network(n) for n in ('2001:db8::/32', 'fe80::/10')]   # documentation, link-local


def reserved(ip):
    """True for an address that names no host on the internet or LAN: loopback, unspecified, the documentation and
    benchmark ranges. A private-LAN address (192.168/16, 10/8, 172.16/12) is NOT reserved: it names the operator's LAN."""
    try:
        x = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if x.version == 6:
        if x.ipv4_mapped is not None:            # ::ffff:a.b.c.d names the IPv4 host a.b.c.d
            return reserved(str(x.ipv4_mapped))
        return x.is_loopback or x.is_unspecified or any(x in n for n in TEST_NETS6)
    return x.is_loopback or x.is_unspecified or any(x in n for n in TEST_NETS)


def load_salt(priv=None, create=True):
    """The peer observatory's salt (one per installation). create=False returns None when it is absent."""
    d = Path(priv or PEER_PRIVATE)
    f = d / 'salt'
    try:
        s = f.read_text().strip()
        if len(s) >= 32:
            return s
    except OSError:
        pass
    if not create:
        return None
    import secrets
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    s = secrets.token_hex(32)
    fd = os.open(str(f), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as fh:
        fh.write(s + '\n')
    return s


def pseudo_ip(ip, salt):
    """peer_intel.Pseud.peer for a bare address."""
    return 'peer-' + hashlib.blake2b(f'{salt}|ip|{ip}'.encode(), digest_size=16).hexdigest()[:8]


def ipv6_ok(s):
    """True when s is a valid IPv6 literal that names a host: at least three non-empty hex groups (a routed prefix is
    /32 or longer, so a peer address always has them) or an IPv4-mapped tail, or one of the reserved forms (::, ::1).
    The group floor keeps base64 runs and hex fragments ('4b::', '::cd') of the pages out. Pure."""
    if s.count(':') < 2:
        return False
    try:
        x = ipaddress.IPv6Address(s)
    except ValueError:
        return False
    if x.ipv4_mapped is not None or x.is_loopback or x.is_unspecified:
        return True
    return sum(1 for g in s.split(':') if g) >= 3


def _sub6(s, fn):
    """every valid IPv6 literal of s replaced by fn(address); IPv6 first, so a mapped ::ffff:a.b.c.d goes whole."""
    return IPV6.sub(lambda m: fn(m.group(1)) if ipv6_ok(m.group(1)) else m.group(0), s)


def pseudonymise_text(s, salt):
    s = _sub6(s, lambda a: a if reserved(a) else pseudo_ip(a, salt))   # R35 B375 (HK-04): the peer_intel pseudonym
    return IPV4.sub(lambda m: m.group(1) if reserved(m.group(1)) else pseudo_ip(m.group(1), salt), s)


def pseudonymise_obj(o, salt, skip=SKIP_KEYS):
    """A copy of a JSON-like document with every non-reserved IPv4 in every string value (and dict key) pseudonymised;
    values under the keys in `skip` (paths) are kept."""
    if isinstance(o, str):
        return pseudonymise_text(o, salt)
    if isinstance(o, list):
        return [pseudonymise_obj(x, salt, skip) for x in o]
    if isinstance(o, dict):
        return {(pseudonymise_text(k, salt) if isinstance(k, str) else k):
                (v if k in skip else pseudonymise_obj(v, salt, skip)) for k, v in o.items()}
    return o


# r26 B119: a process command line (mine_runtime --capture snapshots the derod argv) carries more than peer addresses:
# the node tag, the integrator (payout) address and the home path. Each flag below has its value replaced by a token.
ARGV_PRIVATE_FLAGS = {'--node-tag': '<node-tag>', '--integrator-address': '<address>'}
ADDRESS_RX = re.compile(r'(?i)\bde[rt]oi?1[0-9a-z]{50,}\b')        # a DERO address shape (bech32, mainnet/testnet, integrated, any case)
# R35 B375 (FX-GT-11): the shared output-guard shapes. ADDR_RX: an address (or a long fragment of one) anywhere, also
# integrated (deroi1/detoi1) and upper case; ADDR_PREFIX_RX: the bare prefix (the strictest guard, reward_intel);
# HEX_KEY_RX: a 64-hex id or 66-hex key in any case; PRIV_RX: the pair most record checks apply.
ADDR_RX = re.compile(r'(?i)de[rt]oi?1[0-9a-z]{20,}')
ADDR_PREFIX_RX = re.compile(r'(?i)de[rt]oi?1')
HEX_KEY_RX = re.compile(r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{66})(?![0-9a-fA-F])')
PRIV_RX = (HEX_KEY_RX, ADDR_RX)
HOME_RX = re.compile(r'/Users/[^/\s=:]+|/home/[^/\s=:]+')


def scrub_argv(line, salt):
    """one `ps` command line made safe for a tracked snapshot: every non-reserved IPv4 pseudonymised (the peer
    observatory's pseudonym, so a priority peer reads the same everywhere), the values of ARGV_PRIVATE_FLAGS replaced
    by their token (`--flag=v` and `--flag v`), any address-shaped token replaced by <address>, and a home path
    written ~. The pid/etime/rss columns and every other flag are kept, so the row still anchors. Pure."""
    toks = str(line).split(' ')
    out, hide = [], None
    for t in toks:
        if hide:
            out.append(hide)
            hide = None
            continue
        k, eq, _ = t.partition('=')
        if k in ARGV_PRIVATE_FLAGS:
            if eq:
                t = f'{k}={ARGV_PRIVATE_FLAGS[k]}'
            else:
                hide = ARGV_PRIVATE_FLAGS[k]
        out.append(t)
    s = ' '.join(out)
    s = ADDRESS_RX.sub('<address>', s)
    s = HOME_RX.sub('~', s)
    return pseudonymise_text(s, salt)


def argv_scrubbed(line):
    """r26 verify (B119): True when `line` is already in scrub_argv form (scrubbing it again changes nothing). A
    pre-B119 snapshot line (raw home path, node tag, address or peer IPv4) is False. Salt-free: an already
    scrubbed line holds no non-reserved IPv4, so the salt never comes into play. Pure."""
    return scrub_argv(line, '0' * 64) == str(line)


def mask(s):
    """salt-free matching form: every non-reserved IPv4 and every peer pseudonym -> one token."""
    s = _sub6(str(s or ''), lambda a: a if reserved(a) else TOKEN)
    s = IPV4.sub(lambda m: m.group(1) if reserved(m.group(1)) else TOKEN, s)
    return PSEUDO.sub(TOKEN, s)


def ips_in(text):
    """the IPv4 and (R35 B375) IPv6 literals of text, in order of appearance."""
    v6 = [(m.start(1), m.group(1)) for m in IPV6.finditer(text) if ipv6_ok(m.group(1))]
    spans = [(m.start(1), m.end(1)) for m in IPV6.finditer(text) if ipv6_ok(m.group(1))]
    v4 = [(m.start(1), m.group(1)) for m in IPV4.finditer(text)
          if not any(a <= m.start(1) < b for a, b in spans)]     # the tail of ::ffff:a.b.c.d is part of the IPv6
    return [ip for _, ip in sorted(v6 + v4)]


def code_literal_ips(root):
    """The IPv4 literals written in the tree's tracked .go files (seed nodes, test fixtures, comments): a page that
    quotes source code shows them as code, not as an observation of this node."""
    root = Path(root)
    try:
        fs = subprocess.run(['git', '-C', str(root), 'ls-files', '*.go'], capture_output=True, text=True, timeout=60).stdout.split()
    except (OSError, subprocess.SubprocessError):
        fs = []
    if not fs:
        fs = [str(p.relative_to(root)) for p in root.rglob('*.go') if 'vendor' not in p.parts]
    out = set()
    for f in fs:
        if f.startswith('vendor/'):
            continue
        try:
            out.update(ips_in((root / f).read_text(errors='replace')))
        except OSError:
            continue
    return out


def page_ip_leaks(text, allowed=()):
    """[address] of the IPv4 and (R35 B375) IPv6 literals in `text` that are neither reserved nor in `allowed` (code
    literals)."""
    al = set(allowed)
    return sorted({ip for ip in ips_in(text) if not reserved(ip) and ip not in al})


def prune_private(d, keep=12, max_bytes=200 * 1024 * 1024, pattern=None):
    """Keep the newest `keep` runs (files or run directories directly under d, ordered by name = timestamp) and at most
    `max_bytes` in total (the newest run is always kept); chmod 0700 on every directory and 0600 on every file under d.
    Returns (kept, removed) lists of names. Only entries matching `pattern` (a regex on the name) are runs."""
    import shutil
    d = Path(d)
    if not d.is_dir():
        return [], []
    rx = re.compile(pattern) if pattern else None
    runs = sorted((p for p in d.iterdir() if not p.name.startswith('.') and (rx is None or rx.search(p.name))),
                  key=lambda p: p.name)

    def size(p):
        if p.is_file():
            return p.stat().st_size
        return sum(f.stat().st_size for f in p.rglob('*') if f.is_file())
    kept, removed, total = [], [], 0
    for i, p in enumerate(reversed(runs)):
        sz = size(p)
        if i == 0 or (len(kept) < keep and total + sz <= max_bytes):
            kept.append(p.name)
            total += sz
        else:
            (shutil.rmtree if p.is_dir() else os.remove)(p)
            removed.append(p.name)
    for dp, dn, fn in os.walk(d):
        os.chmod(dp, 0o700)
        for f in fn:
            try:
                os.chmod(os.path.join(dp, f), 0o600)
            except OSError:
                pass
    return kept, removed


# r33 (public sync check, 2026-11-18): the src-arch generator and its KAT held the machine's node name and the user's
# name as regex literals, so the code itself would have published them. The terms live outside every repository.
PUB_TERMS = Path(os.environ.get('DERO_PUB_TERMS') or (Path.home() / 'derohe-persist' / 'pub_private_terms.json'))


class PrivateTermsError(ValueError):
    """R35 B375 (HK-05): the private terms file exists but cannot be read or parsed: every publisher refuses."""


def private_terms(path=None):
    """[(compiled regex, placeholder)] for the private names a public page must not show: every string of each
    placeholder key in the out-of-repo terms file (e.g. {"my-node": [...], "user": [...]}), plus this machine's short
    host name as 'my-node'. Terms shorter than 4 characters are ignored (too many false hits). [] apart from the
    host name when the file is absent (a public checkout has nothing private to hide). R35 B375 (HK-05): a file that is
    present but unreadable, not JSON or not a JSON object raises PrivateTermsError (it used to read as absent, so every
    private name was silently dropped from the publish rules)."""
    import json, socket
    out, seen = [], set()
    f = Path(path) if path else PUB_TERMS
    doc = {}
    if f.exists():
        try:
            doc = json.loads(f.read_text())
        except (OSError, ValueError) as e:
            raise PrivateTermsError(f'private terms file unreadable: refusing to publish ({f.name}: {type(e).__name__})') from None
        if not isinstance(doc, dict):
            raise PrivateTermsError(f'private terms file unreadable: refusing to publish ({f.name}: not a JSON object)')
    pairs = [(k, t) for k, v in doc.items() if not k.startswith('_') for t in (v if isinstance(v, list) else [v])]
    host = socket.gethostname().split('.')[0]
    pairs.append(('my-node', host))
    for ph, t in pairs:
        t = str(t).strip()
        if len(t) < 4 or t.lower() in seen:
            continue
        seen.add(t.lower())
        out.append((re.compile(r'(?i)\b' + re.escape(t) + r'\w*'), ph))
    return out

