#!/usr/bin/env python3
"""banguard.py — r32 (artifacts/dero-game-theory-rft.md D-GT-2): the user's own wallet address may never be used by a
game-theory miner, smart contract, wallet or playbook, and is never written anywhere.

The private file ~/derohe-persist/gt-private/banned_addresses.json (mode 600, never in the repo) holds only the sha256
of each banned address string. This module compares candidates by hash; it never prints, logs or returns an address.

  python3 -I harness/gametheory/banguard.py check ADDRESS...   exit 0 all allowed · 6 a banned address (not echoed)
  python3 -I harness/gametheory/banguard.py scan FILE...       exit 0 no banned address in the files · 6 found (file:line)
  python3 -I harness/gametheory/banguard.py status             the private file is present, its hash count (no hashes)
Environment GT_BANNED_FILE overrides the private file (the KATs use a temporary one).
"""
import hashlib, json, os, re, sys
from pathlib import Path

DEFAULT_FILE = Path.home() / 'derohe-persist' / 'gt-private' / 'banned_addresses.json'
ADDR_RE = re.compile(r'\b(?:dero|deto)(?:1|i)[0-9a-z]{50,}\b', re.I)   # r34 INF-P13: any letter case


def banned_file():
    return Path(os.environ.get('GT_BANNED_FILE') or DEFAULT_FILE)


def load_hashes(path=None):
    """The set of banned sha256 hex digests; an absent or unreadable file is an error (fail closed)."""
    p = Path(path) if path else banned_file()
    d = json.loads(p.read_text())
    hs = {h.lower() for h in d.get('banned_sha256', []) if re.fullmatch(r'[0-9a-f]{64}', str(h).lower())}
    if not hs:
        raise ValueError('the banned-address file holds no hash')
    return hs


def digest(addr):
    return hashlib.sha256(addr.strip().encode()).hexdigest()


# r34 INF-P13: the ban is KEY-level. A banned key must be refused in every address form that carries it: dero1 / deto1
# (mainnet / testnet hrp), an integrated deroi / detoi address (same key plus arguments) and any letter case. The private
# file holds sha256 of address strings (and may hold sha256 of a key's hex), so a candidate is compared by the digests
# of: the string as given, its lower case, the PLAIN mainnet dero1 address of its key, and the key hex.
_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _polymod(values):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= g[i] if (b >> i) & 1 else 0
    return chk


def _hrp(h):
    return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]


def address_key(addr):
    """the 33-byte public key of a DERO address (bech32 data = [1] + key [+ arguments]; the same rule as
    playbooks/gtlib.address_key, restated because gtlib imports this module). Raises ValueError. Pure."""
    a = addr.strip().lower()
    hrp, _, rest = a.rpartition('1')
    if not hrp or not rest or any(c not in _B32 for c in rest):
        raise ValueError('not bech32')
    data = [_B32.index(c) for c in rest]
    if _polymod(_hrp(hrp) + data) != 1:
        raise ValueError('bad bech32 checksum')
    acc, bits, out = 0, 0, []
    for v in data[:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    if len(out) < 34 or out[0] != 1:
        raise ValueError('not a DERO address payload')
    return bytes(out[1:34])


def plain_mainnet(key):
    """the plain dero1 address of a 33-byte key (data [1] + key, 8 -> 5 bits with padding, hrp 'dero'). Pure."""
    acc, bits, data = 0, 0, []
    for b in bytes([1]) + bytes(key):
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    pm = _polymod(_hrp('dero') + data + [0] * 6) ^ 1
    return 'dero1' + ''.join(_B32[c] for c in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def digests(addr):
    """every digest a candidate address is compared by (see INF-P13 above); never the address itself. Pure."""
    a = addr.strip()
    out = {hashlib.sha256(a.encode()).hexdigest(), hashlib.sha256(a.lower().encode()).hexdigest()}
    try:
        k = address_key(a)
    except (ValueError, IndexError):
        return out
    return out | {hashlib.sha256(plain_mainnet(k).encode()).hexdigest(), hashlib.sha256(k.hex().encode()).hexdigest()}


def is_banned(addr, hashes=None):
    hs = hashes if hashes is not None else load_hashes()
    return bool(digests(addr) & hs)


class BannedAddress(Exception):
    """Raised with a message that never contains the address."""


def assert_allowed(addr, what='address', hashes=None):
    if is_banned(addr, hashes):
        raise BannedAddress(f'{what}: the address is on the private ban list (D-GT-2); refused')
    return True


def scan_text(text, hashes=None):
    """Line numbers (1-based) of every banned address occurrence in text; the addresses are not returned."""
    hs = hashes if hashes is not None else load_hashes()
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        for m in ADDR_RE.finditer(line):
            if digests(m.group(0)) & hs:
                out.append(i)
    return out


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    try:
        hs = load_hashes()
    except (OSError, ValueError) as e:
        print(f'banguard: the private ban list is unusable ({type(e).__name__}); fail closed')
        return 7
    cmd, rest = argv[0], argv[1:]
    if cmd == 'status':
        print(f'banguard: {len(hs)} banned hash(es) in the private file')
        return 0
    if cmd == 'check':
        bad = sum(1 for a in rest if digests(a) & hs)
        print(f'banguard: {len(rest)} checked, {bad} banned')
        return 6 if bad else 0
    if cmd == 'scan':
        found = []
        for f in rest:
            try:
                t = Path(f).read_text(errors='ignore')
            except OSError:
                continue
            found += [f'{f}:{n}' for n in scan_text(t, hs)]
        for x in found:
            print(f'banned address at {x}')
        print(f'banguard: {len(rest)} file(s) scanned, {len(found)} banned occurrence(s)')
        return 6 if found else 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
