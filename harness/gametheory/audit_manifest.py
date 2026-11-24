#!/usr/bin/env python3
"""audit_manifest.py — r34h GT-B21 (artifacts/dero-game-theory-rft.md §7 GT-B21): an install is allowed only for a
contract source whose exact bytes the audit manifest lists.

gametheory/audit/manifest.json: {"contracts": [{file, version, sha256, report: [paths], findings: {open_critical,
open_high, open_medium, stated_residuals, basis}}]}; `file` is relative to gametheory/contracts/.

Rules:
  M1 require(code, rel): the sha256 of the source bytes about to be installed must be listed; else InstallRefused.
  M2 the listed entry must have 0 open critical and 0 open high findings (GT-B21: a contract is deployed only with
     0 open critical/high findings); else InstallRefused.
  M3 when the caller names the file (rel), the entry for that sha must name the same file (a listed source installed
     under another contract's name is refused).
  M4 manifest_problems: every entry is well formed (64-hex sha256, a report list of existing repo files, integer
     finding counts), the listed sha256 equals the file's bytes now (a stale entry is a problem, never a pass), and
     every current contract source (gametheory/contracts/*.bas and r34/*.bas) is listed.
Pure apart from the reads; nothing is sent.

  python3 -I harness/gametheory/audit_manifest.py check                 M4 on the repo manifest
  python3 -I harness/gametheory/audit_manifest.py require REL [REL...]  M1-M3 on gametheory/contracts/REL
Exit 0 ok · 2 manifest unreadable · 3 manifest problems (check) · 5 an install refused (require).

Hook (the install paths, playbooks/gt_cycle.py Cycle.deploy and playbooks/gt_pool_cycle.py install): call
require(code, f) before the install transfer is sent.
"""
import hashlib, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
MANIFEST = ROOT / 'gametheory/audit/manifest.json'
CONTRACTS = ROOT / 'gametheory/contracts'
HEX64 = re.compile(r'^[0-9a-f]{64}$')
BLOCKING = ('open_critical', 'open_high')
COUNTS = ('open_critical', 'open_high', 'open_medium')


class InstallRefused(RuntimeError):
    """the source about to be installed is not an audited, listed version (GT-B21): the install is not sent."""


def load(path=None):
    """the manifest document. Raises OSError / ValueError when unreadable."""
    d = json.loads(Path(path or MANIFEST).read_text())
    if not isinstance(d, dict) or not isinstance(d.get('contracts'), list):
        raise ValueError('manifest: no "contracts" list')
    return d


def sha256_of(code):
    """sha256 hex of the source as installed: str is encoded UTF-8 (what gt_cycle base64-encodes), bytes as is. Pure."""
    b = code.encode() if isinstance(code, str) else bytes(code)
    return hashlib.sha256(b).hexdigest()


def _int0(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def require(code, rel=None, doc=None):
    """M1-M3: the manifest entry for these bytes, or InstallRefused. doc defaults to the repo manifest. Pure apart
    from the read."""
    doc = doc if doc is not None else load()
    h = sha256_of(code)
    hits = [e for e in doc.get('contracts') or [] if isinstance(e, dict) and e.get('sha256') == h]
    if not hits:
        raise InstallRefused(f'{rel or "source"}: sha256 {h[:12]} is not in the audit manifest (GT-B21: install only an '
                             'audited, listed version; re-audit and list a changed source first)')
    if rel is not None:
        named = [e for e in hits if e.get('file') == str(rel)]
        if not named:
            raise InstallRefused(f'{rel}: sha256 {h[:12]} is listed only as {sorted(e.get("file") for e in hits)}, not as {rel}')
        hits = named
    e = hits[0]
    f = e.get('findings') if isinstance(e.get('findings'), dict) else {}
    for k in BLOCKING:
        if not _int0(f.get(k)) or f.get(k) != 0:
            raise InstallRefused(f'{e.get("file")}: {k} = {f.get(k)!r} in the audit manifest (GT-B21: 0 open critical/high '
                                 'findings before any install)')
    return e


def current_sources(root=None):
    """{rel: sha256} of every current contract source (gametheory/contracts/*.bas and r34/*.bas). Pure apart from reads."""
    d = Path(root or ROOT) / 'gametheory/contracts'
    return {f.relative_to(d).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in sorted(d.glob('*.bas')) + sorted(d.glob('r34/*.bas'))}


def manifest_problems(doc, root=None):
    """M4: [problem] of a manifest document against the tree at root. Pure apart from the reads."""
    root = Path(root or ROOT)
    out, seen = [], set()
    for i, e in enumerate(doc.get('contracts') or []):
        if not isinstance(e, dict):
            out.append(f'entry {i}: not an object')
            continue
        f, h = e.get('file'), e.get('sha256')
        tag = f'entry {i} ({f})'
        if not isinstance(f, str) or not f.endswith('.bas'):
            out.append(f'{tag}: file is not a .bas path')
            continue
        if f in seen:
            out.append(f'{tag}: listed twice')
        seen.add(f)
        if not isinstance(h, str) or not HEX64.match(h):
            out.append(f'{tag}: sha256 {h!r} is not 64 lower-case hex')
        p = root / 'gametheory/contracts' / f
        if not p.is_file():
            out.append(f'{tag}: the source file does not exist')
        elif isinstance(h, str) and hashlib.sha256(p.read_bytes()).hexdigest() != h:
            out.append(f'{tag}: listed sha256 {str(h)[:12]} != the file now '
                       f'{hashlib.sha256(p.read_bytes()).hexdigest()[:12]} (stale: re-audit and re-list)')
        rep = e.get('report')
        if not isinstance(rep, list) or not rep or not all(isinstance(r, str) for r in rep):
            out.append(f'{tag}: report is not a non-empty list of paths')
        else:
            out += [f'{tag}: report {r} does not exist' for r in rep if not (root / r).is_file()]
        fd = e.get('findings')
        if not isinstance(fd, dict):
            out.append(f'{tag}: findings is not an object')
        else:
            out += [f'{tag}: findings.{k} {fd.get(k)!r} is not a count' for k in COUNTS if not _int0(fd.get(k))]
            if not isinstance(fd.get('basis'), str) or not fd.get('basis').strip():
                out.append(f'{tag}: findings.basis (the evidence for the counts) is empty')
    out += [f'{rel}: current contract source not in the audit manifest' for rel in current_sources(root) if rel not in seen]
    return out


def main(argv):
    if argv and argv[0] in ('-h', '--help'):       # R34 (test_tools_kats_r27 TK1: every tool answers --help with 0)
        print(__doc__)
        return 0
    if not argv or argv[0] not in ('check', 'require'):
        print(__doc__)
        return 2
    try:
        doc = load()
    except (OSError, ValueError) as e:
        print(f'audit_manifest: unreadable ({type(e).__name__}: {e})')
        return 2
    if argv[0] == 'check':
        probs = manifest_problems(doc)
        for p in probs:
            print(f'PROBLEM {p}')
        print(f'audit manifest: {len(doc["contracts"])} entries, {len(probs)} problem(s)')
        return 3 if probs else 0
    bad = 0
    for rel in argv[1:]:
        try:
            e = require((CONTRACTS / rel).read_bytes(), rel, doc)
            print(f'ok      {rel} {e["sha256"][:12]} {e.get("version")}')
        except (OSError, InstallRefused) as x:
            bad += 1
            print(f'REFUSED {rel}: {x}')
    return 5 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
