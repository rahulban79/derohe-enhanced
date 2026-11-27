#!/usr/bin/env python3
"""R34 D-GT-44 KATs: moving comment-only lines out of a contract changes no statement.

gt_pool.bas v3 (21,852 bytes) needed 22,472 storage gas to install, above the chain's per-tx cap
(config.MAX_STORAGE_GAS_ATOMIC_UNITS = 20,000): install storage gas = the SCDATA bytes, which carry the whole source,
plus the Initialize stores. Its comment-only lines (the /* */ header and the // lines) were moved, verbatim, into the
sidecar gametheory/contracts/<name>.md; the same was done for gt_attest.bas (19,016 = 95 % of the cap).

Why this is safe (dvm/dvm.go ParseSmartContract): the source is tokenized by text/scanner with SkipComments, so a
comment produces no token; the parser groups tokens by source line and numbers statements by their FIRST TOKEN (the
BASIC line number), not by the file line. A line that holds only a comment, or nothing, yields no token and no
statement, and removing it renumbers nothing the DVM uses (GOTO targets are the BASIC numbers).

  S1 for every gametheory/contracts/*.bas and r33/*.bas: the lines that are neither blank nor comment-only are
     byte-identical, in order, between the source at BASE and the current source
  S2 no kept line opens or closes a block comment (so the line-based strip agrees with the DVM scanner)
  S3 every comment line removed from a source is in its sidecar .md, verbatim and in order
  S4 planted defects are caught: a changed statement, a dropped statement, an added statement, a statement moved
     into a comment, and a comment line missing from the sidecar

  python3 -I harness/kat/test_contract_shrink_r34.py [--base REV]    exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = '55b671ac'   # the last commit with the full in-source comments
GLOBS = ('gametheory/contracts/*.bas', 'gametheory/contracts/r33/*.bas')


class Fail(Exception):
    pass


def split(src):
    """(kept statement lines, removed comment lines) of a source: blank lines, // lines and whole-line /* */ blocks
    are removed; everything else is kept byte for byte."""
    kept, comments, inb = [], [], False
    for l in src.split('\n'):
        t = l.strip()
        if inb:
            comments.append(l)
            if '*/' in t:
                if not t.endswith('*/'):
                    raise Fail(f'text after a block comment close: {l!r}')
                inb = False
            continue
        if t == '':
            continue
        if t.startswith('//'):
            comments.append(l)
            continue
        if t.startswith('/*'):
            comments.append(l)
            inb = not (t.endswith('*/') and len(t) >= 4)
            continue
        kept.append(l)
    if inb:
        raise Fail('unterminated block comment')
    return kept, comments


def check_equal(name, old, new):
    ko, _ = split(old)
    kn, _ = split(new)
    for i, (a, b) in enumerate(zip(ko, kn)):
        if a != b:
            raise Fail(f'{name}: statement {i + 1} differs: {a!r} -> {b!r}')
    if len(ko) != len(kn):
        raise Fail(f'{name}: {len(ko)} statement lines before, {len(kn)} after')
    for l in kn:   # S2
        if '/*' in l or '*/' in l:
            raise Fail(f'{name}: a kept line holds a block-comment marker: {l!r}')
    return len(kn)


def check_sidecar(name, old, new, md):
    """S3: the comment lines that left the source appear in the sidecar, verbatim and in order."""
    _, co = split(old)
    _, cn = split(new)
    left = list(co)
    for l in cn:            # comments still in the source (the pointer line is new, so it is not in `left`)
        if l in left:
            left.remove(l)
    if not left:
        return 0
    if md is None:
        raise Fail(f'{name}: {len(left)} comment lines removed and no sidecar .md')
    ml, j = md.split('\n'), 0
    for l in left:
        while j < len(ml) and ml[j] != l:
            j += 1
        if j == len(ml):
            raise Fail(f'{name}: removed comment line not in the sidecar (in order): {l!r}')
        j += 1
    return len(left)


def git_show(rev, rel):
    r = subprocess.run(['git', '-C', str(ROOT), 'show', f'{rev}:{rel}'], capture_output=True, timeout=300)
    return r.stdout.decode('utf-8') if r.returncode == 0 else None


def run(base):
    rows = []
    for g in GLOBS:
        for p in sorted(ROOT.glob(g)):
            rel = str(p.relative_to(ROOT))
            old, new = git_show(base, rel), p.read_text(encoding='utf-8')
            if old is None:
                rows.append((rel, 'new file (no base)', len(new.encode()), None, None))
                continue
            n = check_equal(rel, old, new)
            mdp = p.with_suffix('.md')
            moved = check_sidecar(rel, old, new, mdp.read_text(encoding='utf-8') if mdp.exists() else None)
            rows.append((rel, f'{n} statement lines identical, {moved} comment lines in the sidecar', len(old.encode()), len(new.encode()), moved))
    if not any(r[4] for r in rows):
        raise Fail('no contract has moved comments: nothing was checked')
    return rows


def mutations(base):
    rel = 'gametheory/contracts/gt_pool.bas'
    old, new = git_show(base, rel), (ROOT / rel).read_text(encoding='utf-8')
    md = (ROOT / rel).with_suffix('.md').read_text(encoding='utf-8')
    L = new.split('\n')
    i = next(k for k, l in enumerate(L) if 'STORE("fee", 1000)' in l)
    j = next(k for k, l in enumerate(L) if l.startswith('900 RETURN 1'))
    mut = {
        'changed statement': ('\n'.join(L[:i] + [L[i].replace('1000', '1001')] + L[i + 1:]), md),
        'dropped statement': ('\n'.join(L[:j] + L[j + 1:]), md),
        'added statement': ('\n'.join(L[:i + 1] + ['42 STORE("x", 1)'] + L[i + 1:]), md),
        'statement commented out': ('\n'.join(L[:i] + ['// ' + L[i]] + L[i + 1:]), md),
        'statement hidden in a block comment': ('\n'.join(L[:i] + ['/*', L[i], '*/'] + L[i + 1:]), md),
        'sidecar lost a comment line': (new, md.replace('   - Late(h): a member whose tag', '   - Late(h): a member, whose tag', 1)),
    }
    survived = []
    for what, (src, m) in mut.items():
        try:
            check_equal(rel, old, src)
            check_sidecar(rel, old, src, m)
            survived.append(what)
        except Fail as e:
            print(f'  mutation caught: {what}: {e}')
    return survived


def main():
    base = sys.argv[sys.argv.index('--base') + 1] if '--base' in sys.argv else BASE
    try:
        rows = run(base)
    except Fail as e:
        print('FAIL', e)
        return 3
    for rel, what, a, b, _ in rows:
        print(f'  {rel}: {a} -> {b} bytes; {what}')
    surv = mutations(base)
    if surv:
        print('MUTATION SURVIVED:', ', '.join(surv))
        return 4
    print(f'PASS S1-S4: {len(rows)} contracts; 6/6 planted defects caught')
    return 0


if __name__ == '__main__':
    sys.exit(main())
