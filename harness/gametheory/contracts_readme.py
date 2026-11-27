#!/usr/bin/env python3
"""contracts_readme.py — R35 GT-B153 (child rft R35-GT28; GT-R35-O16): gametheory/contracts/README.md §1 describes
every INSTALLED contract generation, and each row's 'Public entrypoints' cell is exactly the source's public functions.

  installed   the top-level gametheory/contracts/gt_*.bas (the v3 generation, installed 2026-11-19) and every
              gametheory/contracts/r34/*.bas (the R34 generations, installed 2026-11-21) except a file byte-identical
              to a top-level one (r34/gt_pool_v3.bas == gt_pool.bas: one generation, one row). r33/ (frozen, retired)
              and r35/ (candidates, not installed) have no row.
  entrypoints the names of `Function <Upper>...(` in the source, in source order (lower-case functions are private)
  check       every installed file has exactly one §1 row whose File cell names it, the row's entrypoint cell lists the
              source's entrypoints in source order, and no row names a file that does not exist; a sidecar the README
              claims (`<name>.md` beside the source) exists
  --write     rewrites the 'Public entrypoints' cell of every existing row from its source (descriptions are prose and
              stay hand-written; a missing row is reported, never invented)

  python3 -I harness/gametheory/contracts_readme.py            check (exit 0 PASS · 3 FAIL)
  python3 -I harness/gametheory/contracts_readme.py --write    regenerate the entrypoint cells, then check
KAT: harness/kat/test_gt_contracts_readme_r35v.py
"""
import re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CDIR = 'gametheory/contracts'
README = f'{CDIR}/README.md'
FUNC_RX = re.compile(r'^Function ([A-Z]\w*)\(', re.M)
ROW_RX = re.compile(r'^\| `([^`]+\.bas)` \|(.*)\|\s*$')


def entrypoints(src):
    """the public functions of a DVM-BASIC source, in source order. Pure."""
    return FUNC_RX.findall(src)


def installed(root=ROOT):
    """[(relative file under contracts/, source text)] of the installed generations. Pure apart from the reads."""
    c = Path(root) / CDIR
    top = {p.name: p.read_bytes() for p in sorted(c.glob('gt_*.bas'))}
    out = [(n, b.decode()) for n, b in top.items()]
    for p in sorted((c / 'r34').glob('*.bas')):
        b = p.read_bytes()
        if b in top.values():
            continue
        out.append((f'r34/{p.name}', b.decode()))
    return out


def rows(text):
    """{file: (line number, entrypoint names of the row's last cell)} of the §1 table. Pure."""
    out = {}
    for i, line in enumerate(text.split('\n'), 1):
        m = ROW_RX.match(line)
        if not m:
            continue
        last = line.rstrip().rstrip('|').rsplit('|', 1)[-1]
        names = re.findall(r'`([A-Za-z]\w*)`', last)
        if m.group(1) in out:
            out[m.group(1)] = (out[m.group(1)][0], None)     # duplicate: flagged by check
        else:
            out[m.group(1)] = (i, names)
    return out


def check(text, inst, root=ROOT):
    """problems of the README text against the installed sources. Pure given inst (reads only sidecar existence)."""
    probs = []
    rs = rows(text)
    for f, src in inst:
        want = entrypoints(src)
        if f not in rs:
            probs.append(f'{f}: installed, but §1 has no row for it')
            continue
        ln, got = rs[f]
        if got is None:
            probs.append(f'{f}: more than one §1 row')
        elif got != want:
            miss, extra = [x for x in want if x not in got], [x for x in got if x not in want]
            probs.append(f'README:{ln} {f}: entrypoints differ from the source' + (f'; missing {miss}' if miss else '')
                         + (f'; not in the source {extra}' if extra else '') + ('' if miss or extra else '; order differs'))
    names = {f for f, _ in inst}
    for f, (ln, _) in rs.items():
        if f not in names and not (Path(root) / CDIR / f).is_file():
            probs.append(f'README:{ln} {f}: the row names a file that does not exist')
    for m in re.finditer(r'`(r34/[\w.]+\.md)`', text):
        if not (Path(root) / CDIR / m.group(1)).is_file():
            probs.append(f'README names the sidecar {m.group(1)}, which does not exist')
    return probs


def rewrite(text, inst):
    """the README with every existing row's entrypoint cell regenerated from its source. Pure."""
    src = dict(inst)
    out = []
    for line in text.split('\n'):
        m = ROW_RX.match(line)
        if m and m.group(1) in src:
            head = line.rstrip().rstrip('|').rsplit('|', 1)[0]
            line = head + '| ' + ', '.join(f'`{x}`' for x in entrypoints(src[m.group(1)])) + ' |'
        out.append(line)
    return '\n'.join(out)


def main(argv):
    if '-h' in argv or '--help' in argv:        # R35 TK1: --help answers without reading the tree
        print(__doc__)
        return 0
    p = ROOT / README
    text = p.read_text()
    inst = installed(ROOT)
    if '--write' in argv:
        new = rewrite(text, inst)
        if new != text:
            p.write_text(new)
            print(f'contracts_readme: rewrote the entrypoint cells of {README}')
        text = new
    probs = check(text, inst, ROOT)
    for x in probs:
        print(f'FAIL {x}')
    print(('PASS' if not probs else 'FAIL') + f'  contracts README: {len(inst)} installed generations, {len(probs)} problem(s)')
    return 0 if not probs else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
