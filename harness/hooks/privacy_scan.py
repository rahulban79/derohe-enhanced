#!/usr/bin/env python3
"""privacy_scan.py (R36 B375, HT-12) — the pre-commit / pre-push privacy check of the files meant for publication.

The rule (dero-rft §0.6, lane rules): no IP address, DERO wallet address, home path or private name in a committed file
meant for publication. Until R36 it was checked only when the GitHub copy was built (pubscrub), so a leak was found a
round late, after the commit that carried it. This scan uses the one shared recogniser (harness/kit/privkit.py: IPv4 +
IPv6 outside the reserved/documentation ranges, de[rt]o1 / de[rt]oi1 addresses in any case, /Users/<x> and /home/<x>
paths, the out-of-repo private terms) on the PUBLISHED paths only (PUBLISHED below); the rest of the private tree holds
its own records and is never published.

  python3 -I harness/hooks/privacy_scan.py staged            # pre-commit: the staged blobs of published paths
  python3 -I harness/hooks/privacy_scan.py range <from> <to>  # pre-push: the published files changed in the range
  python3 -I harness/hooks/privacy_scan.py files F...         # the working-tree files given
  python3 -I harness/hooks/privacy_scan.py installed          # are the hooks installed? (the hooks_installed KPI)
  python3 -I harness/hooks/privacy_scan.py install [--apply]  # print (or, --apply, make) the hook links: a change of
                                                              # the local .git, so it is a USER action
exit 0 clean · 4 a leak (the hook blocks) · 2 unreadable / git failed.
"""
import importlib.util, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HOOKS = ('pre-commit', 'pre-push')
MARK = 'harness/hooks/privacy_scan.py'          # every installed hook names this file
PUBLISHED = ('gametheory/', 'docs/', 'ARCHITECTURE.md', 'README.md', 'README', 'CONTRIBUTING.md')


def published(path):
    """a path meant for publication. Pure."""
    return any(path == p or path.startswith(p) for p in PUBLISHED) or (path.startswith('README') and '/' not in path)


def _privkit(root=ROOT):
    spec = importlib.util.spec_from_file_location(f'privkit_for_hooks_{id(root)}', Path(root) / 'harness/kit/privkit.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def leaks(text, pk, terms=None, allowed_ips=()):
    """[(kind, matched text)] of one file's text. Pure but for the recogniser module `pk`."""
    out = [('ip', ip) for ip in pk.page_ip_leaks(text, allowed_ips)]
    out += [('address', m.group(0)[:12] + '...') for m in pk.ADDR_RX.finditer(text)]
    out += [('home path', m.group(0)) for m in pk.HOME_RX.finditer(text)]
    for rx, ph in (terms if terms is not None else pk.private_terms()):
        if rx.search(text):
            out.append(('private term', ph))
    return out


def git(args, root=ROOT):
    r = subprocess.run(['git', *args], cwd=str(root), capture_output=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f'git {" ".join(args)}: rc {r.returncode}: {r.stderr.decode(errors="replace")[-200:]}')
    return r.stdout


def staged_texts(root=ROOT):
    names = [n for n in git(['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'], root).decode().split('\0') if n]
    return {n: git(['show', f':{n}'], root).decode(errors='replace') for n in names if published(n)}


def range_texts(a, b, root=ROOT):
    names = [n for n in git(['diff', '--name-only', '--diff-filter=ACMR', '-z', a, b], root).decode().split('\0') if n]
    return {n: git(['show', f'{b}:{n}'], root).decode(errors='replace') for n in names if published(n)}


def scan(texts, pk, terms=None, allowed_ips=()):
    """{path: [(kind, text)]} of the files with a leak; allowed_ips = the IPv4 literals of the tree's .go code (an
    upstream seed node quoted from source is not an observation). Pure but for `pk`."""
    return {p: lk for p, t in sorted(texts.items()) for lk in [leaks(t, pk, terms, allowed_ips)] if lk}


def hooks_dir(root=ROOT):
    return Path(root) / git(['rev-parse', '--git-path', 'hooks'], root).decode().strip()


def installed(root=ROOT):
    """{hook: bool} — the hook file exists, is executable and runs this scan. Reads files."""
    try:
        d = hooks_dir(root)
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        return {h: False for h in HOOKS}
    out = {}
    for h in HOOKS:
        p = d / h
        try:
            out[h] = p.is_file() and os.access(p, os.X_OK) and MARK in p.read_text(errors='replace')
        except OSError:
            out[h] = False
    return out


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    cmd = argv[0]
    if cmd == 'installed':
        st = installed()
        print(' '.join(f'{h} {"yes" if v else "no"}' for h, v in st.items()))
        return 0 if all(st.values()) else 1
    if cmd == 'install':
        d = hooks_dir()
        for h in HOOKS:
            src = ROOT / 'harness/hooks' / h
            print(f'ln -sf {src} {d / h}')
            if '--apply' in argv:
                d.mkdir(parents=True, exist_ok=True)
                if (d / h).exists() or (d / h).is_symlink():
                    (d / h).unlink()
                (d / h).symlink_to(src)
        return 0
    try:
        pk = _privkit()
        if cmd == 'staged':
            texts = staged_texts()
        elif cmd == 'range' and len(argv) >= 3:
            texts = range_texts(argv[1], argv[2])
        elif cmd == 'files':
            texts = {str(Path(f)): Path(f).read_text(errors='replace') for f in argv[1:] if published(str(Path(f)))}
        else:
            print(__doc__)
            return 2
        found = scan(texts, pk, allowed_ips=pk.code_literal_ips(ROOT))
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
        print(f'privacy_scan: {type(e).__name__}: {e}')
        return 2
    except Exception as e:                                           # noqa: BLE001 — a terms-file error fails closed
        print(f'privacy_scan: refused ({type(e).__name__}: {e})')
        return 2
    for p, lk in found.items():
        print(f'LEAK {p}: ' + '; '.join(f'{k} {v}' for k, v in lk[:6]))
    print(f'privacy_scan {cmd}: {len(texts)} published file(s), {len(found)} with a leak')
    return 4 if found else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
