#!/usr/bin/env python3
"""test_publish_keep_r35d.py — R35 (rft §7 B320, the B267 residual; finding FX-15): an in-repo KAT for the public-only
keep rule of the private publish-sync tool (the user's §2.26 fix). The R30 sync replaced the public work tree from the
target and dropped the public-only harness/dero-r1-r29.pdf; the tool's PUBLIC_ONLY_RE + public_only() now keep every
published ledger page. A regression there would drop the public ledger PDF / HTML again, unseen.

The tool lives OUTSIDE the repos: it is read (never written) from $DERO_SYNC_ROUND, default the sync-tools directory
beside the pubscrub tool regen_round already uses (a private export tool). Absent: SKIP with the reason, exit 0, as
regen_round's pubscrub gate does. Its source is compiled from a string in this process; mutants are string replacements
of that copy, so the tool's file is never touched. The tool's git export (archive) is replaced by a fixture copy, so no
git repo, network or public checkout is read.

  P1 build() over a fixture (empty base, a target with config/version.go and harness/x.py, a previous public tree with
     harness/dero-r1-r29.pdf, harness/dero-r1-r29.html, THIRD_PARTY_NOTICES.md, a stale harness/stale_old.py and an
     old harness/x.py): the r29 ledger PDF (byte-identical) and HTML and the notices are kept, the stale harness file is
     dropped, harness/x.py is the target's, stats['public-only-kept'] == 3
  P2 public_only(): the r29/r30 ledger PDF and HTML, the r28-r30 summary page and the game-theory pages are public-only;
     a harness KAT, a runtime record and a ledger page under artifacts/ are not

Planted defects (exact replacements in the in-memory copy, each anchor once): the PDF dropped from PUBLIC_ONLY_RE; the
keep loop off; public_only() reduced to the fixed list; every previous public file kept.
  python3 -I harness/kat/test_publish_keep_r35d.py      exit 0 all pass and all caught (or SKIP: no tool) · 1 otherwise
"""
import os, shutil, sys, tempfile, types
from pathlib import Path
from types import SimpleNamespace

TOOL = Path(os.environ.get('DERO_SYNC_ROUND') or (Path.home() / '.dero-export' / 'export_tool.py'))
PDF = b'%PDF-1.4\n\x00\x01binary ledger r29\n%%EOF\n'
FIX = {
    'base': {},
    'target': {'config/version.go': 'package config\nvar Version = semver.MustParse("3.6.0-153.DEROHE.STARGATE+kat")\n',
               'harness/x.py': 'x = 2\n'},
    'prev': {'harness/dero-r1-r29.pdf': PDF, 'harness/dero-r1-r29.html': '<html>ledger r29</html>\n',
             'THIRD_PARTY_NOTICES.md': '# notices\n', 'harness/stale_old.py': 'old = 1\n', 'harness/x.py': 'x = 1\n'},
}


def load(text):
    m = types.ModuleType('publish_keep_tool_copy')
    m.__file__ = '<sync tool copy>'
    exec(compile(text, '<sync tool copy>', 'exec'), m.__dict__)
    return m


def write_tree(d, files):
    for rel, v in files.items():
        p = Path(d) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(v if isinstance(v, bytes) else v.encode())


def fake_archive(trees):
    def archive(repo, commit, dest):
        key = 'prev' if repo == 'PUBLIC' else commit
        write_tree(dest, trees[key])
        out = {}
        for dp, _, fn in os.walk(dest):
            for f in fn:
                full = os.path.join(dp, f)
                out[os.path.relpath(full, dest)] = full
        return out
    return archive


def p1(m, tmp):
    m.archive = fake_archive(FIX)
    out = Path(tmp) / 'out'
    a = SimpleNamespace(src='SRC', base='base', target='target', public='PUBLIC', out=str(out), keep_upstream_seeds=False)
    rep = m.build(a)
    have = sorted(str(p.relative_to(out)) for p in out.rglob('*') if p.is_file())
    pdf_ok = (out / 'harness/dero-r1-r29.pdf').is_file() and (out / 'harness/dero-r1-r29.pdf').read_bytes() == PDF
    x = (out / 'harness/x.py').read_text() if (out / 'harness/x.py').is_file() else None
    want = ['THIRD_PARTY_NOTICES.md', 'config/version.go', 'harness/dero-r1-r29.html', 'harness/dero-r1-r29.pdf', 'harness/x.py']
    got = (have == want, pdf_ok, x, (rep.get('stats') or {}).get('public-only-kept'))
    shutil.rmtree(out, ignore_errors=True)
    return got == (True, True, 'x = 2\n', 3), (have, got)


def p2(m, tmp):
    yes = ['harness/dero-r1-r29.pdf', 'harness/dero-r1-r30.html', 'harness/dero-enhancements-r28-r30.html',
           'harness/dero-enhanced-game-theory.pdf', 'THIRD_PARTY_NOTICES.md']
    no = ['harness/kat/test_x_r29.py', 'harness/runtime/r29_rec.json', 'artifacts/dero-r1-r29.html']
    got = ([r for r in yes if not m.public_only(r)], [r for r in no if m.public_only(r)])
    return got == ([], []), got


KATS = [('P1', p1), ('P2', p2)]
MUTANTS = [
    (r"dero-r1-r\d+[a-z]?\.(?:pdf|html)", r"dero-r1-r\d+[a-z]?\.(?:html)", 'the ledger PDF dropped from PUBLIC_ONLY_RE'),
    ("shutil.copy2(P[rel], os.path.join(out, rel)); stats['public-only-kept'] += 1", "pass", 'the keep loop off'),
    ("    return rel in PUBLIC_ONLY or bool(PUBLIC_ONLY_RE.match(rel))", "    return rel in PUBLIC_ONLY",
     'public_only() reduced to the fixed list'),
    ("{r for r in P if public_only(r)}", "set(P)", 'every previous public file kept (a stale one too)'),
]


def run(text, tmp):
    res = []
    for k, fn in KATS:
        try:
            ok, det = fn(load(text), tmp)
        except Exception as e:                             # noqa: BLE001 — a crash fails that KAT
            ok, det = False, f'raised {type(e).__name__}: {str(e)[:120]}'
        res.append((k, bool(ok), det))
    return res


def main():
    if not TOOL.is_file():
        print(f'SKIP publish-keep KATs: no sync tool at $DERO_SYNC_ROUND or the default ({TOOL.name} not found); the '
              f'publish step runs it outside the repo')
        print('r35d publish-keep KATs: SKIP (tool absent) · planted defects caught 0/0')
        return 0
    text = TOOL.read_text(encoding='utf-8')
    with tempfile.TemporaryDirectory(prefix='pk35d-') as tmp:
        res = run(text, tmp)
        for k, ok, det in res:
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(det)[:220]}")
        caught = 0
        for a, b, why in MUTANTS:
            n = text.count(a)
            if n != 1:
                print(f'  ANCHOR {why}: found {n} times in the tool (must be 1: the tool changed, update this KAT)')
                continue
            dead = not all(ok for _, ok, _ in run(text.replace(a, b), tmp))
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35d publish-keep KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
