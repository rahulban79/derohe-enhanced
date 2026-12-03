#!/usr/bin/env python3
"""test_privacy_hooks_retention_r36a.py — KAT: runtime retention (HT-08) and the privacy hooks (HT-12) (R36 rft §7 B375).

  R1  retention.plan keeps the newest N of each family and every cited record; only an uncited, untracked old record
      is a delete candidate; a tracked one is only listed; a name without a timestamp is always kept
  R2  retention.cited_by_others: a record named only by itself is not cited; named by another source it is
  R3  retention.apply deletes exactly the plan's candidates on a fixture dir (never a cited or tracked file)
  H1  privacy_scan.leaks finds a public IPv4, a DERO address, a home path and a private term; a reserved / code-literal
      IP and clean text pass; only published paths are scanned
  H2  privacy_scan.installed: a hook that exists, is executable and runs the scan is installed; a sample hook is not
  H3  the hook scripts call the scan (pre-commit staged, pre-push range) and tooling_intel books hooks_installed
Planted defects: one per check (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_privacy_hooks_retention_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, os, re, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FILES = {'ret': ROOT / 'harness/kit/retention.py', 'ps': ROOT / 'harness/hooks/privacy_scan.py',
         'ti': ROOT / 'harness/intel/tooling_intel.py', 'pc': ROOT / 'harness/hooks/pre-commit',
         'pp': ROOT / 'harness/hooks/pre-push'}
TMP = Path(tempfile.mkdtemp(prefix='kat_privret_'))


def load(key, src=None):
    p = FILES[key]
    spec = importlib.util.spec_from_file_location(f'kpr_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


def r1(M):
    R = M['ret']
    fs = [f'harness/runtime/tooling_2026110{i}T000000.json' for i in range(1, 9)] + ['harness/runtime/state.json']
    p = R.plan(fs, {'tooling_20261101T000000.json'}, {'harness/runtime/tooling_20261102T000000.json'}, keep_n=3)
    ok = (p['keep'] == ['harness/runtime/state.json'] + fs[5:8] and p['cited'] == [fs[0]] and
          p['tracked_candidates'] == [fs[1]] and p['delete'] == fs[2:5])
    return ok, {k: [Path(x).name for x in v] for k, v in p.items()}


def r2(M):
    R = M['ret']
    fs = ['harness/runtime/a_20261101T000000.json', 'harness/runtime/b_20261101T000000.json']
    src = [('harness/runtime/a_20261101T000000.json', 'self: a_20261101T000000.json'),
           ('artifacts/dero-rft.md', 'see b_20261101T000000.json')]
    got = R.cited_by_others(fs, src)
    return got == {'b_20261101T000000.json'}, got


def r3(M):
    R = M['ret']
    d = TMP / 'r3'
    (d / 'harness/runtime').mkdir(parents=True, exist_ok=True)
    fs = [f'harness/runtime/x_2026110{i}T000000.json' for i in range(1, 5)]
    for f in fs:
        (d / f).write_text('{}')
    p = R.plan(fs, {'x_20261101T000000.json'}, {'harness/runtime/x_20261102T000000.json'}, keep_n=1)
    gone = R.apply(d, p)
    left = sorted(Path(f).name for f in fs if (d / f).exists())
    return gone == [fs[2]] and left == ['x_20261101T000000.json', 'x_20261102T000000.json', 'x_20261104T000000.json'], (gone, left)


def h1(M):
    S = M['ps']
    pk = S._privkit()
    terms = [(re.compile('secretnode'), 'my-node')]
    bad = 'peer 8.8.4.4 sent to dero1qyabcdefghijklmnopqrstuvwxyz0123 from /Users/someone/x on secretnode'
    kinds = sorted({k for k, _ in S.leaks(bad, pk, terms)})
    clean = S.leaks('loopback 127.0.0.1, doc 192.0.2.5, seed 9.9.9.9 is code', pk, terms, allowed_ips={'9.9.9.9'})
    pub = (S.published('gametheory/x.md'), S.published('ARCHITECTURE.md'), S.published('harness/runtime/a.json'))
    sc = S.scan({'gametheory/a.md': bad, 'gametheory/b.md': 'fine'}, pk, terms)
    ok = kinds == ['address', 'home path', 'ip', 'private term'] and clean == [] and pub == (True, True, False) \
        and list(sc) == ['gametheory/a.md']
    return ok, f'kinds {kinds} clean {clean} pub {pub} scan {list(sc)}'


def h2(M):
    S = M['ps']
    d = TMP / f'h2_{uuid.uuid4().hex[:6]}'
    d.mkdir()
    subprocess.run(['git', 'init', '-q', str(d)], check=True, capture_output=True, timeout=60)
    hd = S.hooks_dir(d)
    hd.mkdir(parents=True, exist_ok=True)
    (hd / 'pre-commit').write_text(f'#!/bin/sh\nexec python3 -I {S.MARK} staged\n')
    os.chmod(hd / 'pre-commit', 0o755)
    (hd / 'pre-push').write_text('#!/bin/sh\nexit 0\n')            # executable but not the scan
    os.chmod(hd / 'pre-push', 0o755)
    a = S.installed(d)
    (hd / 'pre-push').write_text(f'#!/bin/sh\n{S.MARK}\n')
    os.chmod(hd / 'pre-push', 0o644)                               # the scan but not executable
    b = S.installed(d)
    return a == {'pre-commit': True, 'pre-push': False} and b['pre-push'] is False, (a, b)


def h3(_M, srcs=None):
    s = srcs or {k: p.read_text() for k, p in FILES.items()}
    pc = 'harness/hooks/privacy_scan.py" staged' in s['pc']
    pp = 'harness/hooks/privacy_scan.py" range "$base" "$lsha" || exit 1' in s['pp']
    ti = "    k['hooks_installed'] = hooks_installed(root)" in s['ti'] and 'st = m.installed(Path(root))' in s['ti']
    return pc and pp and ti, f'pre-commit {pc} pre-push {pp} tooling {ti}'


KATS = [('R1', r1), ('R2', r2), ('R3', r3), ('H1', h1), ('H2', h2), ('H3', h3)]


def kats(M, only=None, srcs=None):
    out = []
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, d = fn(M, srcs) if k == 'H3' else fn(M)
        except Exception as e:                                       # noqa: BLE001 — a crash is a failure
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((k, ok, d))
    return out


MUTANTS = [
    ('ret', "        newest.update(sorted(fs, key=lambda x: Path(x).name)[-keep_n:])\n",
     "        newest.update(sorted(fs, key=lambda x: Path(x).name)[:keep_n])\n", 'R1: the OLDEST N are kept', 'R1'),
    ('ret', "        elif n in cited:\n", "        elif False:\n", 'R1: a cited record is a candidate', 'R1'),
    ('ret', "        elif f in tracked:\n", "        elif False:\n", 'R1: a tracked record is deleted', 'R1'),
    ('ret', "        if not TS_RX.search(n) or f in newest:\n", "        if f in newest:\n", 'R1: a current-state file is a candidate', 'R1'),
    ('ret', "            if want[n] != rel:\n", "            if True:\n", 'R2: a record cites itself into retention', 'R2'),
    ('ret', "    for f in p['delete']:\n", "    for f in p['delete'] + p['cited']:\n", 'R3: apply deletes a cited record', 'R3'),
    ('ps', "    out += [('address', m.group(0)[:12] + '...') for m in pk.ADDR_RX.finditer(text)]\n", "",
     'H1: a wallet address passes', 'H1'),
    ('ps', "    out += [('home path', m.group(0)) for m in pk.HOME_RX.finditer(text)]\n", "", 'H1: a home path passes', 'H1'),
    ('ps', "        if rx.search(text):\n", "        if False:\n", 'H1: a private term passes', 'H1'),
    ('ps', "    out = [('ip', ip) for ip in pk.page_ip_leaks(text, allowed_ips)]\n", "    out = []\n", 'H1: an IP passes', 'H1'),
    ('ps', "            out[h] = p.is_file() and os.access(p, os.X_OK) and MARK in p.read_text(errors='replace')\n",
     "            out[h] = p.is_file()\n", 'H2: any hook file counts as installed', 'H2'),
    ('pp', 'harness/hooks/privacy_scan.py" range "$base" "$lsha" || exit 1',
     'harness/hooks/privacy_scan.py" range "$base" "$lsha" || true', 'H3: pre-push ignores a leak', 'H3'),
    ('ti', "    k['hooks_installed'] = hooks_installed(root)", "    k['hooks_installed'] = PENDING", 'H3: KPI not measured', 'H3'),
]


def main():
    M = {'ret': load('ret'), 'ps': load('ps')}
    res = kats(M)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a privacy-hooks / retention KATs: a KAT failed · mutants not run')
        return 1
    srcs = {k: p.read_text() for k, p in FILES.items()}
    caught = 0
    for f, a, b, why, owner in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        try:
            if f in ('ret', 'ps'):
                dead = not all(ok for _, ok, _ in kats({**M, f: load(f, srcs[f].replace(a, b))}, only={owner}))
            else:
                dead = not all(ok for _, ok, _ in kats(M, only={owner}, srcs={**srcs, f: srcs[f].replace(a, b)}))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    print(f'\nr36a privacy-hooks / retention KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main())
