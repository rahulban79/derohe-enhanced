#!/usr/bin/env python3
"""test_storeguard_r35c.py — KAT: one shared store guard for the graviton-opening tools, emission-audit exit codes,
and multiset flag parity (R35 B377, findings cr-tools-mirror FX-01, FX-05, FX-06, FX-10 guard part).

Before R35 the five tools that open a graviton store O_RDWR had name-based guards that knew only 'dero-data'
(tools/forensics extract, classstats, keydiff, a2) or none (tools/emission-audit), so node 2's live store
(derohe-persist/node2/data) was unprotected; emission-audit range mode always exited 0 and archive mode exited 0 on
errors, an inconsistent emission or zero audited blocks; launchd-derod -preflight collapsed repeated flags.

  G1 the Go tests pass: tools/internal/storeguard (a forged node-2 path, a forged ps list with a running derod's
     --data-dir, a relative --data-dir and an unreadable ps fail closed, DERO_LIVE_STORES via a symlink, the env
     confirmation), tools/emission-audit (archiveExit / rangeExit rules, -state refused on node 1 and node 2, -json
     write errors), tools/forensics (openCopy refuses node 1 / node 2 even when the env names it), tools/launchd-derod
     (repeated --add-exclusive-node drop / add / reorder)
  G2 every Go file that opens a store routes through storeguard (static: extract, classstats, keydiff, a2, emission-audit)
Planted defects (go test -overlay: the work tree is never written): node 2 dropped from the live roots; running
derods' --data-dir ignored; a relative --data-dir accepted; case-sensitive comparison; emission-audit's -state guard
off; zero audited back to exit 0; audit errors back to exit 0; range verdicts ignored; extract's and a2's confirmation
guard off, or extract's init hook ignoring it; flag_set back to last-wins. G2 also requires the newest sealed forensics
dataset to verify (extract.go and a2/guard.go are pinned, so their guard is an init hook in a separate file).
  python3 -I harness/kat/test_storeguard_r35c.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import json, os, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_storeguard35c_'))
PKGS = {
    './tools/internal/storeguard/': 'TestR35Storeguard',
    './tools/emission-audit/': 'TestR35|TestR28ArchiveMainPrintsPayeeLineEndToEnd',
    './tools/forensics/': 'TestR35ExtractOpenCopyGuard|TestR35ExtractInitRefusesLiveConfirmation',
    './tools/forensics/a2/': 'TestR35A2ConfirmationGuard|TestR35A2InitRefusesLiveConfirmation|TestR26A2DatadirGuard',
    './tools/launchd-derod/': 'TestR35FlagParityRepeatedFlags|TestR25PreflightRunningDerodSameStore',
}
SG = 'tools/internal/storeguard/storeguard.go'
EA, EM = 'tools/emission-audit/main.go', 'tools/emission-audit/modes.go'
MUTANTS = [
    (SG, 'roots := []string{filepath.Join(home, "dero-data"), filepath.Join(home, "derohe-persist", "node2", "data")}',
     'roots := []string{filepath.Join(home, "dero-data")}', './tools/internal/storeguard/', 'node 2 dropped from the live roots'),
    (SG, '\t\troots = append(roots, d)\n\t}\n\treturn roots, nil', '\t\t_ = d\n\t}\n\treturn roots, nil',
     './tools/internal/storeguard/', "running derods' --data-dir ignored"),
    (SG, '\t\tif !ok || !filepath.IsAbs(d) {', '\t\tif !ok && false {', './tools/internal/storeguard/', 'a relative --data-dir accepted'),
    (SG, 'path, root = strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(root))',
     'path, root = filepath.Clean(path), filepath.Clean(root)', './tools/internal/storeguard/', 'case-sensitive comparison'),
    (EA, '\tif err := storeguard.Refuse(dir); err != nil {', '\tif err := storeguard.Refuse(dir); err != nil && false {',
     './tools/emission-audit/', "emission-audit's -state guard off"),
    (EM, '\tif sum.Audited == 0 {', '\tif false {', './tools/emission-audit/', 'zero audited back to exit 0'),
    (EM, '\tif sum.Errors > 0 {', '\tif false && sum.Errors > 0 {', './tools/emission-audit/', 'audit errors back to exit 0'),
    (EM, '[emission.VerdictSCUnexplained]; n > 0 {', '[emission.VerdictSCUnexplained]; n > 1000 {', './tools/emission-audit/',
     'range verdicts ignored'),
    ('tools/forensics/r35_storeguard.go', 'func confirmGuard() error { return storeguard.GuardConfirmation("FORENSICS_STORE_COPY_OK") }',
     'func confirmGuard() error { _ = storeguard.GuardConfirmation; return nil }', './tools/forensics/', "extract's confirmation guard off"),
    ('tools/forensics/r35_storeguard.go', '\tif err := confirmGuard(); err != nil {\n', '\tif err := confirmGuard(); err != nil && false {\n',
     './tools/forensics/', "extract's init hook ignores the guard"),
    ('tools/forensics/a2/r35_storeguard.go', 'func confirmGuard() error { return storeguard.GuardConfirmation("FORENSICS_A2_DATADIR_OK") }',
     'func confirmGuard() error { _ = storeguard.GuardConfirmation; return nil }', './tools/forensics/a2/', "a2's confirmation guard off"),
    ('tools/launchd-derod/preflight.go', '\t\t\tm[n] = append(m[n], v)', '\t\t\tm[n] = []string{v}', './tools/launchd-derod/',
     'flag_set back to last-wins'),
]
# extract.go and a2/guard.go are pinned by the sealed forensics datasets: their guard is the init hook next to them
GUARDED = {'tools/forensics/r35_storeguard.go': 'storeguard.GuardConfirmation("FORENSICS_STORE_COPY_OK")',
           'tools/forensics/classstats/main.go': 'storeguard.CheckCopy', 'tools/forensics/keydiff/main.go': 'storeguard.CheckCopy',
           'tools/forensics/a2/r35_storeguard.go': 'storeguard.GuardConfirmation("FORENSICS_A2_DATADIR_OK")',
           'tools/emission-audit/main.go': 'storeguard.Refuse'}
PINNED_UNCHANGED = ('tools/forensics/extract.go', 'tools/forensics/a2/guard.go')


def go_test(pkg, run, overlay=None):
    argv = ['nice', '-n', '15', 'go', 'test', pkg, '-run', run, '-count=1']
    if overlay:
        argv.insert(argv.index('test') + 1, '-overlay=' + overlay)
    try:
        r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, errors='replace', timeout=600)
    except subprocess.TimeoutExpired:
        return 'timeout', ''
    out = r.stdout + r.stderr
    if r.returncode == 0:
        return 'pass', out
    if '[build failed]' in out or '[setup failed]' in out:
        return 'build', out
    if '--- FAIL' not in out:          # a usage error or a crash outside the tests is not a caught mutant
        return 'error', out
    return 'fail', out


def g1():
    res = {p: go_test(p, run)[0] for p, run in PKGS.items()}
    return all(v == 'pass' for v in res.values()), res


def g2():
    bad = [f for f, call in GUARDED.items() if call not in (ROOT / f).read_text()]
    # no store-opening tool may still compare the copy env by itself (the pre-R35 guard)
    bad += [f for f in ('tools/forensics/classstats/main.go', 'tools/forensics/keydiff/main.go')
            if 'os.Getenv("FORENSICS_STORE_COPY_OK") != abs' in (ROOT / f).read_text()]
    # the newest sealed dataset still verifies: its pinned tools are byte-identical (verify_dataset L3)
    sys.path.insert(0, str(ROOT / 'harness/forensics'))
    import manifest_check
    newest = sorted(p.parent for p in (ROOT / 'forensics').glob('*/manifest.json'))[-1:]
    for d in newest:
        bad += [f'{d.name}: {x}' for x in manifest_check.check(d, ROOT) if 'pinned tool' in x and any(u in x for u in PINNED_UNCHANGED)]
    return not bad, bad


def main():
    res = [('G1', *g1()), ('G2', *g2())]
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
    caught = 0
    for i, (f, a, b, pkg, why) in enumerate(MUTANTS):
        src = (ROOT / f).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
            continue
        mf = TMP / f'm{i}_{Path(f).name}'
        mf.write_text(src.replace(a, b))
        ov = TMP / f'overlay{i}.json'
        ov.write_text(json.dumps({'Replace': {str(ROOT / f): str(mf)}}))
        v, out = go_test(pkg, PKGS[pkg], str(ov))
        dead = v == 'fail'
        caught += dead
        tag = 'caught  ' if dead else ('INVALID ' if v == 'build' else 'SURVIVED')
        print(f'  {tag} {why}' + ('' if dead else f' ({v}: {out.strip()[-160:]})'))
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35c store guard KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
