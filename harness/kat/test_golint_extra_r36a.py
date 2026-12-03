#!/usr/bin/env python3
"""test_golint_extra_r36a.py — KAT: pipeline S2 runs shadow and staticcheck SA4006, offline and pinned (R36 rft §7 B354).

harness/kit/golint_extra.py runs the two installed analyzers (pins in its PINS) over the pipeline's VET_PKGS and fails
S2 on a finding its upstream baseline (harness/loop/GOLINT_BASELINE.json) does not hold.

  G1  a fixture module with the chain_sync.go:180/188 pattern (an inner `pop_count :=` shadows the outer one, which is
      read after the branch) and a dead store (SA4006): the REAL pinned binaries flag both, offline (GOPROXY=off)
  G2  the baseline is counted per (file, message), line numbers folded: the same finding on another line is not new;
      one more of a key, or a key in another file, is new
  G3  pins: a binary whose `go version -m` module version is not the pin is refused; a missing binary is refused
  G4  a line that is neither a finding nor a '#' header (a compile error) refuses the run: never read as clean
  G5  the tree: the committed baseline holds the chain_sync.go pop_count finding and the check over VET_PKGS passes
  G6  the pipeline wiring: S2 (s2_format) runs GOLINT_ARGV over VET_PKGS, FAILs (finish(6)) on rc != 0 or a refusal,
      and the stage-cache key includes it
Planted defects: one per check above (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_golint_extra_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import ast, importlib.util, subprocess, sys, tempfile, uuid
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/kit/golint_extra.py'
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_golint_'))

FIXTURE = '''package fx

// the chain_sync.go:180/188 pattern (R35-B19): the inner := declares a NEW pop_count, so the outer one stays 0
func Rewind(n int) int {
	pop_count := 0
	if n > 1 {
		pop_count := n - 1
		_ = pop_count
	}
	if pop_count > 0 {
		return 1
	}
	return 0
}

func get() int { return 7 }

// a dead store (SA4006): the first value of v is never read
func Dead() int {
	v := get()
	v = 3
	return v
}
'''


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kgl_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


_G1 = {}


def g1(m):
    d = TMP / 'fx'
    d.mkdir(exist_ok=True)
    (d / 'go.mod').write_text('module fx\n\ngo 1.17\n')
    (d / 'fx.go').write_text(FIXTURE)
    try:
        got = m.measure(['./...'], d)
    except m.Refused as e:
        return False, f'refused: {e}'
    sh = [k for k in got['shadow'] if 'pop_count' in k and 'shadows declaration' in k]
    sa = [k for k in got['sa4006'] if 'value of v is never used' in k]
    return bool(sh and sa), f'shadow {sh} sa4006 {sa}'


def g2(m):
    base = {'p/a.go: declaration of "err" shadows declaration at line N': 1}
    t1 = 'p/a.go:90:3: declaration of "err" shadows declaration at line 80\n'
    same = m.new_findings(m.parse(t1, 'shadows declaration')[0], base)
    more = m.new_findings(m.parse(t1 + 'p/a.go:99:3: declaration of "err" shadows declaration at line 81\n',
                                  'shadows declaration')[0], base)
    other = m.new_findings(m.parse('p/b.go:9:3: declaration of "err" shadows declaration at line 8\n',
                                   'shadows declaration')[0], base)
    ok = same == {} and more == {'p/a.go: declaration of "err" shadows declaration at line N': 1} and \
        other == {'p/b.go: declaration of "err" shadows declaration at line N': 1}
    vok, _ = m.verdict({'shadow': Counter(), 'sa4006': m.parse('x/y.go:1:2: this value of q is never used (SA4006)\n',
                                                               '(SA4006)')[0]}, {'shadow': {}, 'sa4006': {}})
    return ok and not vok, f'same {same} more {more} other {other} sa-new-fails {not vok}'


def g3(m):
    b = TMP / 'staticcheck'
    b.write_text('x')
    vm = lambda v: f'{b}: go1.26.6\n\tpath\thonnef.co/go/tools/cmd/staticcheck\n\tmod\thonnef.co/go/tools\t{v}\th1:x\n'
    good = m.check_pin('staticcheck', b, vm(m.PINS['staticcheck'][2]))
    wrong = m.check_pin('staticcheck', b, vm('v0.0.1'))
    missing = m.check_pin('staticcheck', TMP / 'nope', vm(m.PINS['staticcheck'][2]))
    return good is None and bool(wrong) and bool(missing), f'good {good} wrong {wrong} missing {missing}'


def g4(m):
    found, odd = m.parse('# fx\nfx.go:3:1: syntax error: unexpected }\n', '(SA4006)')
    found2, odd2 = m.parse('# fx\nvet: fx.go: no such file\n', 'shadows declaration')
    return bool(odd) and bool(odd2) and not found and not found2, f'odd {odd} {odd2} found {dict(found)} {dict(found2)}'


def g5(m):
    base = m.load_baseline(ROOT)
    pop = [k for k in base.get('shadow', {}) if k.startswith('p2p/chain_sync.go:') and '"pop_count"' in k]
    if not pop:
        return False, 'the baseline lacks the chain_sync.go pop_count finding'
    spec = importlib.util.spec_from_file_location(f'fbv_{uuid.uuid4().hex[:6]}', FBV)
    f = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(f)
    rc, s = m.check(f.VET_PKGS, ROOT)
    return rc == 0 and base.get('packages') == f.VET_PKGS, f'rc {rc} {str(s)[:200]} packages-match {base.get("packages") == f.VET_PKGS}'


def g6(_m, fbv_src=None):
    src = fbv_src if fbv_src is not None else FBV.read_text()
    tree = ast.parse(src)
    fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 's2_format'), None)
    if fn is None:
        return False, 'no s2_format'
    body = ast.get_source_segment(src, fn)
    runs = '[*GOLINT_ARGV, *VET_PKGS]' in body
    fails = "if rc != 0 or lint.get('refused'):\n        event('format', 'FAIL'" in body and 'finish(6)' in body.split('GOLINT_ARGV, *VET_PKGS]')[-1]
    keyed = "+ GOLINT_ARGV)" in body
    argv = "GOLINT_ARGV = [sys.executable, '-I', 'harness/kit/golint_extra.py', 'check']" in src
    return runs and fails and keyed and argv, f'runs {runs} fails {fails} keyed {keyed} argv {argv}'


KATS = [('G1', g1), ('G2', g2), ('G3', g3), ('G4', g4), ('G5', g5), ('G6', g6)]


def kats(m, only=None, fbv_src=None):
    out = []
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, d = fn(m, fbv_src) if k == 'G6' else fn(m)
        except Exception as e:                                       # noqa: BLE001 — a crash is a failure
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((k, ok, d))
    return out


# (file, anchor, replacement, why, the KATs that must catch it)
MUTANTS = [
    ('kit', "        argv, only = ['go', 'vet', f'-vettool={b}', *pkgs], 'shadows declaration'\n",
     "        argv, only = ['go', 'vet', *pkgs], 'shadows declaration'\n", 'G1: shadow analyzer not run (plain vet)', 'G1'),
    ('kit', "        argv, only = [str(b), '-checks', 'SA4006', *pkgs], '(SA4006)'\n",
     "        argv, only = [str(b), '-checks', 'SA9999', *pkgs], '(SA4006)'\n", 'G1: SA4006 not checked', 'G1'),
    ('kit', "    env['GOPROXY'] = 'off'\n", "    env['GOPROXY'] = 'off' if False else env.get('GOPROXY', '')\n",
     'G1: the analyzers may reach the network', 'G1x'),
    ('kit', "    return {k: n - int(base.get(k, 0)) for k, n in sorted(current.items()) if n > int(base.get(k, 0))}\n",
     "    return {k: n for k, n in sorted(current.items()) if k not in base}\n", 'G2: one more of a baselined key is not new', 'G2'),
    ('kit', "    return f'{file}: {LINE_RX.sub(\"at line N\", msg.strip())}'\n", "    return f'{msg.strip()}'\n",
     'G2: the key drops the file (a finding in another file hides behind the baseline)', 'G2'),
    ('kit', "    return not any(new.values()), new\n", "    return not new.get('shadow'), new\n", 'G2: a new SA4006 finding passes', 'G2'),
    ('kit', "    if got != want:\n", "    if got is None:\n", 'G3: an unpinned version is accepted', 'G3'),
    ('kit', "    if not Path(binpath).is_file():\n", "    if False:\n", 'G3: a missing binary is accepted', 'G3'),
    ('kit', "        if not m:\n            odd.append(s)\n            continue\n", "        if not m:\n            continue\n",
     'G4: a compile error reads as clean', 'G4'),
    ('kit', "            odd.append(s)                      # only one check runs: another file:line text is an error (compile)\n",
     "            pass\n", 'G4: a file:line compile error of the other shape reads as clean', 'G4'),
    ('fbv', "    if rc != 0 or lint.get('refused'):\n        event('format', 'FAIL', golint_rc=rc, golint=lint)\n        finish(6)\n",
     "    if lint.get('refused'):\n        event('format', 'FAIL', golint_rc=rc, golint=lint)\n        finish(6)\n",
     'G6: S2 passes with new findings (rc 6)', 'G6'),
    ('fbv', "    rc, lint_out, lint_err = sh([*GOLINT_ARGV, *VET_PKGS], timeout=900)\n",
     "    rc, lint_out, lint_err = 0, '{}', ''\n", 'G6: S2 never runs the analyzers', 'G6'),
]


def main():
    m = load()
    res = kats(m)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a golint KATs: a KAT failed · mutants not run')
        return 1
    srcs = {'kit': SRC.read_text(), 'fbv': FBV.read_text()}
    caught = 0
    for f, a, b, why, owner in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        try:
            if owner == 'G1x':
                # GOPROXY: run the fixture under a proxy that cannot resolve; offline_env must still say 'off'
                mm = load(srcs['kit'].replace(a, b))
                dead = mm.offline_env(TMP, {'GOPROXY': 'https://proxy.invalid'})['GOPROXY'] != 'off'
            elif f == 'kit':
                dead = not all(ok for _, ok, _ in kats(load(srcs['kit'].replace(a, b)), only={owner}))
            else:
                dead = not all(ok for _, ok, _ in kats(m, only={owner}, fbv_src=srcs['fbv'].replace(a, b)))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = caught == len(MUTANTS)
    print(f'\nr36a golint KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
