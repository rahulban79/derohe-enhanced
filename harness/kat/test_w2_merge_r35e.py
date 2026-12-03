#!/usr/bin/env python3
"""test_w2_merge_r35e.py — R35 wave-2 merge residuals (2026-11-25): the faults the full KAT run found after the 15
wave-2 branches were merged, each pinned with a planted defect.

  M1 harness/forensics/invariant.check: a Q-CS2 quote that only moved to another line of the SAME file still re-reads
     (walletapi/daemon_communication.go:573 -> :594 after B302); a vanished quote, or one now in another file, is a
     change (G31 keeps failing on those; read_anchors writes a vanished quote as 'absent: ...', so the file test
     alone refuses it)
  M2 dvm/r35_resource_fuzz_test.go: the in-tree seed corpus holds no hazard-class source (no HEX call, no jump to an
     empty line): those seeds live in the private DERO_R35_DVMFUZZ_SEEDS file (no exploit content for the DVM
     consensus-class items), and the test still pins the private seeds' outcomes when the file is given. The planted
     defects below are inert marker strings, not contracts.
  M3 playbooks/gt_pool_cycle.py: the budget_debit event passes no keyword that gt_cycle.Cycle.ev already binds
     positionally ('kind' made every deposit of a real cycle raise TypeError; the round-budget KAT's fake ev hid it)

  M4 a _test.go file behind a custom build tag (//go:build r35race, the B382 race demonstration) is opt-in in BOTH
     harness/intel/coherence_audit.go_tag_gated and the NT1 KAT's tag_gated; //go:build !race, !r35race or darwin && arm64 are not;
     R36: a //go:build that needs js, wasm or wasip1 (a non-host platform: cmd/webwallet, run only by
     harness/kat/test_webwallet_wasm_r36.py) is gated in both, a negated one (!js) is not
  M5 fix_build_verify S3a (flaky): tag_gated_tests names the new tests of such a file and s3a_flaky leaves them out
     (pipeline runs 1 and 3 of 2026-11-25 stopped on 'broken' TestR35HouseKeepingHeightRace: -run selected nothing)
  M6 fix_build_verify S3 (test): norace_from_tags moves a registered test of a //go:build !race file to the no-race
     run (pipeline run 5: TestR35PaymentProofRPCOnASimulatorChain ran under -race, where it does not exist)

  python3 -I harness/kat/test_w2_merge_r35e.py     # exit 0 · 3 a KAT failed · 4 a planted defect survived
"""
import ast, importlib.util, json, re, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
INV = ROOT / 'harness/forensics/invariant.py'
FUZZ = ROOT / 'dvm/r35_resource_fuzz_test.go'
POOL = ROOT / 'playbooks/gt_pool_cycle.py'
CYCLE = ROOT / 'playbooks/gt_cycle.py'
CA = ROOT / 'harness/intel/coherence_audit.py'
NT = ROOT / 'harness/kat/test_new_tests_registered_r24.py'
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
SRC = {'inv': INV, 'fuzz': FUZZ, 'pool': POOL, 'ca': CA, 'nt': NT, 'fbv': FBV}
HAZARD_HEX = 'HEX' + '('                                 # the marker the corpus scan looks for
S1_RX = re.compile(r'GOTO (\d+)\\n\1(\\n| //)')            # a jump whose target line is empty (escaped Go source)


def load_inv(src):
    spec = importlib.util.spec_from_file_location(f'inv35e_{uuid.uuid4().hex[:6]}', INV)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(INV)
    exec(compile(src, str(INV), 'exec'), m.__dict__)
    return m


def m1(srcs):
    m = load_inv(srcs['inv'])
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'invariant.json'
        p.write_text(json.dumps({'Q-CS2': {'anchors': [{'id': 'x', 'anchor': 'f.go:1'}]}}))
        out = {}
        for k, now in (('moved', 'f.go:9'), ('absent', 'absent: quote not found in f.go'), ('other', 'g.go:1')):
            m.read_anchors = lambda root, now=now: [{'id': 'x', 'anchor': now, 'ok': not now.startswith('absent')}]
            out[k] = m.check(p)
    return out['moved'] == [] and len(out['absent']) == 1 and len(out['other']) == 1, out


def seeds_block(src):
    i = src.find('var r35Seeds = []string{')
    return src[i:src.index('\n}\n', i)] if i >= 0 else ''


def m2(srcs):
    lits = re.findall(r'^\t"(.*)",', seeds_block(srcs['fuzz']), re.M)
    hazard = [s[:30] for s in lits if HAZARD_HEX in s or S1_RX.search(s)]
    wired = 'DERO_R35_DVMFUZZ_SEEDS' in srcs['fuzz'] and 'append(pwant, "terminated", "terminated")' in srcs['fuzz']
    return bool(lits) and not hazard and wired, {'seeds': len(lits), 'hazard': hazard[:2], 'private_wired': wired}


def ev_positional():
    for n in ast.walk(ast.parse(CYCLE.read_text())):
        if isinstance(n, ast.ClassDef) and n.name == 'Cycle':
            for f in n.body:
                if isinstance(f, ast.FunctionDef) and f.name == 'ev':
                    return [a.arg for a in f.args.args[1:]]
    return None


def m3(srcs):
    pos = ev_positional()
    bad = []
    for n in ast.walk(ast.parse(srcs['pool'])):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'ev' and n.args
                and isinstance(n.args[0], ast.Constant)):
            clash = [k.arg for k in n.keywords if k.arg in (pos or [])]
            if clash:
                bad.append((n.args[0].value, n.lineno, clash))
    return pos == ['kind'] and not bad, {'ev_positional': pos, 'clashes': bad}


def load_src(path, src, name):
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src, str(path), 'exec'), m.__dict__)
    return m


def m4(srcs):
    ca, nt = load_src(CA, srcs['ca'], 'ca35e'), load_src(NT, srcs['nt'], 'nt35e')
    cases = {'//go:build r35race\n\npackage x\n': True, '//go:build !race\n\npackage x\n': False, '//go:build !r35race\n\npackage x\n': False,
             '//go:build darwin && arm64 && cgo\n\npackage x\n': False, 'package x\n//go:build r35race\n': False,
             '// c\n//go:build js && wasm\n\npackage x\n': True, '//go:build wasip1\n\npackage x\n': True,   # R36: non-host = gated
             '//go:build !js && !wasm\n\npackage x\n': False}
    got = {k: (ca.go_tag_gated(k), nt.tag_gated(k)) for k in cases}
    names = ca.go_opt_in_names('//go:build r35race\n\npackage x\n\nfunc TestR35Demo(t *testing.T) {\n\tx()\n}\n')
    ok = all(g == (w, w) for g, w in zip(got.values(), cases.values())) and names == ['TestR35Demo']
    return ok, {'mismatch': [k[:24] for k in cases if got[k] != (cases[k], cases[k])], 'opt_in': names}


def m5(srcs):
    f = load_src(FBV, srcs['fbv'], 'fbv35e')
    with tempfile.TemporaryDirectory() as d:
        f.ROOT, f.HARNESS = Path(d), ROOT / 'harness'
        (Path(d) / 'p').mkdir()
        (Path(d) / 'p/a_test.go').write_text('//go:build r35race\n\npackage p\n\nfunc TestR35Demo(t *testing.T) {}\n')
        (Path(d) / 'p/b_test.go').write_text('package p\n\nfunc TestR35Plain(t *testing.T) {}\n')
        g = f.tag_gated_tests({'./p/': ['TestR35Demo', 'TestR35Plain']})
    body = srcs['fbv'][srcs['fbv'].index('def s3a_flaky():'):]
    body = body[:body.index('\ndef ', 10)]
    wired = 'gated = tag_gated_tests(tests)' in body and "names = [n for n in names if n not in gated.get(pkg, [])]" in body
    return g == {'./p/': ['TestR35Demo']} and wired, {'gated': g, 'wired': wired}


def m6(srcs):
    f = load_src(FBV, srcs['fbv'], 'fbv35f')
    f.event = lambda *a, **k: None
    with tempfile.TemporaryDirectory() as d:
        f.ROOT = Path(d)
        (Path(d) / 'p').mkdir()
        (Path(d) / 'p/a_test.go').write_text('//go:build !race\n\npackage p\n\nfunc TestR35NoRace(t *testing.T) {}\n')
        (Path(d) / 'p/b_test.go').write_text('package p\n\nfunc TestR35Race(t *testing.T) {}\n')
        f.NEW_TESTS, f.NORACE_NEW_TESTS = {'./p/': 'TestR35NoRace|TestR35Race'}, {}
        got = f.norace_from_tags()
        again = f.norace_from_tags()
    body = srcs['fbv'][srcs['fbv'].index('def s3_test():'):]
    wired = 'norace_from_tags()' in body[:body.index('\ndef ', 10)]
    return got == {'./p/': ['TestR35NoRace']} and again == {} and wired, {'got': got, 'again': again, 'wired': wired}


KATS = [('M1', m1), ('M2', m2), ('M3', m3), ('M4', m4), ('M5', m5), ('M6', m6)]
TRIVIAL = '\t"Function Initialize() Uint64\\n10 RETURN 0\\nEnd Function\\n",'
MUTANTS = [
    ('inv', "            if a['anchor'] != b['anchor'] and not moved_only(a, b)]", "            if a['anchor'] != b['anchor']]",
     'M1: a pure line move fails G31 again'),
    ('inv', "        return b.get('ok') is True and fa == fb and la.isdigit() and lb.isdigit()",
     "        return b.get('ok') is True and la.isdigit() and lb.isdigit()", 'M1: a quote in another file passes'),
    ('fuzz', TRIVIAL, '\t"marker GOTO 7\\n7\\n",\n' + TRIVIAL, 'M2: an empty-line jump seed back in the corpus (inert marker)'),
    ('fuzz', TRIVIAL, '\t"marker ' + HAZARD_HEX + 'x",\n' + TRIVIAL, 'M2: a HEX seed back in the corpus (inert marker)'),
    ('fuzz', 'append(pwant, "terminated", "terminated")', '[]string{"terminated", "terminated"}',
     'M2: the private seeds are no longer pinned'),
    ('ca', "            return any(not neg and ((t not in GO_STD_TAGS and not t.startswith('go1')) or t in GO_NONHOST_TAGS)",
     "            return any(((t not in GO_STD_TAGS and not t.startswith('go1')) or t in GO_NONHOST_TAGS)",
     'M4: a negated tag (!race) gates the file'),
    ('ca', " or t in GO_NONHOST_TAGS)\n", ")\n", 'M4 (R36): coherence_audit runs a js/wasm test on the host (non-host not gated)'),
    ('ca', "        if gated:\n            out.append(m.group(1))\n            continue\n", "",
     'M4: coherence_audit ignores the build tag (the demo is an unregistered KAT)'),
    ('nt', "            return any(not neg and ((t not in STD_TAGS and not t.startswith('go1')) or t in ('js', 'wasm', 'wasip1')) for neg, t in toks)",
     "            return False", 'M4: NT1 ignores the build tag (the demo must be registered)'),
    ('nt', " or t in ('js', 'wasm', 'wasip1')) for neg, t in toks)", ") for neg, t in toks)",
     'M4 (R36): NT1 asks a js/wasm test to be registered for the host run (non-host not gated)'),
    ('fbv', "            if ca.go_tag_gated(t):", "            if False:", 'M5: the flaky stage runs a build-tagged demonstration'),
    ('fbv', "        names = [n for n in names if n not in gated.get(pkg, [])]\n", "", 'M5: the gated names are found but still run'),
    ('fbv', "    res = {}\n    norace_from_tags()\n", "    res = {}\n", 'M6: S3 no longer derives the no-race tests'),
    ('fbv', "        new = [n for n in norace if n not in NORACE_NEW_TESTS.get(pkg, [])]", "        new = []", 'M6: a !race test stays in the -race run'),
    ('pool', "self.ev('budget_debit', budget_kind=kind,", "self.ev('budget_debit', kind=kind,", 'M3: the kind keyword clash is back'),
]


def run(srcs):
    out = []
    for n, f in KATS:
        try:
            ok, d = f(srcs)
        except Exception as e:                                    # noqa: BLE001 — a raising KAT fails
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((n, bool(ok), d))
    return out


def main():
    base = {k: p.read_text() for k, p in SRC.items()}
    res = run(base)
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {str(d)[:240]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({base[key].count(a)}): {why}')
            continue
        dead = not all(ok for _, ok, _ in run(dict(base, **{key: base[key].replace(a, b)})))
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res)
    print(f'r35e wave-2 merge KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good and caught == len(MUTANTS) else (3 if not good else 4)


if __name__ == '__main__':
    sys.exit(main())
