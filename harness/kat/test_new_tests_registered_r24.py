#!/usr/bin/env python3
"""Known-answer tests + mutation proofs: every test the CURRENT round names (func TestR<n>* / FuzzR<n>*, n = the round of
harness/round.json 'current') is registered in fix_build_verify.NEW_TESTS for its package, so the S3 test stage runs it
(r24 AI24-6, self-detected by harness/intel/area_intel.py: the 120 TestR24* of the R24 merge ran in no NEW_TESTS entry).

  NT1 the tree: unregistered(round_funcs(tree), NEW_TESTS) is empty (an exact name in the package's alternation), and
      no OPT-IN test is registered (a test whose first lines t.Skip unless an os.Getenv is set: S3 needs every
      registered name to PASS, so registering one FAILs S3 - pipeline run 3, R24_EVICT / R24_TXPOOL_LOAD).
  NT1 r29 (B168): and no NEW_TESTS name lacks its test function (ghosts: a renamed test runs nothing in S3).
  NT2 forged shapes: an unregistered name, a name registered only in another package, and a prefix-only match
      (TestR24Foo registered, TestR24FooBar not) are all named; a registered one is not; opt_in() reads an env-gated
      skip and not a plain one.

  python3 -I harness/kat/test_new_tests_registered_r24.py
Exit 0 all ok · 3 a KAT failed · 4 a mutation was not caught (or was INVALID: the mutant did not load).
"""
import importlib.util, json, re, shutil, subprocess, sys, tempfile
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
FBV = 'pipeline/fix_build_verify.py'
COPY = [FBV, 'gen_deroarch.py', 'prep_corpus.py', 'consensus_guard.py', 'miners/minelib.py', 'intel/miner_intel.py',
        'intel/go_mutate.py', 'run_gates.py', 'round.json', 'loop/KNOWN_TEST_FAILURES.json']
COPY_DIRS = ['kit']


def load_fbv(base):
    for m in ('gen_deroarch', 'prep_corpus', 'assetkit', 'textkit', 'connectorkit', 'diagramkit', 'minelib', 'roundtracks'):
        sys.modules.pop(m, None)
    spec = importlib.util.spec_from_file_location(f'fbv_{id(base)}_{len(sys.modules)}', base / FBV)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def round_prefix():
    reg = json.loads((HARNESS / 'round.json').read_text(encoding='utf-8'))
    n = re.fullmatch(r'r(\d+)[a-z]?', reg['current']).group(0)
    return 'R' + n[1:]


FIRST_ROUND = 24   # this KAT's round: from here on every round's tests stay registered


def round_prefixes():
    """r25 (rpcrobust): the current round AND every earlier round since FIRST_ROUND that is not 'planned'. NT1 used to
    check only the current round, so once R25 opened (current = r25) the three r24 mutations below edited entries NT1
    no longer read: MISSED 0/3 on a tree with R25 tests, and a dropped R24 registration went unseen."""
    reg = json.loads((HARNESS / 'round.json').read_text(encoding='utf-8'))
    out = []
    for r in reg.get('rounds', []):
        m = re.fullmatch(r'r(\d+)([a-z]?)', str(r.get('id', '')))
        if m and int(m.group(1)) >= FIRST_ROUND and r.get('status') != 'planned':
            out.append('R' + m.group(1) + m.group(2))
    cur = round_prefix()
    return out if cur in out else out + [cur]


OPT_IN_LINES = 4   # how many lines after `func TestX(` an env-gated skip may sit in


def opt_in(body_lines):
    """True when the test's first lines skip unless an environment variable is set (an opt-in harness). Pure."""
    head = '\n'.join(body_lines[:OPT_IN_LINES])
    return 'os.Getenv(' in head and 't.Skip' in head


# R35 (B382): a file behind a custom build tag (//go:build r35race) is not built by `go test` without -tags, so its
# tests are opt-in like the env-gated ones (S3 selecting one would select nothing: the flaky stage read it broken)
STD_TAGS = {'race', 'cgo', 'gc', 'gccgo', 'unix', 'ignore', 'darwin', 'linux', 'windows', 'freebsd', 'openbsd', 'netbsd',
            'js', 'wasm', 'wasip1', 'android', 'ios', 'plan9', 'solaris', 'illumos', 'aix', 'dragonfly', 'amd64', 'arm64',
            'arm', '386', 's390x', 'ppc64', 'ppc64le', 'mips', 'mipsle', 'mips64', 'mips64le', 'riscv64', 'loong64'}


def tag_gated(text):
    """True when the file's //go:build line needs a tag `go test` never sets by itself (a positive non-standard one).
    Pure."""
    for l in text.splitlines():
        if l.startswith('package '):
            return False
        if l.startswith('//go:build '):
            toks = re.findall(r'(!?)([A-Za-z_][\w.]*)', l[len('//go:build '):])
            return any(not neg and ((t not in STD_TAGS and not t.startswith('go1')) or t in ('js', 'wasm', 'wasip1')) for neg, t in toks)   # R36: non-host platform = gated (coherence_audit GO_NONHOST_TAGS)
    return False


def round_funcs(prefix, with_opt_in=False):
    """{pkg: [names]} of func Test<prefix>* / Fuzz<prefix>* in the working tree (tracked or not, vendor aside); with
    with_opt_in, also {pkg: [names]} of the opt-in ones (which are left out of the first map)"""
    out = subprocess.run(['git', 'grep', '-n', '--untracked', '-E', rf'^func (Test|Fuzz){prefix}[A-Za-z0-9_]*\(', '--',
                          '*.go', ':!vendor'], cwd=ROOT, capture_output=True, text=True, timeout=300).stdout
    d, oi = {}, {}
    for l in out.splitlines():
        f, ln, rest = l.split(':', 2)
        name = re.match(r'func (\w+)\(', rest).group(1)
        txt = (ROOT / f).read_text(errors='replace')
        lines = txt.splitlines()[int(ln):]
        (oi if opt_in(lines) or tag_gated(txt) else d).setdefault('./' + f.rsplit('/', 1)[0] + '/', []).append(name)
    return (d, oi) if with_opt_in else d


def registered_opt_in(oi, new_tests):
    return sorted(f'{pkg}{n}' for pkg, names in oi.items() for n in names
                  if n in set(str(new_tests.get(pkg, '')).split('|')))


def unregistered(funcs, new_tests):
    return sorted(f'{pkg}{n}' for pkg, names in funcs.items() for n in names
                  if n not in set(str(new_tests.get(pkg, '')).split('|')))


def all_funcs():
    """r29 (B168): {pkg: {every func Test*/Fuzz* name}} in the working tree (tracked or not, vendor aside)."""
    out = subprocess.run(['git', 'grep', '-h', '-n', '--untracked', '-E', r'^func (Test|Fuzz)[A-Za-z0-9_]*\(', '--', '*.go', ':!vendor'],
                         cwd=ROOT, capture_output=True, text=True, timeout=300).stdout
    g = subprocess.run(['git', 'grep', '-l', '--untracked', '-E', r'^func (Test|Fuzz)[A-Za-z0-9_]*\(', '--', '*.go', ':!vendor'],
                       cwd=ROOT, capture_output=True, text=True, timeout=300).stdout.split()
    d = {}
    for f in g:
        for m in re.finditer(r'^func ((?:Test|Fuzz)\w*)\(', (ROOT / f).read_text(errors='replace'), re.M):
            d.setdefault('./' + f.rsplit('/', 1)[0] + '/', set()).add(m.group(1))
    return d


def ghosts(funcs, new_tests):
    """r29 (B168): 'pkg/Name' for every NEW_TESTS alternative that selects no test function of its package. S3 runs
    `go test -run <alternation>` unanchored, so an alternative is a pattern (TestZeroSigner selects
    TestZeroSignerRevertIsRecognised); one that matches nothing is a renamed or removed test that S3 then silently
    never runs. Pure."""
    out = []
    for pkg, alt in new_tests.items():
        names = funcs.get(pkg, set())
        for n in str(alt).split('|'):
            try:
                rx = re.compile(n)
            except re.error:
                out.append(f'{pkg}{n}')
                continue
            if n and not any(rx.search(f) for f in names):
                out.append(f'{pkg}{n}')
    return sorted(out)


def nt1(base):
    F = load_fbv(base)
    funcs, oi = {}, {}
    for pre in round_prefixes():
        f1, o1 = round_funcs(pre, with_opt_in=True)
        for k, v in f1.items():
            funcs.setdefault(k, []).extend(v)
        for k, v in o1.items():
            oi.setdefault(k, []).extend(v)
    n = sum(len(v) for v in funcs.values())
    miss = unregistered(funcs, F.NEW_TESTS)
    reg_oi = registered_opt_in(oi, F.NEW_TESTS)
    gh = ghosts(all_funcs(), F.NEW_TESTS)                 # r29 (B168)
    return (n > 0 and not miss and not reg_oi and not gh), (f'{n} {"+".join(round_prefixes())} tests in {len(funcs)} packages, unregistered '
                                                 f'{len(miss)} {miss[:5]}; opt-in {sum(len(v) for v in oi.values())} '
                                                 f'{sorted(oi.items())}, registered opt-in {reg_oi}; registered with no test {gh[:5]}')


def nt2(base):
    funcs = {'./a/': ['TestR24One', 'TestR24OneBar'], './b/': ['TestR24Two', 'TestR24Three']}
    reg = {'./a/': 'TestR24One|TestX', './c/': 'TestR24Two', './b/': 'TestR24Three'}
    got = unregistered(funcs, reg)
    oi_env = opt_in(['\tif os.Getenv("R24_EVICT") != "1" {', '\t\tt.Skip("opt-in")', '\t}'])
    oi_plain = opt_in(['\tif testing.Short() {', '\t\tt.Skip("short")', '\t}'])
    oi_late = opt_in(['\tx := 1', '\ty := 2', '\tz := 3', '\tw := 4', '\tif os.Getenv("A") == "" { t.Skip() }'])
    roi = registered_opt_in({'./a/': ['TestR24Env']}, {'./a/': 'TestR24One|TestR24Env'})
    gh = ghosts({'./a/': {'TestR24One', 'TestXY'}, './b/': {'TestR24Three'}}, reg)   # r29 (B168): ./c/ defines nothing; TestX selects TestXY
    ok = (got == ['./a/TestR24OneBar', './b/TestR24Two'] and oi_env and not oi_plain and not oi_late and roi == ['./a/TestR24Env']
          and gh == ['./c/TestR24Two'])
    return ok, f'got {got} opt_in env/plain/late {oi_env}/{oi_plain}/{oi_late} registered_opt_in {roi} ghosts {gh}'


KATS = [('NT1', nt1), ('NT2', nt2)]
MUTATIONS = [
    ('NT1', FBV, "    './blockchain/': 'TestR35ProofBoundCoversCalcSupplyLimit|",
     "    './cmd/webwallet/': 'TestR36WebwalletTxHistoryArgs',\n    './blockchain/': 'TestR35ProofBoundCoversCalcSupplyLimit|",
     'R36: a js/wasm-only test registered (S3 selects a test the host go test never builds; R35 B382 tag rule, the race demo is untagged since R36)'),
    ('NT1', FBV, "        './p2p/': 'TestR24", "        './p2pX/': 'TestR24", 'the r24 p2p tests registered under a wrong package'),
    ('NT1', FBV, "'TestR24AggregateShortfallNotScored|", "'", 'one r24 test dropped from NEW_TESTS'),
    ('NT1', FBV, "        './glue/txcanon/': 'TestR24AdmitRunsTxpolicy',\n",
     "        './cmd/simulator/': 'TestR24EvictionSparesTemplateTxs|TestR24TxpoolLoad',\n"
     "        './glue/txcanon/': 'TestR24AdmitRunsTxpolicy',\n", 'the opt-in simulator harnesses registered (S3 FAIL)'),
    ('NT1', FBV, "'TestR25BlockHeaderByHashUnknownIsError|", "'", 'one r25 rpcrobust test dropped from NEW_TESTS'),
    ('NT1', FBV, "'TestR24AggregateShortfallNotScored|", "'TestR24AggregateShortfallNotScored|TestR24NeverWritten|",
     'r29 B168: a NEW_TESTS name with no test function is registered'),
]


def copy_tree():
    d = Path(tempfile.mkdtemp(prefix='r24nt-')) / 'harness'
    for rel in COPY:
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(HARNESS / rel, d / rel)
    for rel in COPY_DIRS:
        shutil.copytree(HARNESS / rel, d / rel, dirs_exist_ok=True, ignore=shutil.ignore_patterns('__pycache__', '.cache'))
    return d


def main():
    fails = 0
    base = copy_tree()
    for name, fn in KATS:
        try:
            ok, det = fn(base)
        except Exception as e:                                    # noqa: BLE001
            ok, det = False, f'{type(e).__name__}: {e}'
        fails += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:400]}")
    shutil.rmtree(base.parent, ignore_errors=True)
    missed, byname = 0, dict(KATS)
    for kat, rel, find, repl, why in MUTATIONS:
        d = copy_tree()
        p = d / rel
        text = p.read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??      {kat}: {why} — find text occurs {text.count(find)} times')
            missed += 1
            shutil.rmtree(d.parent, ignore_errors=True)
            continue
        p.write_text(text.replace(find, repl), encoding='utf-8')
        try:
            load_fbv(d)
        except Exception as e:                                      # noqa: BLE001
            print(f'  INVALID {kat}: {why} — mutant does not load ({type(e).__name__})')
            missed += 1
            shutil.rmtree(d.parent, ignore_errors=True)
            continue
        try:
            ok2 = byname[kat](d)[0]
        except Exception:                                          # noqa: BLE001 — a crash is a detection
            ok2 = False
        print(f"  {'proved ' if not ok2 else 'MISSED '} {kat}: {why}")
        missed += ok2
        shutil.rmtree(d.parent, ignore_errors=True)
    print(f'\nr24 new-tests-registered KATs: {len(KATS) - fails}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 3 if fails else (4 if missed else 0)


if __name__ == '__main__':
    sys.exit(main())
