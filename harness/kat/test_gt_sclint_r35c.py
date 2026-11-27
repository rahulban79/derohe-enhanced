#!/usr/bin/env python3
"""test_gt_sclint_r35c.py — KAT: the DVM-BASIC footgun lint (R35 GT-B151, R35-GT26; harness/gametheory/sc_lint.py,
cmd/gt-sclint, the wiring in harness/gametheory/gt_pipeline.py lint_contract). Offline: fixtures and the installed
sources are read, never changed; the DVM's own parse comes from `go run ./cmd/gt-sclint` (parse only, nothing runs).

  C1 a planted contract: F1 REM truncation (a REM-prefixed name mid-line, a numbered REM line), F2 a comment-only
     numbered line that a THEN GOTO targets and one the THEN side of a THEN .. ELSE GOTO targets (error, DVM-S1), one nothing targets (warn), F3 !EXISTS
     (error) and !x (warn), F4 a 2^64-1 SUBSTR length (error) and a subtracting length (warn), F5 unary minus (error)
  C2 no false hits: != , binary minus, '0 - 1', a "REM" string, comments on unnumbered lines, a subtracting SUBSTR
     start, a jump to a non-empty line
  C3 every installed source under gametheory/contracts: 0 error hits, and the emulation equals the DVM parse of
     cmd/gt-sclint line for line (the planted fixture too)
  C4 gt_pipeline.lint_contract reports the error hits of the planted contract and none of a clean one
  C5 parity reports a line where the emulation and a DVM report differ
Planted defects: only an exact REM token truncates; comments kept as tokens; a DVM-S1 jump only a warning; ELSE GOTO
target of THEN .. ELSE missed; != taken for unary !; unary minus after ',' / '(' missed; the SUBSTR bound at 2^64; the subtracting
length unflagged; !EXISTS only a warning; the pipeline wiring dropped; parity blind; truncations unrecorded.
  python3 -I harness/kat/test_gt_sclint_r35c.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
F = {'sl': ROOT / 'harness/gametheory/sc_lint.py', 'gp': ROOT / 'harness/gametheory/gt_pipeline.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_sclint_'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))

PLANT = '''/* a planted contract: every footgun once */
Function Initialize() Uint64
10 IF EXISTS("owner") == 1 THEN GOTO 99
20 RETURN 0
99 RETURN 1
End Function

Function F(n Uint64, x Uint64) Uint64
10 LET REMAINDER = 1
20 // a comment-only numbered line
25 IF n == 1 THEN GOTO 20
30 IF !EXISTS("k") THEN GOTO 40
40 IF !x THEN GOTO 50
50 STORE("s", SUBSTR("abc", 0, 18446744073709551615))
60 STORE("t", SUBSTR("abc", 1, n - 4))
70 STORE("m", -1)
80 REM a remark on a numbered line
85 IF n == 2 THEN GOTO 90 ELSE GOTO 89
88 // nothing targets this one
89 RETURN 0
90 /* the THEN side's target of line 85 */
95 RETURN 0
End Function
'''
WANT = {('F1 rem-truncation', 'error', 10), ('F2 empty-line', 'error', 20), ('F3 unary-not', 'error', 30),
        ('F3 unary-not', 'warn', 40), ('F4 substr-wrap', 'error', 50), ('F4 substr-wrap', 'warn', 60),
        ('F5 unary-minus', 'error', 70), ('F1 rem-truncation', 'error', 80), ('F2 empty-line', 'warn', 80),
        ('F2 empty-line', 'warn', 88), ('F2 empty-line', 'error', 90)}
CLEAN = '''// a clean contract
Function Initialize() Uint64
// comment on an unnumbered line
10 IF EXISTS("owner") == 1 THEN GOTO 99
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 99
30 STORE("owner", SIGNER())
40 STORE("note", "REM is only text here")
50 IF LOAD("note") != "" THEN GOTO 60
60 STORE("d", 5 - 3)
70 STORE("e", SUBSTR("abcdef", 7 - 2, 1))
80 RETURN 0 - 0
99 RETURN 1
End Function
'''


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'ksl_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


PF = TMP / 'plant.bas'
PF.write_text(PLANT)


def kats(src, reports, srcs):
    out = []
    sl = load('sl', src['sl'])
    # the pipeline module imports sc_lint by name: the module under test stands in for it
    sys.modules['sc_lint'] = sl

    def c1():
        got = {(h['rule'], h['severity'], h['line']) for h in sl.lint(PLANT, 'plant')}
        return got == WANT, sorted(got ^ WANT)
    out.append(('C1',) + tuple(guard(c1)))

    def c2():
        h = sl.lint(CLEAN, 'clean')
        return h == [], h
    out.append(('C2',) + tuple(guard(c2)))

    def c3():
        err = [h for f in srcs for h in sl.lint(f.read_text(), f.name) if h['severity'] == 'error']
        diff = [f'{f.name}: {d}' for f in srcs + [PF] for d in sl.parity(f.read_text(), reports[str(f)])]
        return (not err and not diff and len(srcs) >= 19), (len(srcs), err[:3], diff[:3])
    out.append(('C3',) + tuple(guard(c3)))

    def c4():
        gp = load('gp', src['gp'])
        _, bad = gp.lint_contract(PLANT, ['F'])
        _, good = gp.lint_contract(CLEAN, [])
        fg = [i for i in bad if i.startswith('F')]
        return (len(fg) == 7 and not any(i.startswith('F') for i in good)), (fg, good)
    out.append(('C4',) + tuple(guard(c4)))

    def c5():
        rep = {'functions': {'F': {'lines': {'10': ['LET', 'REMAINDER', '=', '1']}}}}
        d = sl.parity('Function F() Uint64\n10 LET REMAINDER = 1\nEnd Function\n', rep)
        same = sl.parity('Function F() Uint64\n10 LET REMAINDER = 1\nEnd Function\n', {'functions': {'F': {'lines': {'10': ['LET']}}}})
        return (len(d) == 1 and same == []), (d, same)
    out.append(('C5',) + tuple(guard(c5)))
    return out


MUTANTS = [
    ('sl', "            if t.startswith(';') or t.startswith('REM'):", "            if t.startswith(';') or t == 'REM':",
     'only an exact REM token truncates'),
    ('sl', "        if k not in ('ws', 'nl', 'lc', 'bc'):", "        if k not in ('ws', 'nl'):", 'comments kept as tokens'),
    ('sl', "'error' if s1 else 'warn'", "'warn'", 'a DVM-S1 jump only a warning'),
    ('sl', "            return num(line[-4]) + num(line[-1])", "            return num(line[-1])", 'the THEN target of a THEN .. ELSE missed'),
    ('sl', "if t == '!' and i + 1 < len(l) and unary:", "if t == '!' and i + 1 < len(l):", '!= taken for unary !'),
    ('sl', "unary = prev is None or prev in OPS or prev.upper() in KEYWORDS", "unary = prev is None or prev.upper() in KEYWORDS",
     "unary minus after ',' / '(' missed"),
    ('sl', ">= 1 << 32) or (ln is not None and ln >= 1 << 32)", ">= 1 << 64) or (ln is not None and ln >= 1 << 64)",
     'the SUBSTR bound at 2^64'),
    ('sl', "                    elif '-' in a[2]:", "                    elif False:", 'the subtracting length unflagged'),
    ('sl', "hard = nxt.upper() in UINT_BUILTINS or _lit(nxt) is not None", "hard = False", '!EXISTS only a warning'),
    ('gp', "        if h['severity'] == 'error':\n            issues.append(f\"{h['rule']}",
     "        if False:\n            issues.append(f\"{h['rule']}", 'the pipeline wiring dropped'),
    ('sl', "            if a.get(n) != b.get(n):", "            if False:", 'parity blind'),
    ('sl', "                    cut[(cur, toks[0])] = toks[i:]", "                    pass", 'truncations unrecorded'),
]


def main():
    base = {k: p.read_text() for k, p in F.items()}
    sl0 = load('sl', base['sl'])
    srcs = sl0.sources(ROOT)
    try:
        reports = sl0.go_parse(srcs + [PF])        # the DVM's own parse, once (go run ./cmd/gt-sclint)
    except Exception as e:  # noqa: BLE001
        print(f'FAIL C0 cmd/gt-sclint does not run: {e}')
        return 1
    res = kats(base, reports, srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(dict(base, **{key: base[key].replace(a, b)}), reports, srcs)
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        bad = [(k, d) for k, ok, d in r if ok is not True]
        if bad and all(str(d).startswith('CRASH') for _, d in bad):
            print(f'  INVALID  {why}: crash {bad[0][1][:120]}')
            continue
        caught += bool(bad)
        print(f"  {'caught  ' if bad else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35c sc_lint KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
