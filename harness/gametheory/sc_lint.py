#!/usr/bin/env python3
"""sc_lint.py — R35 GT-B151 (R35-GT26): DVM-BASIC parser and interpreter footguns, linted on the lines the DVM itself
parses. Read-only: no RPC, no chain, no contract is run or changed.

The r33 contract lint (gt_pipeline.lint_contract) read the source text. Five footguns live below the text:
  F1 rem-truncation   a token that starts with REM or ; drops the rest of its line (dvm/dvm.go ParseSmartContract
                      skip_line, which tests every token, not only the first word): `LET REMAINDER = 1` runs as `LET`
  F2 empty-line       a numbered line holding only a comment (text/scanner SkipComments) or a REM is an EMPTY DVM line;
                      a jump to it never returns (DVM-S1, gametheory/research/r34/dvm-s1-disclosure.md) -> error when a
                      GOTO / THEN GOTO / ELSE GOTO targets it, warn otherwise
  F3 unary-not        ! on a Uint64 is bitwise NOT (dvm.go eval UnaryExpr: ^x): !EXISTS(k) is never 0, so
                      `IF !EXISTS(k) THEN GOTO` is always taken -> error on a Uint64 builtin or literal, warn otherwise
                      (on a String ! is the logical zero test)
  F4 substr-wrap      SUBSTR(s, start, length): start+length wraps for a huge length, the clamp is skipped and the slice
                      panics (dvm/dvm_functions.go substr) -> error for a literal start or length >= 2^32 or a literal sum
                      >= 2^64; warn for a length that subtracts (an underflow wraps to a huge length)
  F5 unary-minus      unary minus is not evaluated (no token.SUB case in eval UnaryExpr): the call panics -> error
Pinned in the DVM by dvm/r35_footgun_test.go (TestR35UnaryNotIsBitwise, TestR35SubstrWrapPanics,
TestR35UnaryMinusPanics, TestR35RemTokenTruncatesLine). The DVM's own parse comes from cmd/gt-sclint (dvm.
ParseSmartContract, the real tokens per line); dvm_lines() below is a pure emulation of the same scanner rules that the
KAT holds equal to it on every installed contract (harness/kat/test_gt_sclint_r35c.py).

  python3 -I harness/gametheory/sc_lint.py [FILE.bas ...]   default: every .bas under gametheory/contracts
         --go          also run cmd/gt-sclint and refuse any line where the emulation and the DVM parse differ
         --json        print the hits as JSON
  exit 0 no error-severity hit · 1 an error-severity hit (or a parse difference with --go) · 2 a file unreadable
"""
import json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CONTRACTS = ROOT / 'gametheory/contracts'
UINT_BUILTINS = {'EXISTS', 'STRLEN', 'BLOCK_HEIGHT', 'BLOCK_TIMESTAMP', 'BLOCK_TOPOHEIGHT', 'DEROVALUE', 'ASSETVALUE', 'RANDOM',
                 'ATOI', 'IS_ADDRESS_VALID', 'MIN', 'MAX', 'SEND_DERO_TO_ADDRESS', 'SEND_ASSET_TO_ADDRESS', 'MAPEXISTS',
                 'STORE', 'DELETE', 'MAPSTORE', 'MAPDELETE', 'SCID'}
KEYWORDS = {'RETURN', 'THEN', 'ELSE', 'IF', 'LET', 'PRINT', 'GOTO', 'DIM', 'AS'}
OPS = set('=<>!+-*/%&|^(,')
_TOK = re.compile(r'''
    (?P<ws>[ \t\r\f\v]+) | (?P<nl>\n)
  | (?P<lc>//[^\n]*) | (?P<bc>/\*.*?\*/)
  | (?P<str>"(?:[^"\\\n]|\\.)*") | (?P<raw>`[^`]*`) | (?P<chr>'(?:[^'\\\n]|\\.)*')
  | (?P<num>0[xX][0-9a-fA-F_]+|(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)
  | (?P<id>[^\W\d]\w*)
  | (?P<op>.)''', re.S | re.X)


def tokens(text):
    """[(line, token)] in the order text/scanner returns them with the DVM's mode (idents, numbers, strings, raw
    strings, chars; comments skipped; any other character one token). A token's line is the line it starts on. Pure."""
    out, line = [], 1
    for m in _TOK.finditer(text):
        k, v = m.lastgroup, m.group(0)
        if k not in ('ws', 'nl', 'lc', 'bc'):
            out.append((line, v))
        line += v.count('\n')
    return out


def dvm_lines(text):
    """{function: {line number: [tokens]}} as dvm.ParseSmartContract stores them (the line number dropped), plus the
    REM / ; truncations: (functions, cut) with cut = {(function, n): [the dropped tokens]}. Pure (an emulation; the
    KAT holds it equal to cmd/gt-sclint)."""
    raw = {}
    for ln, t in tokens(text):
        raw.setdefault(ln, []).append(t)
    funcs, cut, cur = {}, {}, None
    for ln in sorted(raw):
        toks = raw[ln]
        kept = []
        for i, t in enumerate(toks):
            if t.startswith(';') or t.startswith('REM'):
                if i > 0 and toks[0][:1].isdigit():
                    cut[(cur, toks[0])] = toks[i:]
                break
            kept.append(t)
        if not kept:
            continue
        if cur is None:
            if kept[0].lower() == 'function' and len(kept) > 1:
                cur = kept[1]
                funcs[cur] = {}
            continue
        if kept[0].lower() == 'end' and len(kept) > 1 and kept[1].lower() == 'function':
            cur = None
            continue
        if kept[0].isdigit():
            funcs[cur][int(kept[0])] = kept[1:]
    cut = {(f, int(n)): v for (f, n), v in cut.items() if f is not None}
    return funcs, cut


def jump_targets(line):
    """the line numbers a parsed line jumps to (cmd/derod/rpc/r34_estimate_guard.go jump_targets: GOTO n; IF .. THEN
    GOTO n [ELSE GOTO m]; case-insensitive; base-0 numbers; 0 is no target). Pure."""
    def num(s):
        try:
            n = int(s, 0)
        except ValueError:
            return []
        return [n] if 0 < n < 1 << 64 else []
    if not line:
        return []
    u = [t.upper() for t in line]
    if u[0] == 'GOTO':
        return num(line[1]) if len(line) == 2 else []
    if u[0] == 'IF':
        l = u[1:]
        if len(l) >= 4 and l[-3] == 'THEN' and l[-2] == 'GOTO':
            return num(line[-1])
        if len(l) >= 7 and l[-6] == 'THEN' and l[-5] == 'GOTO' and l[-3] == 'ELSE' and l[-2] == 'GOTO':
            return num(line[-4]) + num(line[-1])
    return []


def _lit(t):
    try:
        return int(t.replace('_', ''), 0)
    except ValueError:
        return None


def _args(line, i):
    """the argument token lists of the call whose '(' is line[i]. Pure."""
    depth, cur, out = 0, [], []
    for t in line[i:]:
        if t == '(':
            depth += 1
            if depth == 1:
                continue
        elif t == ')':
            depth -= 1
            if depth == 0:
                out.append(cur)
                return out
        if t == ',' and depth == 1:
            out.append(cur)
            cur = []
            continue
        cur.append(t)
    return out


def lint(text, name='contract'):
    """[{rule, severity, function, line, detail}] for one source, sorted. Pure."""
    funcs, cut = dvm_lines(text)
    hits = []

    def hit(rule, sev, f, n, detail):
        hits.append({'rule': rule, 'severity': sev, 'file': name, 'function': f, 'line': n, 'detail': detail})
    targets = {(f, t) for f, ls in funcs.items() for l in ls.values() for t in jump_targets(l)}
    for (f, n), dropped in sorted(cut.items()):
        hit('F1 rem-truncation', 'error', f, n, f'the token {dropped[0]!r} drops the rest of the line ({len(dropped)} tokens)')
    for f, ls in sorted(funcs.items()):
        for n, l in sorted(ls.items()):
            if not l:
                s1 = (f, n) in targets
                hit('F2 empty-line', 'error' if s1 else 'warn', f, n, 'a jump targets this empty line: it never returns (DVM-S1)'
                    if s1 else 'an empty DVM line (comment or REM only)')
                continue
            for i, t in enumerate(l):
                prev = l[i - 1] if i else None
                unary = prev is None or prev in OPS or prev.upper() in KEYWORDS
                if t == '!' and i + 1 < len(l) and unary:      # a '!' of '!=' follows an operand: not unary
                    nxt = l[i + 1]
                    hard = nxt.upper() in UINT_BUILTINS or _lit(nxt) is not None
                    hit('F3 unary-not', 'error' if hard else 'warn', f, n,
                        f'!{nxt} is bitwise NOT on a Uint64 (never 0)' if hard else f'!{nxt}: bitwise NOT if it is a Uint64')
                if t == '-' and unary:
                    hit('F5 unary-minus', 'error', f, n, 'unary minus is not evaluated by the DVM (the call panics)')
                if t.upper() == 'SUBSTR' and i + 1 < len(l) and l[i + 1] == '(':
                    a = _args(l, i + 1)
                    if len(a) != 3:
                        continue
                    st = _lit(a[1][0]) if len(a[1]) == 1 else None
                    ln = _lit(a[2][0]) if len(a[2]) == 1 else None
                    if (st is not None and st >= 1 << 32) or (ln is not None and ln >= 1 << 32) or \
                            (st is not None and ln is not None and st + ln >= 1 << 64):
                        hit('F4 substr-wrap', 'error', f, n, f'SUBSTR start {a[1]} length {a[2]}: start+length can wrap (panic)')
                    elif '-' in a[2]:
                        hit('F4 substr-wrap', 'warn', f, n, f'SUBSTR length {" ".join(a[2])} subtracts: an underflow wraps (panic)')
    return sorted(hits, key=lambda h: (h['function'] or '', h['line'], h['rule']))


def go_parse(paths, root=ROOT, timeout=900):
    """{path: report} from cmd/gt-sclint (dvm.ParseSmartContract). Raises RuntimeError when it does not run."""
    r = subprocess.run(['nice', '-n', '15', 'go', 'run', './cmd/gt-sclint'] + [str(p) for p in paths], cwd=root,
                       capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0 and not r.stdout.strip():
        raise RuntimeError(f'gt-sclint rc {r.returncode}: {r.stderr[-300:]}')
    return {d['file']: d for d in (json.loads(l) for l in r.stdout.splitlines() if l.strip())}


def parity(text, report):
    """[difference] between dvm_lines(text) and the DVM's own parse (a gt-sclint report). Pure."""
    if report.get('error'):
        return [f'the DVM refuses the source: {report["error"][:120]}']
    mine, _ = dvm_lines(text)
    theirs = {f: {int(n): v for n, v in d['lines'].items()} for f, d in report['functions'].items()}
    diff = []
    for f in sorted(set(mine) | set(theirs)):
        a, b = mine.get(f), theirs.get(f)
        if a is None or b is None:
            diff.append(f'function {f}: only in {"the DVM" if a is None else "the emulation"}')
            continue
        for n in sorted(set(a) | set(b)):
            if a.get(n) != b.get(n):
                diff.append(f'{f} line {n}: emulation {a.get(n)} vs DVM {b.get(n)}')
    return diff


def sources(root=ROOT):
    """every contract source under gametheory/contracts (the current generation and the r33 / r34 copies)."""
    return sorted((Path(root) / 'gametheory/contracts').rglob('*.bas'))


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    files = [Path(a) for a in argv if not a.startswith('--')] or sources()
    hits, diffs = [], []
    try:
        texts = {f: f.read_text() for f in files}
    except OSError as e:
        print(f'sc_lint: {e}')
        return 2
    rel = lambda f: str(f.resolve().relative_to(ROOT)) if f.resolve().is_relative_to(ROOT) else f.name   # noqa: E731
    for f, t in texts.items():
        hits += lint(t, rel(f))
    if '--go' in argv:
        rep = go_parse(list(texts))
        for f, t in texts.items():
            diffs += [f'{rel(f)}: {d}' for d in parity(t, rep.get(str(f), {'error': 'no report'}))]
    err = [h for h in hits if h['severity'] == 'error']
    if '--json' in argv:
        print(json.dumps({'files': len(texts), 'hits': hits, 'parity_differences': diffs}, indent=1))
    else:
        for h in hits:
            print(f"{h['severity']:<5} {h['rule']:<17} {h['file']}:{h['function']}:{h['line']}  {h['detail']}")
        for d in diffs:
            print(f'PARITY {d}')
        print(f'sc_lint: {len(texts)} files · {len(err)} error · {len(hits) - len(err)} warn'
              + (f' · parity differences {len(diffs)}' if '--go' in argv else ''))
    return 1 if err or diffs else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
