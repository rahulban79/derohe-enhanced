#!/usr/bin/env python3
"""recover_census.py — every recover() in first-party Go code, mapped to a counter or to a written reason (R35 B364,
R35-P12 "recover() census gate shows 0 unmapped sites").

A recovered panic that nothing counts is invisible: globals.Cron's cron.Recover(Logger) logged to logr.Discard for
years (GL35-02), and AstroBWTv3's recovery returns a random hash that fails PoW with no exported count (GL35-01). This
census lists every `recover()` call outside vendor/ and *_test.go and requires each to be either

  counted   the recovery block itself increments a metric: `.Inc()`, `atomic.AddUint64(&...Panics...`,
            `GetOrCreateCounter(`, or hands the value to `rpc_internal_error(` (rpc_recovered_panics_total), or it is
            globals.Recover / globals.CronRecover (recovered_panics_total{level})
  mapped    named in harness/intel/recover_census.json "sites" with '<category>: <reason>' (a category of CATEGORIES,
            a reason of at least 20 characters saying where the recovery becomes visible or why it need not)

A site is keyed '<path>::<func>#<n>' (n = 1.. within the function, so a line move does not stale the map). A map
entry with no site is STALE. The block window is the code from recover() to the end of its block (brace depth; at
most WINDOW lines), so a counter written after the block does not count.

  python3 -I harness/intel/recover_census.py [--root DIR] [--map FILE] [--json]
Exit 0 = every site counted or mapped and no stale entry · 3 = unmapped or stale or a bad entry · 2 = bad input.
Offline and read-only: it reads source files only.
"""
import argparse, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
MAP = HERE / 'recover_census.json'
WINDOW = 12
SITE = re.compile(r'\brecover\(\)')
FUNC = re.compile(r'^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)')
COUNTED = (re.compile(r'\.Inc\(\)'), re.compile(r'atomic\.AddUint64\(&[A-Za-z_.]*[Pp]anic'),
           re.compile(r'GetOrCreateCounter\('), re.compile(r'\brpc_internal_error\('))
CATEGORIES = ('error-return', 'consensus-observed', 'offline-tool', 'logged-peer', 'logged-local', 'rethrown', 'probe')
SKIP_DIRS = ('vendor', '.git', 'node_modules')


def strip_comment(line):
    """the line without a // comment (a // inside a string literal is rare in these sites; a recover() there is not
    a call anyway)."""
    i = line.find('//')
    return line if i < 0 else line[:i]


def block_after(lines, i, col):
    """the code from the recover() call at lines[i][col:] to the end of its block: the `if r := recover(); ... {`
    body, or the rest of a one-line `defer func() { recover() }()` (stops when the brace depth closes, or goes below
    zero, at most WINDOW lines on)."""
    out, depth, opened = [], 0, False
    for k in range(i, min(len(lines), i + 1 + WINDOW)):
        text = strip_comment(lines[k])[col:] if k == i else strip_comment(lines[k])
        cut = None
        for j, ch in enumerate(text):
            if ch == '{':
                depth += 1
                opened = True
            elif ch == '}':
                depth -= 1
                if depth < 0 or (opened and depth == 0):
                    cut = j + 1
                    break
        out.append(text if cut is None else text[:cut])
        if cut is not None:
            break
    return '\n'.join(out)


def go_files(root):
    for p in sorted(root.rglob('*.go')):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or p.name.endswith('_test.go'):
            continue
        yield rel, p


def sites(root):
    """[{key, path, line, func, counted, window}] for every recover() call in first-party non-test Go."""
    out = []
    for rel, p in go_files(root):
        try:
            lines = p.read_text(errors='replace').splitlines()
        except OSError:
            continue
        func, seen = '<package>', {}
        for i, raw in enumerate(lines):
            m = FUNC.match(raw)
            if m:
                func = m.group(1)
            code = strip_comment(raw)
            for mt in SITE.finditer(code):
                seen[func] = seen.get(func, 0) + 1
                window = block_after(lines, i, mt.end())
                counted = any(c.search(window) for c in COUNTED) or \
                    (rel.as_posix() == 'globals/globals.go' and func in ('Recover', 'CronRecover'))
                out.append({'key': f'{rel.as_posix()}::{func}#{seen[func]}', 'path': rel.as_posix(), 'line': i + 1,
                            'func': func, 'counted': bool(counted)})
    return out


def check_reason(text):
    """'' when '<category>: <reason>' is well formed, else why not."""
    if not isinstance(text, str) or ': ' not in text:
        return "not '<category>: <reason>'"
    cat, reason = text.split(': ', 1)
    if cat not in CATEGORIES:
        return f'category {cat!r} not in {CATEGORIES}'
    if len(reason.strip()) < 20:
        return 'reason shorter than 20 characters'
    return ''


def census(root, mapping):
    rows, problems = sites(root), []
    keys = {r['key'] for r in rows}
    for r in rows:
        if r['counted']:
            r['status'] = 'counted'
        elif r['key'] in mapping:
            why = check_reason(mapping[r['key']])
            r['status'] = 'mapped' if not why else 'bad-entry'
            r['reason'] = mapping[r['key']]
            if why:
                problems.append(f"BAD {r['key']}: {why}")
        else:
            r['status'] = 'unmapped'
            problems.append(f"UNMAPPED {r['key']} ({r['path']}:{r['line']})")
    for k in sorted(set(mapping) - keys):
        problems.append(f'STALE {k}: no recover() site has this key')
    for k in sorted(set(mapping) & {r['key'] for r in rows if r['counted']}):
        problems.append(f'STALE {k}: the site is counted now; drop the entry')
    counts = {s: sum(1 for r in rows if r['status'] == s) for s in ('counted', 'mapped', 'unmapped', 'bad-entry')}
    return {'sites': rows, 'counts': counts, 'total': len(rows), 'problems': problems}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--root', default=str(ROOT))
    ap.add_argument('--map', default=str(MAP))
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    try:
        mapping = json.loads(Path(a.map).read_text()).get('sites', {})
    except (OSError, ValueError) as e:
        print(f'recover_census: cannot read {a.map}: {type(e).__name__}', file=sys.stderr)
        return 2
    if not isinstance(mapping, dict):
        print('recover_census: "sites" is not an object', file=sys.stderr)
        return 2
    res = census(Path(a.root), mapping)
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        for p in res['problems']:
            print(p)
        c = res['counts']
        print(f"recover_census: {res['total']} sites · counted {c['counted']} · mapped {c['mapped']} · "
              f"unmapped {c['unmapped']} · problems {len(res['problems'])}")
    return 0 if not res['problems'] else 3


if __name__ == '__main__':
    sys.exit(main())
