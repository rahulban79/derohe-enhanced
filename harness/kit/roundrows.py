#!/usr/bin/env python3
"""roundrows.py — r34 (the user: "everything for R34 ... is being implemented and nothing is left open or partial"):
a MEASURED round owns no open backlog row.

Rule (child rft §7, decision log §0.4): when harness/round.json marks the current round `measured`, every row of the
child rft §7 table must be in a closed class, or be carried by a decision:
  closed class   the status cell's leading word is DONE, CLOSED, STANDING or NO-GO (FIXED counts as DONE: the GT-A audit
                 findings are fixed with regression tests), unless the parenthesis right after it says only a part is
                 closed ('DONE (Python part) + ...' is judged open: r34 verifier, the user's "nothing ... partial")
  carried        otherwise the row may stay open only when ONE §0.4 decision row (D-GT-n) names the row id (the exact
                 token: GT-B8 is not GT-B80) AND a round later than the measured one (R35, R35+, ...) the row moves to
Anything else (OPEN, PARTLY, IMPLEMENTED with a mainnet step left, DECIDED without a carry) is a violation: the round
cannot be measured while it owns it. Before the round is measured the rule is not applied (a round in progress may own
open rows); --as-measured judges the tree as if it were, so the coordinator sees what still blocks.

Read-only parse of artifacts/dero-game-theory-rft.md and harness/round.json; never edits either.

  python3 -I harness/kit/roundrows.py [--as-measured] [--rft FILE] [--registry FILE] [--json]
exit 0 the rule holds (or the round is not measured) · 4 a measured round owns an open row · 2 unreadable
Wired: harness/pipeline/fix_build_verify.py BEGIN (registry check: a measured current round with a violation FAILs the
run, stage 'round'), and harness/kat/test_round_rows_r34.py (S7, planted defects).
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RFT = 'artifacts/dero-game-theory-rft.md'
REGISTRY = 'harness/round.json'
CLOSED = ('DONE', 'CLOSED', 'STANDING', 'NO-GO', 'FIXED')
ROUND_RX = re.compile(r'\bR(\d+)([a-z]?)(\+?)(?![\w])')
# r34 verifier: a closed lead whose own qualifier says only a part is closed ('DONE (Python part) + DECIDED') is not closed
PART_RX = re.compile(r'^\s*\**[A-Z][A-Z-]*\**\s*\(([^)]*)\)')
PART_WORD = re.compile(r'\bpart(?:ly|ial|ially)?\b', re.I)


def section(text, head):
    """the lines of the markdown section whose heading starts with `head` (to the next heading of the same level). Pure."""
    lines = text.splitlines()
    lvl = len(head) - len(head.lstrip('#'))
    i = next((k for k, l in enumerate(lines) if l.startswith(head)), None)
    if i is None:
        return []
    out = []
    for l in lines[i + 1:]:
        m = re.match(r'^(#+)\s', l)
        if m and len(m.group(1)) <= lvl:
            break
        out.append(l)
    return out


def cells(line):
    """the cells of one markdown table row. Pure."""
    return [c.strip() for c in line.strip().strip('|').split(' | ')]


def rows(text):
    """[(id, status cell)] of the §7 backlog table. Pure."""
    out = []
    for l in section(text, '## 7.'):
        if re.match(r'^\|\s*GT-[AB]\d+\s*\|', l):
            c = cells(l)
            if len(c) >= 3:
                out.append((c[0], c[2]))
    return out


def decisions(text):
    """[(D-GT-n, whole row text)] of the §0.4 decision log. Pure."""
    return [(cells(l)[0], l) for l in section(text, '### 0.4') if re.match(r'^\|\s*D-GT-\d+\s*\|', l)]


def lead(status):
    """the status class: the leading upper-case word of the cell ('DONE in the DVM' -> DONE). Pure."""
    m = re.match(r'\s*\**([A-Z][A-Z-]*)', status or '')
    return m.group(1) if m else ''


def partial(status):
    """True when the parenthesis right after the leading word says only a part is meant ('DONE (Python part)'). Pure."""
    m = PART_RX.match(status or '')
    return bool(m and PART_WORD.search(m.group(1)))


def rkey(r):
    m = re.fullmatch(r'r(\d+)([a-z]?)', str(r).lower())
    return (int(m.group(1)), m.group(2)) if m else (0, '')


def names_id(text, rid):
    return re.search(rf'(?<![\w-]){re.escape(rid)}(?![\w])', text) is not None


def later_round(text, cur):
    """the rounds `text` names that are later than `cur` ('R35', 'R35+'). Pure."""
    c = rkey(cur)
    return sorted({f'R{n}{s}{p}' for n, s, p in ROUND_RX.findall(text) if (int(n), s) > c})


def carried_by(rid, decs, cur):
    """the first decision that names `rid` and a round later than `cur`, as (D-GT-n, rounds), else None. Pure."""
    for did, txt in decs:
        if names_id(txt, rid):
            lr = later_round(txt, cur)
            if lr:
                return did, lr
    return None


def judge(text, cur):
    """{'closed': n, 'carried': [(id, D-GT-n, rounds)], 'violations': [(id, lead, status head)]} for `cur` judged as
    measured. Pure."""
    decs = decisions(text)
    out = {'closed': 0, 'carried': [], 'violations': []}
    for rid, st in rows(text):
        L = lead(st)
        if L in CLOSED and partial(st):
            L = f'{L}-PART'                                 # closed in part only: judged as open
        if L in CLOSED:
            out['closed'] += 1
            continue
        c = carried_by(rid, decs, cur)
        if c:
            out['carried'].append((rid, c[0], c[1]))
        else:
            out['violations'].append((rid, L or '?', st[:90]))
    return out


def problems(text, reg, as_measured=False):
    """(applied?, violations as strings, judgement). Applied only when the current round is measured (or as_measured).
    Pure."""
    cur = (reg or {}).get('current')
    ent = next((r for r in (reg or {}).get('rounds', []) if r.get('id') == cur), {})
    applied = as_measured or ent.get('status') == 'measured'
    j = judge(text, cur)
    if not rows(text):
        return applied, [f'{RFT}: no §7 backlog row parsed'] if applied else [], j
    viol = [f'{rid}: {L} ({head}) — a measured {cur} may own no open row; close it or carry it by a D-GT decision that '
            f'names {rid} and the round it moves to' for rid, L, head in j['violations']]
    return applied, viol if applied else [], j


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    rft = Path(argv[argv.index('--rft') + 1]) if '--rft' in argv else ROOT / RFT
    rg = Path(argv[argv.index('--registry') + 1]) if '--registry' in argv else ROOT / REGISTRY
    try:
        text, reg = rft.read_text(), json.loads(rg.read_text())
    except (OSError, ValueError) as e:
        print(f'roundrows: unreadable ({type(e).__name__}: {e})')
        return 2
    applied, viol, j = problems(text, reg, '--as-measured' in argv)
    if '--json' in argv:
        print(json.dumps({'round': reg.get('current'), 'applied': applied, 'closed': j['closed'], 'carried': j['carried'],
                          'open': [list(v) for v in j['violations']]}, indent=1))
    else:
        for v in j['violations']:
            print(f"{'VIOLATION' if applied else 'open     '} {v[0]} {v[1]}")
        for c in j['carried']:
            print(f'carried   {c[0]} by {c[1]} to {", ".join(c[2])}')
    print(f"roundrows {reg.get('current')}: {j['closed']} closed, {len(j['carried'])} carried by decision, "
          f"{len(j['violations'])} open · " + ('rule applied: ' + ('FAIL' if viol else 'PASS') if applied
                                                 else 'not measured: rule not applied (--as-measured to judge)'))
    return 4 if viol else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
