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

r35 (parent rft §7 B374, findings HK-11 / FX-13): the rule covers BOTH rfts, each by its own spec (SPECS):
  child   artifacts/dero-game-theory-rft.md §7, 4-cell rows '| GT-B<n> | item | status | anchor |', decisions D-GT-n in §0.4
  parent  artifacts/dero-rft.md §7, 5-cell rows '| B<n> | item | dimension | anchor | status |', decisions D-n in §0.12;
          its closed class also takes the parent's closing words (REFUTED, ANSWERED, MITIGATED, CONFIRMED, REJECTED,
          ACCEPTED, SUPERSEDED, SHIPPED, CLOSED-OBSOLETE); REPORT-ONLY and DECIDED are not closed (they need a carry)
  carry   r35: only an EXPLICIT move token in the decision row carries a row: '<id> -> R<n>' (or '<id> → R<n>') with R<n>
          later than the measured round; a decision that names the row and mentions a later round elsewhere does not
  cells   split on unescaped pipes (Markdown: an escaped pipe is a literal); a row with more cells than the spec keeps the extra
          text in its status cell (a bare pipe inside the status); a row with fewer cells is MALFORMED (its status cell
          is missing: B333 / B334 read their anchor as the status) and is a violation that no decision carries
  areas   every row belongs to an area of harness/areas.json: its id is in an area's backlog, or the rft file itself is
          an exact code_path of an area (the child rft is the gametheory area's); rows without one are reported, and
          are violations once the rule applies
Read-only parse of both rfts, harness/round.json and harness/areas.json; never edits any of them.

  python3 -I harness/kit/roundrows.py [--as-measured] [--only child|parent] [--rft FILE] [--registry FILE]
                                      [--areas FILE] [--json]
      (--rft judges one file: with the --only spec, else the child spec, as before r35)
exit 0 the rule holds (or the round is not measured) · 4 a measured round owns an open row · 2 unreadable
Wired: harness/pipeline/fix_build_verify.py BEGIN (registry check: a measured current round with a violation FAILs the
run, stage 'round'; r35: both rfts), harness/kat/test_round_rows_r34.py and harness/kat/test_round_rows_r35a.py (S7,
planted defects).
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RFT = 'artifacts/dero-game-theory-rft.md'
REGISTRY = 'harness/round.json'
CLOSED = ('DONE', 'CLOSED', 'STANDING', 'NO-GO', 'FIXED')
# r35: the parent §7 closes rows with more words (backlog_truth CLOSED_WORDS minus DECIDED and REPORT-ONLY: HK-11)
CLOSED_PARENT = CLOSED + ('REFUTED', 'ANSWERED', 'MITIGATED', 'CONFIRMED', 'REJECTED', 'ACCEPTED', 'SUPERSEDED', 'SHIPPED',
                          'CLOSED-OBSOLETE')
SPECS = (
    {'name': 'child', 'rft': 'artifacts/dero-game-theory-rft.md', 'row': r'GT-[AB]\d+', 'ncols': 4, 'status': 2,
     'log': '### 0.4', 'dec': r'D-GT-\d+', 'closed': CLOSED},
    {'name': 'parent', 'rft': 'artifacts/dero-rft.md', 'row': r'BD?\d+[a-z]?', 'ncols': 5, 'status': 4,
     'log': '### 0.12', 'dec': r'D-\d+', 'closed': CLOSED_PARENT},
)
CHILD, PARENT = SPECS
AREAS = 'harness/areas.json'
ROUND_RX = re.compile(r'\bR(\d+)([a-z]?)(\+?)(?![\w])')
# r34 verifier: a closed lead whose own qualifier says only a part is closed ('DONE (Python part) + DECIDED') is not closed
PART_RX = re.compile(r'^\s*\**[A-Z][A-Z-]*\**\s*\(([^)]*)\)')
# r35: 'Part B' / 'Part D' name a round PHASE ('CLOSED (R31 Part B d6 bookkeeping)') and 'part of B271' a parent row;
# neither says the row is closed only in part (24 CLOSED / 23 FIXED / 17 DONE parent rows were misread as partial)
# r35 verifier: the phase exception is case-sensitive ('Part B', never 'partly a mock') and only for the bare word 'part'
PART_WORD = re.compile(r'\b(?!(?-i:Part)\s+(?-i:[A-Z])\b)(?!part\s+of\s+(?:GT-)?BD?\d)part(?:ly|ial|ially)?\b', re.I)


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


def cells(line, ncols=None, status=None):
    """the cells of one markdown table row, split on UNESCAPED pipes (r35: ' | ' split shifted a cell holding ' | ');
    with ncols/status, a row with more cells than ncols keeps the extra text in its status cell. Pure."""
    c = [x.strip() for x in re.split(r'(?<!\\)\|', line.strip().strip('|'))]
    if ncols and status is not None and len(c) > ncols:
        k = len(c) - ncols
        c = c[:status] + [' | '.join(c[status:status + k + 1])] + c[status + k + 1:]
    return c


def table(text, spec=CHILD):
    """[(id, status cell or None when the row is MALFORMED, cell count)] of the §7 backlog table. Pure."""
    out = []
    for l in section(text, '## 7.'):
        if re.match(rf'^\|\s*{spec["row"]}\s*\|', l):
            c = cells(l, spec['ncols'], spec['status'])
            out.append((c[0], c[spec['status']] if len(c) >= spec['ncols'] else None, len(c)))
    return out


def rows(text, spec=CHILD):
    """[(id, status cell)] of the §7 backlog table (a MALFORMED row's status is ''). Pure."""
    return [(rid, st or '') for rid, st, _ in table(text, spec)]


def decisions(text, spec=CHILD):
    """[(decision id, whole row text)] of the spec's decision log (child §0.4 D-GT-n, parent §0.12 D-n). Pure."""
    return [(cells(l)[0], l) for l in section(text, spec['log']) if re.match(rf'^\|\s*{spec["dec"]}\s*\|', l)]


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


def later_round(text, cur):
    """the rounds `text` names that are later than `cur` ('R35', 'R35+'). Pure."""
    c = rkey(cur)
    return sorted({f'R{n}{s}{p}' for n, s, p in ROUND_RX.findall(text) if (int(n), s) > c})


def carry_tokens(text, rid):
    """r35 (HK-11): the rounds `text` moves `rid` to by an explicit '<id> -> R<n>' / '<id> → R<n>' token, as one
    string ('R36 R40+'); a round named elsewhere in the row is not a move. Pure."""
    rx = rf'(?<![\w-]){re.escape(rid)}\s*(?:->|→)\s*(R\d+[a-z]?\+?)(?![\w])'
    return ' '.join(re.findall(rx, text))


def carried_by(rid, decs, cur):
    """the first decision that moves `rid` by an explicit token to a round later than `cur`, as (decision id, rounds),
    else None. Pure."""
    for did, txt in decs:
        lr = later_round(carry_tokens(txt, rid), cur)
        if lr:
            return did, lr
    return None


def owners(areas, rft):
    """(ids owned through an area backlog, True when the rft file itself is an exact code_path of an area). Pure."""
    al = (areas or {}).get('areas', [])
    return {b for a in al for b in a.get('backlog', [])}, any(rft in a.get('code_paths', []) for a in al)


def judge(text, cur, spec=CHILD, areas=None):
    """{'closed': n, 'carried': [(id, decision, rounds)], 'violations': [(id, lead, status head)], 'unowned': [id]} for
    `cur` judged as measured; 'unowned' only when `areas` (harness/areas.json) is given. Pure."""
    decs = decisions(text, spec)
    out = {'closed': 0, 'carried': [], 'violations': [], 'unowned': []}
    ids, whole = owners(areas, spec['rft'])
    for rid, st, n in table(text, spec):
        if areas is not None and not whole and rid not in ids:
            out['unowned'].append(rid)
        if st is None:                                      # r35: a missing status cell is not a status
            out['violations'].append((rid, 'MALFORMED', f'{n} cells, the table has {spec["ncols"]}'))
            continue
        L = lead(st)
        if L in spec['closed'] and partial(st):
            L = f'{L}-PART'                                 # closed in part only: judged as open
        if L in spec['closed']:
            out['closed'] += 1
            continue
        c = carried_by(rid, decs, cur)
        if c:
            out['carried'].append((rid, c[0], c[1]))
        else:
            out['violations'].append((rid, L or '?', (st or '')[:90]))
    return out


def problems(text, reg, as_measured=False, spec=CHILD, areas=None):
    """(applied?, violations as strings, judgement). Applied only when the current round is measured (or as_measured).
    Pure."""
    cur = (reg or {}).get('current')
    ent = next((r for r in (reg or {}).get('rounds', []) if r.get('id') == cur), {})
    applied = as_measured or ent.get('status') == 'measured'
    j = judge(text, cur, spec, areas)
    if not rows(text, spec):
        return applied, [f'{spec["rft"]}: no §7 backlog row parsed'] if applied else [], j
    dname = spec['dec'].split('\\')[0] + 'n'
    viol = [f'{spec["rft"]} {rid}: {L} ({head}) — a measured {cur} may own no open row; close it or carry it by a '
            f'{dname} decision ({spec["log"]}) that says \'{rid} -> R<n>\'' for rid, L, head in j['violations']]
    viol += [f'{spec["rft"]} {rid}: belongs to no area — add it to an area backlog in {AREAS}' for rid in j['unowned']]
    return applied, viol if applied else [], j


def problems_all(root, reg, as_measured=False, specs=SPECS):
    """[(spec name, applied?, violations, judgement)] for every spec whose rft exists under `root`; the areas registry is
    read from root/harness/areas.json when present (else ownership is not judged). Reads files only."""
    root = Path(root)
    try:
        areas = json.loads((root / AREAS).read_text())
    except (OSError, ValueError):
        areas = None
    out = []
    for sp in specs:
        f = root / sp['rft']
        if f.is_file():
            out.append((sp['name'],) + problems(f.read_text(), reg, as_measured, sp, areas))
    return out


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    opt = lambda k: argv[argv.index(k) + 1] if k in argv and argv.index(k) + 1 < len(argv) else None   # noqa: E731
    only = opt('--only')
    specs = [s for s in SPECS if s['name'] == only] if only else list(SPECS)
    if only and not specs:
        print(f'roundrows: --only {only!r}: no such spec (child, parent)')
        return 2
    rft = Path(opt('--rft')) if opt('--rft') else None
    if rft is not None and not only:
        specs = [CHILD]
    rg = Path(opt('--registry')) if opt('--registry') else ROOT / REGISTRY
    ap = Path(opt('--areas')) if opt('--areas') else ROOT / AREAS
    try:
        reg = json.loads(rg.read_text())
        areas = json.loads(ap.read_text()) if ap.is_file() else None
        texts = [(sp, (rft or ROOT / sp['rft']).read_text()) for sp in specs]
    except (OSError, ValueError) as e:
        print(f'roundrows: unreadable ({type(e).__name__}: {e})')
        return 2
    report, bad = [], False
    for sp, text in texts:
        applied, viol, j = problems(text, reg, '--as-measured' in argv, sp, areas)
        bad = bad or bool(viol)
        report.append({'rft': sp['name'], 'file': sp['rft'] if rft is None else rft.name, 'applied': applied,
                       'closed': j['closed'], 'carried': j['carried'], 'open': [list(v) for v in j['violations']],
                       'unowned': j['unowned'], 'areas_read': areas is not None})
        if '--json' in argv:
            continue
        for v in j['violations']:
            print(f"{'VIOLATION' if applied else 'open     '} {sp['name']:<6} {v[0]} {v[1]}")
        for c in j['carried']:
            print(f'carried   {sp["name"]:<6} {c[0]} by {c[1]} to {", ".join(c[2])}')
        for u in j['unowned']:
            print(f"{'VIOLATION' if applied else 'no-area  '} {sp['name']:<6} {u} belongs to no area")
        print(f"roundrows {reg.get('current')} {sp['name']}: {j['closed']} closed, {len(j['carried'])} carried by decision, "
              f"{len(j['violations'])} open, {len(j['unowned'])} without an area"
              + ('' if areas is not None else ' (no areas registry read)') + ' · '
              + ('rule applied: ' + ('FAIL' if viol else 'PASS') if applied
                 else 'not measured: rule not applied (--as-measured to judge)'))
    if '--json' in argv:
        print(json.dumps({'round': reg.get('current'), 'rfts': report}, indent=1))
    return 4 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
