#!/usr/bin/env python3
"""test_round_rows_r35a.py — r35 (dero-rft §7 B374, findings HK-11 / FX-13): the measured-round row rule covers BOTH rfts,
a carry needs an explicit '<id> -> R<n>' token, and every row belongs to an area (harness/kit/roundrows.py; wired into
harness/pipeline/fix_build_verify.py BEGIN).

Before r35 roundrows read only the child rft (RFT was the game-theory file and the row pattern GT-[AB]\\d+), so the parent
dero-rft §7 that R35 resumes (94 OPEN and 25 REPORT-ONLY rows) had no rule; a decision that named a row and mentioned
any later round anywhere carried it; cells split on ' | '; and no check said that a row belongs to no area.

  RW1 parse: the parent §7 (5 cells, status in cell 5, ids B<n> / BD<n> / B252c) and the child §7 (4 cells, status in
      cell 3); a bare pipe in a status stays in the status (both tables), an escaped pipe is a literal, a row with fewer
      cells is MALFORMED; decisions D-n come from the parent §0.12 and D-GT-n from the child §0.4 only
  RW2 carry: 'B10 -> R36' and 'B12 → R36' carry; 'B11 ... R36' (a mention) and 'B13 -> R35' (not later) do not; the
      child alike ('GT-B20 -> R36' carries, 'GT-B21 later in R37' does not); a MALFORMED row is never carried
  RW3 the parent closed class: REFUTED / ANSWERED / CLOSED-OBSOLETE close a row, 'CLOSED (R31 Part B d6 ...)' is not a
      part-only closure, REPORT-ONLY / DECIDED and 'DONE (Python part)' are violations
  RW4 areas: a parent row in no area backlog is unowned; the child rft listed as an exact code_path owns its rows; a
      directory prefix ('artifacts/') owns nothing; with no registry no ownership is judged; unowned rows are violations
      once the rule applies
  RW5 problems_all and the pipeline: both rfts are judged in a forged tree (only the present ones), and
      fix_build_verify.measured_row_problems returns the parent's and the child's violations for a measured round
  RW6 the committed tree, read-only: both real rfts parse, the child rows are all owned, and the parent's 4-cell rows
      are the MALFORMED ones
Planted defects: the parent spec dropped from problems_all; the explicit token dropped (a mention carries); the '→'
form dropped; MALFORMED off; the bare-pipe merge off; a plain pipe split; REPORT-ONLY closed; the parent vocabulary
dropped; 'Part B' read as partial; area ownership off, whole-file ownership off, prefix ownership; unowned rows not
violations; the parent read from the child's decision log; the pipeline helper back to the child only.

  python3 -I harness/kat/test_round_rows_r35a.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import ast, contextlib, importlib, importlib.util, io, json, re, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'rr': ROOT / 'harness/kit/roundrows.py', 'fbv': ROOT / 'harness/pipeline/fix_build_verify.py'}

PARENT = '''# parent
### 0.12 Decision log

| ID | Date | Question | Options | Choice | Why | Evidence | Re-check |
|---|---|---|---|---|---|---|---|
| D-50 | 2026-11-25 | carry? | - | B10 -> R36 (needs a window) | x | y | R36 |
| D-51 | 2026-11-25 | carry? | - | B11 is discussed again for R36 | x | y | R36 |
| D-52 | 2026-11-25 | carry? | - | B12 → R36 | x | y | z |
| D-53 | 2026-11-25 | carry? | - | B13 -> R35 | x | y | z |
| D-54 | 2026-11-25 | carry? | - | B5 -> R36 | x | y | z |

### 0.13 other
| D-60 | x | - | - | B14 -> R40 | x | y | z |

## 7. Backlog

| # | Item | Dimension | Evidence anchor | Status |
|---|---|---|---|---|
| B1 | a | d | e | FIXED (R34) |
| B2 | a | d | e | REFUTED (R30) |
| B3 | a | d | e | ANSWERED (§2.9) |
| B4 | a | d | e | CLOSED (R31 Part B d6 bookkeeping, 2026-11-13) |
| B5 | a | d | `harness/x.py` |
| B6 | a | d | e | FIXED (R26): every metric node|network |
| B7 | a \\| b | d | e | OPEN (R35) |
| B10 | a | d | e | OPEN (R35) |
| B11 | a | d | e | OPEN (R35) |
| B12 | a | d | e | OPEN (R35) |
| B13 | a | d | e | OPEN (R35) |
| B14 | a | d | e | OPEN (R35) |
| B15 | a | d | e | REPORT-ONLY (consensus) |
| B16 | a | d | e | DECIDED (D-7) |
| B17 | a | d | e | DONE (Python part) + OPEN (rest) |
| BD1 | a | d | e | CLOSED-OBSOLETE (R31) |
| B252c | a | d | e | DONE (R31) |
| B18 | a | d | e | FIXED (part of B271) |
| B19 | a | d | e | DONE (partly a mock) |
| B20 | a | d | e | CLOSED (partially I think) |
'''
CHILD = '''# child
### 0.4 Decision log

| ID | Date | Question | Options | Choice | Why | Evidence | Re-check |
|---|---|---|---|---|---|---|---|
| D-GT-95 | 2026-11-25 | carry? | - | GT-B20 -> R36 | x | y | R36 |
| D-GT-96 | 2026-11-25 | carry? | - | GT-B21 later in R37 | x | y | R37 |

## 7. Backlog

| ID | item | status | anchor |
|---|---|---|---|
| GT-B1 | a | DONE (R34) | x |
| GT-B20 | a | OPEN | x |
| GT-B21 | a | OPEN | x |
| GT-A2 | a | OPEN a|b (R35) | `x.py:3` |
'''
AREAS = {'areas': [{'id': 'harness', 'backlog': ['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7', 'B10', 'B11', 'B12'],
                    'code_paths': ['harness/']},
                   {'id': 'docs', 'backlog': ['B13', 'B14', 'B15', 'B16', 'B17', 'B18', 'B19', 'B20'],
                    'code_paths': ['artifacts/']},
                   {'id': 'gametheory', 'backlog': [], 'code_paths': ['artifacts/dero-game-theory-rft.md']}]}


def reg(status, cur='r35'):
    return {'current': cur, 'rounds': [{'id': 'r34', 'status': 'measured'}, {'id': cur, 'status': status}]}


def load(text=None):
    m = types.ModuleType(f'rr35a_{uuid.uuid4().hex[:6]}')
    m.__file__ = str(SRC['rr'])
    exec(compile(text if text is not None else SRC['rr'].read_text(), str(SRC['rr']), 'exec'), m.__dict__)
    return m


def rw1(M):
    m = M['rr']
    pt = {r: (st, n) for r, st, n in m.table(PARENT, m.PARENT)}
    ct = {r: (st, n) for r, st, n in m.table(CHILD, m.CHILD)}
    pd = [d for d, _ in m.decisions(PARENT, m.PARENT)]
    cd = [d for d, _ in m.decisions(CHILD, m.CHILD)]
    ok = (list(pt)[:2] == ['B1', 'B2'] and 'BD1' in pt and 'B252c' in pt and pt['B1'][0] == 'FIXED (R34)'
          and pt['B5'][0] is None and pt['B6'][0] == 'FIXED (R26): every metric node | network' and pt['B7'][0] == 'OPEN (R35)'
          and ct['GT-A2'][0] == 'OPEN a | b (R35)' and ct['GT-B1'][0] == 'DONE (R34)' and len(ct) == 4
          and pd == ['D-50', 'D-51', 'D-52', 'D-53', 'D-54'] and cd == ['D-GT-95', 'D-GT-96'])
    return ok, f"parent {[(k, v[0][:24] if v[0] else v[0]) for k, v in pt.items()][:8]}, child {ct.get('GT-A2')}, decisions {pd} {cd}"


def rw2(M):
    m = M['rr']
    jp = m.judge(PARENT, 'r35', m.PARENT)
    jc = m.judge(CHILD, 'r35', m.CHILD)
    pcar = [(c[0], c[1]) for c in jp['carried']]
    ccar = [(c[0], c[1]) for c in jc['carried']]
    pv = {v[0]: v[1] for v in jp['violations']}
    ok = (pcar == [('B10', 'D-50'), ('B12', 'D-52')] and ccar == [('GT-B20', 'D-GT-95')]
          and pv.get('B11') == 'OPEN' and pv.get('B13') == 'OPEN' and pv.get('B14') == 'OPEN' and pv.get('B5') == 'MALFORMED'
          and [v[0] for v in jc['violations']] == ['GT-B21', 'GT-A2'])
    return ok, f'parent carried {pcar}, child carried {ccar}, parent violations {pv}'


def rw3(M):
    m = M['rr']
    j = m.judge(PARENT, 'r35', m.PARENT)
    v = {x[0]: x[1] for x in j['violations']}
    ok = (j['closed'] == 8 and all(b not in v for b in ('B1', 'B2', 'B3', 'B4', 'B6', 'BD1', 'B252c', 'B18'))
          and v.get('B15') == 'REPORT-ONLY' and v.get('B16') == 'DECIDED' and v.get('B17') == 'DONE-PART'
          and v.get('B19') == 'DONE-PART' and v.get('B20') == 'CLOSED-PART')
    return ok, f"closed {j['closed']}, violations {v}"


def rw4(M):
    m = M['rr']
    jp = m.judge(PARENT, 'r35', m.PARENT, AREAS)
    jc = m.judge(CHILD, 'r35', m.CHILD, AREAS)
    jn = m.judge(PARENT, 'r35', m.PARENT, None)
    a, viol, _ = m.problems(PARENT, reg('measured'), spec=m.PARENT, areas=AREAS)
    b, viol_ip, _ = m.problems(PARENT, reg('in-progress'), spec=m.PARENT, areas=AREAS)
    ok = (jp['unowned'] == ['BD1', 'B252c'] and jc['unowned'] == [] and jn['unowned'] == []
          and a and sum('belongs to no area' in x for x in viol) == 2 and not b and viol_ip == [])
    return ok, f"parent unowned {jp['unowned']}, child unowned {jc['unowned']}, none {jn['unowned']}, measured {len(viol)}"


def fbv_func(fbv_text, rr_path):
    tree = ast.parse(fbv_text)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'measured_row_problems')
    g = {'Path': Path, 'importlib': importlib, 'HARNESS': rr_path.parent.parent, 'ROOT': ROOT}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), 'fbv', 'exec'), g)
    return g['measured_row_problems']


def rw5(M):
    bad = []
    with tempfile.TemporaryDirectory(prefix='rr35a_') as d:
        root = Path(d)
        (root / 'harness/kit').mkdir(parents=True)
        (root / 'artifacts').mkdir()
        (root / 'harness/kit/roundrows.py').write_text(M['rr_text'])
        (root / 'artifacts/dero-rft.md').write_text(PARENT)
        (root / 'artifacts/dero-game-theory-rft.md').write_text(CHILD)
        (root / 'harness/areas.json').write_text(json.dumps(AREAS))
        res = M['rr'].problems_all(root, reg('measured'))
        names = [r[0] for r in res]
        if sorted(names) != ['child', 'parent'] or not all(r[1] for r in res):
            bad.append(f'problems_all judged {names}')
        f = fbv_func(M['fbv_text'], root / 'harness/kit/roundrows.py')
        v = f(reg('measured'), root)
        if not any('dero-rft.md B11' in x for x in v) or not any('GT-B21' in x for x in v) or not any('BD1: belongs to no area' in x for x in v):
            bad.append(f'pipeline violations {len(v)}: {[x[:40] for x in v][:6]}')
        if f(reg('in-progress'), root):
            bad.append('pipeline judged an in-progress round')
        (root / 'artifacts/dero-game-theory-rft.md').unlink()
        only = [r[0] for r in M['rr'].problems_all(root, reg('measured'))]
        if only != ['parent']:
            bad.append(f'without the child rft: {only}')
    return not bad, '; '.join(bad) or 'both rfts judged; pipeline returns parent + child + area violations; absent rft skipped'


def rw6(M):
    m = M['rr']
    rg = json.loads((ROOT / 'harness/round.json').read_text())
    res = {r[0]: r for r in m.problems_all(ROOT, rg, as_measured=True)}
    if set(res) != {'child', 'parent'}:
        return False, f'judged {sorted(res)}'
    pt = m.table((ROOT / 'artifacts/dero-rft.md').read_text(), m.PARENT)
    short = sorted(r for r, st, n in pt if n < 5)
    mal = sorted(v[0] for v in res['parent'][3]['violations'] if v[1] == 'MALFORMED')
    ok = (bool(pt) and bool(m.rows((ROOT / 'artifacts/dero-game-theory-rft.md').read_text(), m.CHILD))
          and res['child'][3]['unowned'] == [] and short == mal)
    return ok, (f"parent rows {len(pt)} malformed {mal} unowned {len(res['parent'][3]['unowned'])}; "
                f"child unowned {len(res['child'][3]['unowned'])}")


KATS = [('RW1', rw1), ('RW2', rw2), ('RW3', rw3), ('RW4', rw4), ('RW5', rw5), ('RW6', rw6)]


def run(over=None):
    over = over or {}
    M = {'rr': load(over.get('rr')), 'rr_text': over.get('rr', SRC['rr'].read_text()), 'fbv_text': over.get('fbv', SRC['fbv'].read_text())}
    res = []
    for n, f in KATS:
        with contextlib.redirect_stdout(io.StringIO()):
            ok, d = f(M)
        res.append((n, bool(ok), d))
    return res


MUTANTS = [
    ('rr', "def problems_all(root, reg, as_measured=False, specs=SPECS):", "def problems_all(root, reg, as_measured=False, specs=SPECS[:1]):",
     'problems_all judges only the child rft'),
    ('rr', "    return ' '.join(re.findall(rx, text))", "    return text", 'a decision that only mentions a later round carries the row'),
    ('rr', "\\s*(?:->|→)\\s*", "\\s*(?:->)\\s*", "the '→' carry form is not read"),
    ('rr', "c[spec['status']] if len(c) >= spec['ncols'] else None", "c[-1]",
     'a MALFORMED row is judged by its anchor cell (the last cell, as before r35)'),
    ('rr', "        if st is None:                                      # r35", "        if st is None and False:                            # r35",
     'a MALFORMED row is carried like any open row'),
    ('rr', "    if ncols and status is not None and len(c) > ncols:", "    if False:", 'a bare pipe in the status shifts the cells'),
    ('rr', "    c = [x.strip() for x in re.split(r'(?<!\\\\)\\|', line.strip().strip('|'))]",
     "    c = [x.strip() for x in re.split(r'\\|', line.strip().strip('|'))]", 'an escaped pipe splits a cell'),
    ('rr', "CLOSED_PARENT = CLOSED + ('REFUTED',", "CLOSED_PARENT = CLOSED + ('REPORT-ONLY', 'REFUTED',", 'REPORT-ONLY counts as closed'),
    ('rr', "'dec': r'D-\\d+', 'closed': CLOSED_PARENT}", "'dec': r'D-\\d+', 'closed': CLOSED}", 'the parent closing words are not read'),
    ('rr', "\\b(?!(?-i:Part)\\s+(?-i:[A-Z])\\b)", "\\b", "'Part B' (a round phase) reads as a part-only closure"),
    ('rr', "(?!part\\s+of\\s+(?:GT-)?BD?\\d)", "", "'part of B271' (a parent row) reads as a part-only closure"),
    ('rr', "(?!(?-i:Part)\\s+(?-i:[A-Z])\\b)", "(?!part\\w*\\s+[A-Z]\\b)", "'partly a mock' is read as a round phase (case-blind letter)"),
    ('rr', "        if areas is not None and not whole and rid not in ids:", "        if False:", 'no row is ever unowned'),
    ('rr', "any(rft in a.get('code_paths', []) for a in al)", "False", 'the child rft listed as a code_path owns no row'),
    ('rr', "any(rft in a.get('code_paths', []) for a in al)", "any(rft.startswith(p) for a in al for p in a.get('code_paths', []))",
     "a directory code_path ('artifacts/') owns every row"),
    ('rr', "for rid in j['unowned']]", "for rid in []]", 'an unowned row is not a violation'),
    ('rr', "'log': '### 0.12', 'dec': r'D-\\d+'", "'log': '### 0.4', 'dec': r'D-\\d+'", "the parent's decisions are read from §0.4"),
    ('fbv', "    return [v for _name, _applied, viol, _j in m.problems_all(root, reg) for v in viol]",
     "    rft = root / 'artifacts/dero-game-theory-rft.md'\n    return m.problems(rft.read_text(), reg)[1] if rft.is_file() else []",
     'the pipeline judges only the child rft'),
]


def main():
    res = run()
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d[:400]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        text = SRC[key].read_text()
        if text.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({text.count(a)}): {why}')
            continue
        try:
            r = run({key: text.replace(a, b)})
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception as e:                                   # noqa: BLE001 — a crash proves nothing
            dead, tag = False, f'INVALID ({type(e).__name__})'
        caught += dead
        print(f'  {tag} {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a round-rows both-rfts KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
