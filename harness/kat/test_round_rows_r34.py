#!/usr/bin/env python3
"""test_round_rows_r34.py — r34 rule (the user: "everything for R34 ... is being implemented and nothing is left open or
partial"): a round whose harness/round.json status is `measured` owns no child-rft §7 row that is not DONE / CLOSED /
STANDING / NO-GO (FIXED) or carried by a D-GT decision naming the row and the later round it moves to (r35: by the
explicit '<id> -> R<n>' token; both rfts and the loose-mention case: test_round_rows_r35a.py) (harness/kit/roundrows.py; wired into harness/pipeline/fix_build_verify.py at BEGIN).

  RR1 the parse: §7 rows (GT-A / GT-B ids, the status cell), §0.4 decisions, the status class of a cell
  RR2 judge() on a forged rft: the five closed classes pass; an OPEN row named with R35 by a decision is carried; a
      decision naming GT-B80 does not carry GT-B8; a decision naming the row with only the measured round (R34) does not
      carry it; PARTLY / IMPLEMENTED / DECIDED are violations, and so is a closed lead qualified as a part only
      ('DONE (Python part) + DECIDED': r34 verifier)
  RR3 problems(): a round that is not measured is not judged (no violation) unless --as-measured; a measured one is
  RR4 the wiring: fix_build_verify.measured_row_problems returns the violations for a measured registry and [] for an
      in-progress one or a tree without the child rft, and BEGIN adds them to the registry errors before `if rerr:`
  RR5 the committed tree: when harness/round.json marks the current round measured, the committed child rft has no
      violation (before that: the open rows are reported, not failed)
Planted defects (each must be caught by an assertion; a mutant that crashes the KAT itself is INVALID, not caught).

  python3 -I harness/kat/test_round_rows_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import ast, contextlib, importlib, importlib.util, io, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'rr': ROOT / 'harness/kit/roundrows.py', 'fbv': ROOT / 'harness/pipeline/fix_build_verify.py'}

RFT = '''# child
### 0.4 Decision log

| ID | Date | Question | Options | Choice | Why | Evidence | Re-check |
|---|---|---|---|---|---|---|---|
| D-GT-90 | 2026-11-20 | carry? | - | GT-B5 -> R35 (needs a later mainnet window) | x | y | R35 |
| D-GT-91 | 2026-11-20 | carry? | - | GT-B80 -> R36 | x | y | R36 |
| D-GT-92 | 2026-11-20 | keep? | - | GT-B6 -> R34 (stays) | x | y | R34 |

### 0.5 other
| D-GT-99 | x | - | - | GT-B7 -> R40 | x | y | z |

## 7. Backlog

| ID | item | status | anchor |
|---|---|---|---|
| GT-B1 | a | DONE (R34) | x |
| GT-B2 | a | CLOSED (D-GT-26) | x |
| GT-B3 | a | STANDING (every round) | x |
| GT-B4 | a | NO-GO (N9) | x |
| GT-A1 | a | FIXED 2026-11-17 | x |
| GT-B5 | a | OPEN (R35) | x |
| GT-B8 | a | OPEN (R34 backlog) | x |
| GT-B6 | a | OPEN | x |
| GT-B7 | a | PARTLY: tooling | x |
| GT-B9 | a | IMPLEMENTED (mainnet step left) | x |
| GT-B10 | a | DECIDED (D-GT-92) | x |
| GT-B12 | a | DONE (Python part) + DECIDED (rest) | x |

## 8. next
| GT-B11 | a | OPEN | x |
'''


def load(text=None):
    spec = importlib.util.spec_from_file_location(f'rr34_{uuid.uuid4().hex[:6]}', SRC['rr'])
    m = importlib.util.module_from_spec(spec)
    exec(compile(text if text is not None else SRC['rr'].read_text(), str(SRC['rr']), 'exec'), m.__dict__)
    return m


def reg(status, cur='r34'):
    return {'current': cur, 'rounds': [{'id': 'r33', 'status': 'measured'}, {'id': cur, 'status': status}]}


def rr1(M):
    m = M['rr']
    ids = [r for r, _ in m.rows(RFT)]
    decs = [d for d, _ in m.decisions(RFT)]
    leads = [m.lead(x) for x in ('DONE in the DVM', 'CLOSED for R33', 'NO-GO (N9)', 'PARTLY: x', '**OPEN** y', 'IMPLEMENTED,')]
    ok = (ids == ['GT-B1', 'GT-B2', 'GT-B3', 'GT-B4', 'GT-A1', 'GT-B5', 'GT-B8', 'GT-B6', 'GT-B7', 'GT-B9', 'GT-B10', 'GT-B12']
          and decs == ['D-GT-90', 'D-GT-91', 'D-GT-92'] and leads == ['DONE', 'CLOSED', 'NO-GO', 'PARTLY', 'OPEN', 'IMPLEMENTED'])
    return ok, f'rows {ids}, decisions {decs}, leads {leads}'


def rr2(M):
    j = M['rr'].judge(RFT, 'r34')
    viol = [v[0] for v in j['violations']]
    car = [(c[0], c[1]) for c in j['carried']]
    ok = j['closed'] == 5 and car == [('GT-B5', 'D-GT-90')] and viol == ['GT-B8', 'GT-B6', 'GT-B7', 'GT-B9', 'GT-B10', 'GT-B12']
    return ok, f'closed {j["closed"]}, carried {car}, violations {viol}'


def rr3(M):
    m = M['rr']
    a = m.problems(RFT, reg('in-progress'))
    b = m.problems(RFT, reg('in-progress'), as_measured=True)
    c = m.problems(RFT, reg('measured'))
    d = m.problems('# nothing\n', reg('measured'))
    ok = (a[0] is False and a[1] == [] and b[0] and len(b[1]) == 6 and c[0] and len(c[1]) == 6
          and all('GT-B' in v for v in c[1]) and d[1])
    return ok, f'in-progress {a[:2]}, as-measured {len(b[1])}, measured {len(c[1])}, empty table {d[1][:1]}'


def fbv_func(fbv_text, rr_path):
    tree = ast.parse(fbv_text)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'measured_row_problems')
    g = {'Path': Path, 'importlib': importlib, 'HARNESS': rr_path.parent.parent, 'ROOT': ROOT}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), 'fbv', 'exec'), g)
    return g['measured_row_problems']


def rr4(M):
    bad = []
    with tempfile.TemporaryDirectory() as d:
        h = Path(d) / 'harness/kit'
        h.mkdir(parents=True)
        (h / 'roundrows.py').write_text(M['rr_text'])
        f = fbv_func(M['fbv_text'], h / 'roundrows.py')
        (Path(d) / 'artifacts').mkdir()
        (Path(d) / 'artifacts/dero-game-theory-rft.md').write_text(RFT)
        v_m, v_p = f(reg('measured'), Path(d)), f(reg('in-progress'), Path(d))
        (Path(d) / 'artifacts/dero-game-theory-rft.md').unlink()
        v_none = f(reg('measured'), Path(d))
        if len(v_m) != 6 or v_p or v_none:
            bad.append(f'measured {len(v_m)}, in-progress {v_p}, no rft {v_none}')
    src = M['fbv_text']
    i = src.find('        rerr += measured_row_problems(ROUND_REG)')
    j = src.find('        if rerr:\n            event(\'round\', \'FAIL\'')
    if i < 0 or j < 0 or i > j:
        bad.append('BEGIN does not add the measured-row problems before `if rerr:`')
    return not bad, '; '.join(bad) or 'measured -> 5 violations; in-progress / no rft -> none; BEGIN wired'


def rr5(M):
    m = M['rr']
    text = (ROOT / 'artifacts/dero-game-theory-rft.md').read_text()
    rg = json.loads((ROOT / 'harness/round.json').read_text())
    applied, viol, j = m.problems(text, rg)
    ok = bool(m.rows(text)) and (not applied or not viol)
    return ok, f"{rg.get('current')}: applied {applied}, {j['closed']} closed, {len(j['carried'])} carried, {len(j['violations'])} open"


KATS = [('RR1', rr1), ('RR2', rr2), ('RR3', rr3), ('RR4', rr4), ('RR5', rr5)]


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
    ('rr', "CLOSED = ('DONE', 'CLOSED', 'STANDING', 'NO-GO', 'FIXED')", "CLOSED = ('DONE', 'CLOSED', 'STANDING', 'NO-GO', 'FIXED', 'PARTLY')",
     'a PARTLY row counts as closed'),
    ('rr', "CLOSED = ('DONE', 'CLOSED', 'STANDING', 'NO-GO', 'FIXED')", "CLOSED = ('DONE', 'CLOSED', 'STANDING', 'NO-GO', 'FIXED', 'IMPLEMENTED')",
     'an IMPLEMENTED row with a mainnet step left counts as closed'),
    ('rr', "    rx = rf'(?<![\\w-]){re.escape(rid)}\\s*", "    rx = rf'(?<![\\w-]){re.escape(rid)}\\w*\\s*",
     'a decision naming GT-B80 carries GT-B8 (prefix match)'),
    ('rr', "if (int(n), s) > c})", "if (int(n), s) >= c})", 'a decision naming only the measured round carries the row'),
    ('rr', "        lr = later_round(carry_tokens(txt, rid), cur)\n        if lr:", "        lr = ['R?']\n        if lr:", 'a decision carries a row without naming a later round'),
    ('rr', "        if L in spec['closed'] and partial(st):", "        if False:", 'a row closed only in part (DONE (Python part)) counts as closed'),
    ('rr', "    applied = as_measured or ent.get('status') == 'measured'", "    applied = True", 'a round in progress is judged as measured'),
    ('rr', "    applied = as_measured or ent.get('status') == 'measured'", "    applied = ent.get('status') == 'measured'", '--as-measured is ignored'),
    ('rr', "'row': r'GT-[AB]\\d+'", "'row': r'GT-B\\d+'", 'the GT-A rows are not read'),
    ('rr', "for l in section(text, spec['log']) if", "for l in text.splitlines() if", 'decisions outside the §0.4 log count'),
    ('fbv', "        rerr += measured_row_problems(ROUND_REG)       # r34: a measured round owns no open backlog row\n", "",
     'the pipeline does not apply the rule at BEGIN'),
    ('fbv', "    return [v for _name, _applied, viol, _j in m.problems_all(root, reg) for v in viol]", "    return []",
     'the pipeline helper drops the violations'),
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
    print(f'r34 round-rows KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
