#!/usr/bin/env python3
"""test_backlog_truth_r35a.py — r35 (dero-rft §7 B374, findings FX-02 / FX-13): backlog_truth's header checks see the
stale headers G25 passed in R35 readiness, and every §7 row has the table's column count.

R35 readiness found three blind spots: H2 was case-sensitive ('the next round to run is') while the rft writes 'The next
round to run is **Round 34**' with r34 measured, so it never matched; H4 required '(Round N)' while §1 read '(Round 32a:
delegated, ...'; and nothing flagged '## 8. Round 34 dimension plan ... (in progress' after r34 was measured. Rows B333
and B334 had 4 cells under the 5-column header, so their anchor was read as the status. G25 reported 0 drifts.

  K1 H2: 'The next round to run is' (capital T) across the blockquote break names a stale round -> drift on the line
     holding '**Round N**'; the right round in any case -> none
  K2 H4: '(Round 2a: delegated ...' and '(Round 2, old)' while r3 is in progress -> drift; '(Round 3: x)', '(Round 3,
     x)' and '(Round 3)' -> none
  K3 H7: a heading '(in progress' for a measured round -> drift (headings and header sentences); the round in progress,
     a negation ('not in progress'), another sentence ('Round 2 is measured. Work is in progress') and the nearest
     round token ('Round 2 is measured, R3 (in progress)') -> none
  K4 H8: a 4-cell row under the 5-column header -> drift naming the row; a bare pipe in the status (6 raw cells) and an
     escaped pipe -> none; the 'table' check is wired into run()
  K5 the committed tree, read-only: the parent §7 header row parses to 5 columns and every row the tool reports below
     5 cells is a row whose raw split really has fewer cells
Planted defects: re.I dropped; the ':' or ',' alternative of H4 dropped; H7 off (header or headings); H7 without the
sentence scope, the negation or the nearest token; H8 off, or strict on a bare pipe; the table check unwired; H2's
line attribution lost.

  python3 -I harness/kat/test_backlog_truth_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, io, json, re, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/backlog_truth.py'

REG = {'current': 'r3', 'rounds': [{'id': 'r1', 'status': 'measured', 'merge_commit': 'aaaaaaa'},
                                   {'id': 'r2', 'status': 'measured', 'merge_commit': 'bbbbbbb'},
                                   {'id': 'r3', 'status': 'in-progress', 'merge_commit': 'pending'}]}
HDR = """# T

> **What this is.** x. **Round 2 is measured** (y). The next round to run is
> **Round {nxt}** (z).{extra}

## How to start (Round 3; every round the same)

{h1}

"""
SEC7 = """## 7. Consolidated OPEN backlog (through the R2 merge; deduplicated)

| # | Item | Dimension | Evidence anchor | Status |
|---|---|---|---|---|
| B1 | one | d | e | OPEN (R3) |
{rows}
{h8}

## 13. Update log — after measurement (round N)
"""


def load(text=None):
    m = types.ModuleType(f'bt35a_{uuid.uuid4().hex[:6]}')
    m.__file__ = str(SRC)
    exec(compile(text if text is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def drifts(B, nxt='3', extra='', h1='## 1. The prompt to paste (Round 3)', rows='', h8='## 8. Round 3 dimension plan (x)',
           checks=('header',)):
    with tempfile.TemporaryDirectory(prefix='bt35a_') as d:
        root = Path(d)
        (root / 'artifacts').mkdir()
        (root / 'harness').mkdir()
        (root / 'artifacts/dero-rft.md').write_text(HDR.format(nxt=nxt, extra=extra, h1=h1) + SEC7.format(rows=rows, h8=h8))
        (root / 'harness/round.json').write_text(json.dumps(REG))
        skip = tuple(c for c in B.CHECKS if c not in checks)
        return B.run(root, skip=skip)['drifts']


def tag(ds, h):
    return [d for d in ds if d['source'].endswith(f'({h})')]


def k1(B):
    bad = tag(drifts(B, nxt='2'), 'H2')
    good = tag(drifts(B, nxt='3'), 'H2')
    upper = tag(drifts(B, nxt='3', extra=' THE NEXT ROUND TO RUN IS **Round 1**.'), 'H2')
    ok = (len(bad) == 1 and bad[0]['found'] == 'Round 2' and bad[0]['line'] == 4 and not good
          and len(upper) == 1 and upper[0]['found'] == 'Round 1')
    return ok, f'stale {[(d["line"], d["found"]) for d in bad]}, right {len(good)}, upper-case {[d["found"] for d in upper]}'


def k2(B):
    stale = {h: tag(drifts(B, h1=h), 'H4') for h in ('## 1. The prompt to paste (Round 2a: delegated, see the child rft)',
                                                    '## 1. The prompt to paste (Round 2, old)')}
    fine = {h: tag(drifts(B, h1=h), 'H4') for h in ('## 1. The prompt to paste (Round 3: x)', '## 1. The prompt to paste (Round 3, x)',
                                                   '## 1. The prompt to paste (Round 3)')}
    ok = all(len(v) == 1 for v in stale.values()) and not any(fine.values())
    return ok, f"stale {[[d['found'] for d in v] for v in stale.values()]}, fine {[len(v) for v in fine.values()]}"


def k3(B):
    cases = {
        'heading measured': ('', '## 8. Round 2 dimension plan: DELEGATED to x §8.4 (in progress, D-1)', 1),
        'header measured': (' Round 2 (in progress) is the round.', '## 8. Round 3 dimension plan (x)', 1),
        'heading current': ('', '## 8. Round 3 dimension plan (in progress)', 0),
        'negation': (' Round 2 is not in progress.', '## 8. Round 3 dimension plan (x)', 0),
        'other sentence': (' Round 2 is measured. Work is in progress.', '## 8. Round 3 dimension plan (x)', 0),
        'nearest token': (' Round 2 is measured, R3 (in progress).', '## 8. Round 3 dimension plan (x)', 0),
    }
    got = {k: len(tag(drifts(B, extra=e, h8=h), 'H7')) for k, (e, h, _) in cases.items()}
    ok = all(got[k] == w for k, (_, _, w) in cases.items())
    return ok, f'H7 drifts {got}'


def k4(B):
    rows = ('| B2 | two | d | `harness/x.py` |\n'
            '| B3 | three | d | e | FIXED (R2): every metric node|network |\n'
            '| B4 | four | d | e | OPEN (a\\|b) |')
    ds = tag(drifts(B, rows=rows, checks=('table',)), 'H8')
    clean = tag(drifts(B, checks=('table',)), 'H8')
    ok = (len(ds) == 1 and ds[0]['found'].startswith('B2: 4 cells') and ds[0]['line'] is not None and not clean
          and 'table' in B.CHECKS)
    return ok, f"H8 {[d['found'][:40] for d in ds]}, clean {len(clean)}"


def k5(B):
    text = (ROOT / 'artifacts/dero-rft.md').read_text()
    hl, n = B.backlog_header_cols(text)
    rows = B.backlog_rows(text)
    short = sorted(b for b, r in rows.items() if r['ncells'] < (n or 0))
    lines = text.splitlines()
    indep = sorted(b for b, r in rows.items() if len(re.split(r'(?<!\\)\|', lines[r['line'] - 1].strip().strip('|'))) < 5)
    ok = n == 5 and bool(rows) and short == indep
    return ok, f'header line {hl} cols {n}; rows {len(rows)}; short {short}'


KATS = [('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5)]

MUTANTS = [
    ("NEXT_RX = re.compile(r'the next round to run is\\s*\\*\\*Round (\\d+[a-z]?)\\*\\*', re.I)",
     "NEXT_RX = re.compile(r'the next round to run is\\s*\\*\\*Round (\\d+[a-z]?)\\*\\*')", 'H2 case-sensitive again'),
    ("H4_RX = r'^## 1\\. The prompt to paste \\(Round (\\d+[a-z]?)[:,)]'",
     "H4_RX = r'^## 1\\. The prompt to paste \\(Round (\\d+[a-z]?)[,)]'", "H4 cannot read '(Round 32a:'"),
    ("H4_RX = r'^## 1\\. The prompt to paste \\(Round (\\d+[a-z]?)[:,)]'",
     "H4_RX = r'^## 1\\. The prompt to paste \\(Round (\\d+[a-z]?)[:)]'", "H4 cannot read '(Round N, ...'"),
    ("        if round_status(c.rounds, lab) == 'measured':\n            c.drift('header', c.rft_rel, hline(off),",
     "        if False:\n            c.drift('header', c.rft_rel, hline(off),", 'H7 off in the header'),
    ("                if round_status(c.rounds, lab) == 'measured':\n                    c.drift('header', c.rft_rel, k,",
     "                if False:\n                    c.drift('header', c.rft_rel, k,", 'H7 off in the headings'),
    ("        cut = max(pre.rfind('. '), pre.rfind('.\\n'))", "        cut = -1", 'H7 reads a round from another sentence'),
    ("INPROG_RX = re.compile(r'(?<!not )(?<!no longer )\\bin[ -]progress\\b', re.I)",
     "INPROG_RX = re.compile(r'\\bin[ -]progress\\b', re.I)", "H7 flags 'not in progress'"),
    ("            out.append((m.start(), toks[-1].group(1)))", "            out.append((m.start(), toks[0].group(1)))",
     'H7 takes the first round token, not the nearest'),
    ("        if r['ncells'] < n:", "        if False:", 'H8 off'),
    ("        if r['ncells'] < n:", "        if r['ncells'] != n:", 'H8 strict on a bare pipe in the status'),
    ("    for k, fn in (('rows', check_rows), ('table', check_table), ('header', check_header),",
     "    for k, fn in (('rows', check_rows), ('header', check_header),", 'the table check is not wired into run()'),
    ("            c.drift('header', c.rft_rel, hline(m.start(1)), f'next round Round {nxt}'",
     "            c.drift('header', c.rft_rel, None, f'next round Round {nxt}'", 'H2 loses its line'),
]


def run(text=None):
    B = load(text)
    res = []
    for n, f in KATS:
        with contextlib.redirect_stdout(io.StringIO()):
            ok, d = f(B)
        res.append((n, bool(ok), d))
    return res


def main():
    res = run()
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d[:300]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
            continue
        try:
            r = run(src.replace(a, b))
            dead = not all(ok for _, ok, _ in r)
            t = 'caught  ' if dead else 'SURVIVED'
        except Exception as e:                                   # noqa: BLE001 — a crash proves nothing
            dead, t = False, f'INVALID ({type(e).__name__})'
        caught += dead
        print(f'  {t} {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a backlog-truth header/table KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught '
          f'{caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
