#!/usr/bin/env python3
"""R36 B319 KAT: #fx-coverage, the genesis..tip coverage map on the ledger page (artifacts/src/forensics_section.py
coverage_section, facts from harness/forensics/facts.py coverage_facts) over the newest dataset in forensics/ledger.json.
  K1 every tile x check cell renders as a fact span whose shown state equals the record (derived/coverage.json)
  K2 a pending cell shows the word pending, never 0; no cell shows a number
  K3 the section passes the G30 page check (every span names its file and SHA-256, no untraced number)
  K4 tiles are never summed: the only totals shown are the record's own summary values
  K5 a live page (round >= 36) carries the section and its TOC entry; a closed page (round 35) carries neither
Planted defects: one per condition (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_fx_coverage_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import html, importlib.util, json, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'artifacts/src/forensics_section.py'
FSRC = ROOT / 'harness/forensics/facts.py'
SPAN = re.compile(r'<span class="fxn" data-fx="(cov:[^"]+)" data-src="([^"]*)" data-sha="([^"]*)">([^<]*)</span>')


def load(path, src, tag):
    spec = importlib.util.spec_from_file_location(f'kcov_{tag}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src, str(path), 'exec'), m.__dict__)
    return m


def kats(fs_src, facts_src):
    out = []
    FS = load(SRC, fs_src, 'fs')
    FM = load(FSRC, facts_src, 'fm')
    FS._facts_mod = lambda: FM
    ds = FM.newest_dataset(ROOT)
    F = FM.build(ds, ROOT)
    rec = json.loads((ds / 'derived/coverage.json').read_text())
    sec = FS.coverage_section(F, FM, html.escape)
    cells = {fid: shown for fid, _, _, shown in SPAN.findall(sec) if fid.count(':') == 2 and not fid.endswith((':lo', ':hi'))}
    want = {f'cov:{t["id"]}:{c}': t['cells'][c]['state'] for t in rec['tiles'] for c in rec['checks']}
    out.append(('K1 every cell equals the record', cells == want and len(want) == len(rec['tiles']) * len(rec['checks']),
                (len(cells), len(want), sorted(set(want.items()) ^ set(cells.items()))[:3])))
    npend = sum(1 for v in want.values() if v == 'pending')
    out.append(('K2 pending stays the word', npend > 0 and sum(1 for v in cells.values() if v == 'pending') == npend
                and not any(re.fullmatch(r'[\d,.]+', v) for v in cells.values()), npend))
    p, n = FM.check_page(FM.BEGIN + sec + FM.END, F, need_explorer=False)
    BD = load(ROOT / 'harness/forensics/bounds.py', (ROOT / 'harness/forensics/bounds.py').read_text(), 'bd')
    cl = json.loads((ds / 'derived/classes.json').read_text())
    pb, _ = BD.check_page(BD.BEGIN + sec + BD.END, cl, root=ROOT)
    untraced = [x for x in pb if 'untraced number' in x]
    out.append(('K3 G30 page check over the section', not p and n > len(want) and not F.problems, (p[:3], F.problems[:3])))
    # K6 (R36, the first render of dero-r1-r36.html): inside a class block the section has no untraced number (a column
    # header 'dc2' read as the number 2 under bounds.check_page)
    out.append(('K6 the class-block check finds no untraced number in the section', not untraced, untraced[:3]))
    summ = {fid: shown for fid, _, _, shown in re.findall(r'data-fx="(cov_summary:[^"]+)" data-src="([^"]*)" data-sha="([^"]*)">([^<]*)<', sec)}
    out.append(('K4 summary = the record summary, no other total', summ == {f'cov_summary:{k}': FM.fmt(v) for k, v in rec['summary'].items()}
                and 'cov_total' not in sec and str(sum(t['hi'] - t['lo'] + 1 for t in rec['tiles'])) not in sec.replace(',', ''),
                summ))
    chip = lambda a, b: ''
    live, _, ltoc = FS.section_v2(F, FM, html.escape, chip, rnd=FS.LIVE_ROUND)
    closed, _, ctoc = FS.section_v2(F, FM, html.escape, chip, rnd=35)
    out.append(('K5 live page carries the section and TOC entry', 'id="fx-coverage"' in live and ('#fx-coverage', 'Coverage map') in ltoc,
                'live'))
    out.append(('K5 closed page (r35) unchanged: no section, no TOC entry', 'fx-coverage' not in closed
                and all(a != '#fx-coverage' for a, _ in ctoc), 'closed'))
    return out


MUTANTS = [   # (module, anchor, replacement, why)
    ('fs', "I(E0(c.upper() if re.fullmatch(r\"dc\\d\", c) else c))", 'I(E0(c))', 'K6: the class column labelled dc2 (an untraced 2)'),
    ('fs', "    if rnd >= R36:\n        h.append(coverage_section(F, FM, E0))\n", "    if rnd >= R36:\n        pass\n", 'K5: the section dropped'),
    ('fs', "        toc.insert(2, ('#fx-coverage', 'Coverage map'))\n", "        pass\n", 'K5: the TOC entry dropped'),
    ('fs', "    if rnd >= R36:\n        h.append(coverage_section", "    if True:\n        h.append(coverage_section", 'K5: a closed page changed'),
    ('fs', """                        f'{N(f"cov:{tid}:{c}")}</td>' for c in checks)""",
     """                        f'{N(f"cov:{tid}:{c}") if f[f"cov:{tid}:{c}"]["value"] != "pending" else "0"}</td>' for c in checks)""",
     'K2: pending rendered as 0'),
    ('fm', "            F.add(f'cov:{tid}:{c}', COV, cell.get('state', 'pending'), f'tiles[{tid}].cells.{c}.state')\n",
     "            F.add(f'cov:{tid}:{c}', COV, 'pending' if cell.get('why') else 'done', f'tiles[{tid}].cells.{c}.state')\n",
     'K1: a cell state inferred, not read'),
    ('fm', "        F.add(f'cov_summary:{st}', COV, (cv.get('summary') or {}).get(st, 'pending'), f'summary.{st}')\n",
     "        F.add(f'cov_summary:{st}', COV, sum(1 for t in cv.get('tiles') or [] for x in (t.get('cells') or {}).values() if x.get('state') == st) + (1 if st == 'done' else 0), f'summary.{st}')\n",
     'K4: the summary recounted from the tiles'),
    ('fs', "    summ = ', '.join(f'{N(\"cov_summary:\" + st)} {E0(st)}' for st in (cv.get('states') or []))\n",
     "    summ = ', '.join(f'{N(\"cov_summary:\" + st)} {E0(st)}' for st in (cv.get('states') or [])) + f', {sum(t[\"hi\"] - t[\"lo\"] + 1 for t in cv[\"tiles\"])} heights in all'\n",
     'K3/K4: an untraced summed total'),
]


def main():
    fs0, fm0 = SRC.read_text(), FSRC.read_text()
    res = kats(fs0, fm0)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for mod, a, b, why in MUTANTS:
        src = fs0 if mod == 'fs' else fm0
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            r = kats(src.replace(a, b), fm0) if mod == 'fs' else kats(fs0, src.replace(a, b))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 B319 fx-coverage KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
