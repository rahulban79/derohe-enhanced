#!/usr/bin/env python3
"""test_gt_backlog_sync_r34.py — R34 readiness (W34-1, GT-SYNC): the child rft §7 backlog, its §8.2 tracker and the
game-theory page's #decisions backlog table say the same thing. Until R34 §7 kept each status "as first recorded", so
22+ rows read OPEN while §8.2 called them DONE, and the page copied the stale cells (discovery COH-01, critic CRIT-03).

Offline, read-only, stdlib only. Each KAT parses the rft and the page with its OWN code (no generator code), except
GS3b, which feeds the generator's pure helpers (backlog_rows, status_cell) the rft text and compares their output.

  GS0 §7 is well formed: every GT-B row has 4 cells and a unique id, and every GT-B id the §8.2 tracker names has a §7
      row (the sync enumerates EVERY row, not a hand-picked list: GT-B15 was missed by every discovery agent)
  GS1 a §8.2 row whose evidence starts with DONE needs a §7 status DONE or PARTLY; one that starts with CLOSED needs a §7
      status CLOSED or PARTLY
  GS1b (R36 GT-B157) the other direction: a done-class §7 row the tracker names is DONE / CLOSED / PARTLY there
  GS2 a §7 row whose status is done-class (DONE, FIXED, CONFIRMED, CLOSED, REFUTED) has an evidence anchor: a non-empty
      anchor cell, evidence named in the status or anchor (a W item, a test, a KAT, a record or source path, a decision,
      a section), and every backticked repo path of its anchor cell exists
  GS3 the page the generator renders IN MEMORY from this tree (gen_gametheory.page(); table t-backlog) lists the §7 rows
      in order with the §7 status text (a) and the status word as its pill; the generator's backlog_rows / status_cell reproduce §7 exactly (b); the
      ch-backlog chart counts equal the §7 status words of the GT-B and GT-A rows (c)
Planted defects (each must be caught): GT-B15 flipped back to OPEN; a DONE row's anchor emptied; a page status edited
by hand; the generator rendering every status as 'pending'; the generator reading §8.2 tracker rows as backlog rows; the
generator dropping the status word's pill colour (everything 'pend').
The committed artifacts/dero-enhanced-game-theory.html is NOT read: it is a generated file regenerated once after
merge (python3 -I artifacts/src/gen_gametheory.py; test_gt_page_r33 GP0 then checks it is current), so this KAT holds
on a branch that does not carry the regenerated page. Each generator mutant re-renders the page with the mutant.

  python3 -I harness/kat/test_gt_backlog_sync_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import argparse, html, importlib.util, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RFT = ROOT / 'artifacts/dero-game-theory-rft.md'
GEN = ROOT / 'artifacts/src/gen_gametheory.py'
DONE = ('DONE', 'FIXED', 'CONFIRMED', 'CLOSED', 'REFUTED')
EVID = re.compile(r"`[^`]+`|\bW\d+[a-d]?\b|\bTest[A-Z]\w+|\bKAT [A-Z][\w-]*|\b[\w./-]+\.(?:py|go|bas|json|md)\b|\bD-GT-\d+\b|§\d+(?:\.\d+)?")
HEX = re.compile(r'\b[0-9a-f]{16,64}\b|<member tag>')


def split(l):
    t = l.strip()
    t = t[1:] if t.startswith('|') else t
    t = t[:-1] if t.endswith('|') and not t.endswith('\\|') else t
    return [c.strip().replace('\\|', '|') for c in re.split(r'(?<!\\)\|', t)]


def word(s):
    m = re.match(r'(IN PROGRESS|SIM PRE-FLIGHT PASS|[A-Z]+)\b', s)
    return m.group(1) if m else 'other'


def section(rft, head):
    """the lines of the rft section whose heading starts with `head` (up to the next heading of the same or a higher level)."""
    lv = len(head.split(' ')[0])
    out, on = [], False
    for l in rft.splitlines():
        if l.startswith('#'):
            h = len(l.split(' ')[0])
            if l.startswith(head):
                on = True
                continue
            if on and h <= lv:
                break
        if on:
            out.append(l)
    return out


def sec7(rft, kind='B'):
    return [split(l) for l in section(rft, '## 7.') if l.startswith('| GT-' + kind) and re.match(r'\| GT-' + kind + r'\d+ \|', l)]


def tracker(rft):
    """{GT-B id: evidence cell} of the §8.2 rows whose objective starts with a GT-B id."""
    out = {}
    for l in section(rft, '### 8.2'):
        if l.startswith('| GT-B'):
            c = split(l)
            m = re.match(r'(GT-B\d+)\b', c[0])
            if m and len(c) >= 9:
                # R36 GT-B157: the evidence is EVERY cell from the 9th on: a '|' inside a backticked command
                # (`--hs H | --from-earn-log`) split GT-B11's evidence and c[-1] read its tail ('other')
                out[m.group(1)] = ' | '.join(c[8:])
    return out


def plain(s):
    s = re.sub(r'<span class="ct [^"]*"[^>]*>[^<]*</span>', '', s)
    return html.unescape(re.sub(r'<[^>]+>', '', s)).strip()


def page_rows(h, tid):
    m = re.search(r'<table id="' + re.escape(tid) + r'"[^>]*>(.*?)</table>', h, re.S)
    if not m:
        return None
    body = re.search(r'<tbody>(.*?)</tbody>', m.group(1), re.S)
    return [re.findall(r'<td[^>]*>(.*?)</td>', r, re.S) for r in re.findall(r'<tr>(.*?)</tr>', body.group(1) if body else '', re.S)]


def mask(s):
    return HEX.sub('HEX', s)


# ───────────────────────────── KATs ─────────────────────────────
def gs0(rft, _h, _g):
    rows = sec7(rft)
    ids = [c[0] for c in rows]
    bad = [c[0] for c in rows if len(c) != 4]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    miss = sorted(set(tracker(rft)) - set(ids))
    return not bad and not dup and not miss and len(rows) >= 38, f'{len(rows)} rows; bad cells {bad}; repeated {dup}; tracker ids without a §7 row {miss}'


def gs1(rft, _h, _g):
    st = {c[0]: word(c[2]) for c in sec7(rft)}
    bad = []
    for i, ev in tracker(rft).items():
        w = word(ev)
        if w == 'DONE' and st.get(i) not in ('DONE', 'PARTLY'):
            bad.append(f'{i}: §8.2 DONE, §7 {st.get(i)}')
        if w == 'CLOSED' and st.get(i) not in ('CLOSED', 'PARTLY'):
            bad.append(f'{i}: §8.2 CLOSED, §7 {st.get(i)}')
    return not bad, bad[:5] or f'{len(tracker(rft))} tracker rows agree with §7'


def gs1b(rft, _h, _g):
    """R36 GT-B157: the other direction: a §7 row whose status is done-class and that the §8.2 tracker names must be
    DONE / CLOSED / PARTLY there too (R35-GT32: GT-B13 was DONE in §7 while §8.2 still said CARRIED)."""
    st = {c[0]: word(c[2]) for c in sec7(rft)}
    bad = [f'{i}: §7 {st[i]}, §8.2 {word(ev)}' for i, ev in tracker(rft).items()
           if st.get(i) in DONE and word(ev) not in ('DONE', 'CLOSED', 'PARTLY')]
    return not bad, bad[:5] or 'every done-class §7 row the tracker names is done there too'


def gs2(rft, _h, _g):
    bad = []
    for c in sec7(rft):
        if word(c[2]) not in DONE:
            continue
        an = c[3].strip()
        if an in ('', '—', '-'):
            bad.append(f'{c[0]}: no anchor')
            continue
        if not EVID.search(c[2] + ' ' + an):
            bad.append(f'{c[0]}: no evidence named')
        for b in re.findall(r'`([^`]+)`', an):
            path = b.split()[0].split(':')[0]
            if '/' in path and not re.search(r'[*<>{}]', path) and not path.startswith(('~', 'public')) and not (ROOT / path).exists():
                bad.append(f'{c[0]}: anchor path {path} does not exist')
    return not bad, bad[:5] or 'every done-class row names its evidence'


def gs3(rft, h, g):
    want = [(c[0], c[2]) for c in sec7(rft)]
    bad = []
    rows = page_rows(h, 't-backlog')
    if rows is None:
        return False, 'the page has no t-backlog table'
    got = [(plain(r[0]), plain(r[2])) for r in rows if len(r) >= 3]
    if [i for i, _ in got] != [i for i, _ in want]:
        bad.append(f'(a) page ids {[i for i, _ in got][:6]}.. vs §7 {[i for i, _ in want][:6]}..')
    for (i, s), (_, p) in zip(want, got):
        if mask(s) != mask(p):
            bad.append(f'(a) {i}: page {p[:50]!r} vs §7 {s[:50]!r}')
    for r, (i, s) in zip(rows, want):
        pm = re.match(r'\s*<span class="st (\w+)">([^<]*)</span>', r[2])
        w = word(s)
        cls = 'ok' if w in DONE else ('no' if w == 'OPEN' else 'pend')
        if w != 'other' and (not pm or pm.group(2) != w or pm.group(1) != cls):
            bad.append(f'(a) {i}: pill {pm.groups() if pm else None} vs {w}/{cls}')
    gr = g.backlog_rows(rft)
    if [(x[1], x[3]) for x in gr] != want:
        bad.append(f'(b) generator backlog_rows gives {len(gr)} rows, §7 has {len(want)}')
    for i, s in want:
        cell, w = g.status_cell(s), word(s)
        pm = re.match(r'<span class="st (\w+)">', cell)
        cls = 'ok' if w in DONE else ('no' if w == 'OPEN' else 'pend')
        if mask(plain(cell)) != mask(s) or (w != 'other' and (not pm or pm.group(1) != cls)):
            bad.append(f'(b) {i}: status_cell text or pill differs')
            break
    ch = page_rows(h, 'ch-backlog-tbl') or []
    cnt = {}
    for c in sec7(rft, 'B') + sec7(rft, 'A'):
        cnt[word(c[2])] = cnt.get(word(c[2]), 0) + 1
    got_c = {plain(r[0]): int(float(plain(r[1]).replace(',', '').split()[0])) for r in ch if len(r) >= 2}
    if got_c != cnt:
        bad.append(f'(c) chart {got_c} vs §7 {cnt}')
    return not bad, bad[:4] or f'{len(want)} rows: page = §7 = generator'


KATS = [('GS0', gs0), ('GS1', gs1), ('GS1b', gs1b), ('GS2', gs2), ('GS3', gs3)]


def load_gen(src_text=None):
    spec = importlib.util.spec_from_file_location('gen_gametheory_gs', GEN)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        m.__file__ = str(GEN)
        exec(compile(src_text, str(GEN), 'exec'), m.__dict__)
    return m


def render(g):
    """the page the generator g would write, built in memory (no file is written)."""
    return g.page(argparse.Namespace(sim_report=None, check=False))


def run(rft, h, g):
    out = []
    for n, f in KATS:
        try:
            ok, d = f(rft, h, g)
        except Exception as e:                                   # noqa: BLE001 — a crash is a failure
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((n, bool(ok), d))
    return out


# (target, find, replace, why): the find text must occur exactly once in the target
MUTANTS = [
    ('rft', None, 'GT-B15', 'GT-B15 flipped back to OPEN (GS1)'),
    ('rft', None, 'GT-B7-anchor', 'a DONE row loses its anchor (GS2)'),
    ('rft', None, 'GT-B13-tracker', 'R36: §7 DONE while the §8.2 tracker says CARRIED, a one-way mismatch (GS1b)'),
    ('page', None, 'GT-B13', 'a page status edited by hand (GS3a)'),
    ('gen', "    return f'<span class=\"st {status_class(w)}\">{E(w)}</span>{E(s[len(w):])}'",
     "    return '<span class=\"st pend\">pending</span>'", 'the generator renders every status as pending (GS3a/b)'),
    ('gen', "        if in7 and l.startswith('| GT-' + kind):\n            c = cells(l)\n            if re.fullmatch(r'GT-' + kind + r'\\d+', c[0]) and len(c) >= 4:",
     "        if l.startswith('| GT-' + kind):\n            c = cells(l)\n            if c[0].startswith('GT-' + kind) and len(c) >= 4:",
     'the generator reads §8.2 tracker rows as backlog rows (GS3b)'),
    ('gen', "    return 'ok' if word in DONE_WORDS else ('no' if word == 'OPEN' else 'pend')", "    return 'pend'",
     'the generator drops the status colour (GS3a)'),
]


def row_edit(text, rid, fn):
    out, done = [], 0
    for l in text.split('\n'):
        if l.startswith(f'| {rid} |') and not done:
            c = split(l)
            l = '| ' + ' | '.join(fn(c)) + ' |'
            done = 1
        out.append(l)
    return '\n'.join(out), done


def mutate(kind, a, b, rft, h, src):
    if kind == 'rft' and b == 'GT-B15':
        r, ok = row_edit(rft, 'GT-B15', lambda c: [c[0], c[1], 'OPEN', c[3]])
        return (r, h, src) if ok else None
    if kind == 'rft' and b == 'GT-B7-anchor':
        r, ok = row_edit(rft, 'GT-B7', lambda c: [c[0], c[1], 'DONE', '—'])
        return (r, h, src) if ok else None
    if kind == 'rft' and b == 'GT-B13-tracker':
        out, done = [], 0
        on = False
        for l in rft.split('\n'):
            if l.startswith('### 8.2'):
                on = True
            elif l.startswith('#'):
                on = on and not l.startswith(('## ', '### '))
            if on and not done and re.match(r'\| GT-B13\b', l):
                c = split(l)
                c[8:] = ['CARRIED (planted one-way mismatch)']
                l = '| ' + ' | '.join(c) + ' |'
                done = 1
            out.append(l)
        return ('\n'.join(out), h, src) if done else None
    if kind == 'page':
        m = re.search(r'(<tr><td>GT-B13</td>.*?<span class="st \w+">)([^<]*)(</span>)', h, re.S)
        return (rft, h[:m.start(2)] + 'OPEN' + h[m.end(2):], src) if m else None
    if src.count(a) != 1:
        return None
    return rft, h, src.replace(a, b)


def main():
    rft, src = RFT.read_text(encoding='utf-8'), GEN.read_text(encoding='utf-8')
    g = load_gen()
    h = render(g)
    res = run(rft, h, g)
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d}")
    caught = 0
    for kind, a, b, why in MUTANTS:
        mt = mutate(kind, a, b, rft, h, src)
        if mt is None:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        r2, h2, s2 = mt
        if s2 == src:
            r = run(r2, h2, g)
        else:
            gm = load_gen(s2)
            try:
                hm = render(gm)
            except Exception as e:                               # noqa: BLE001 — a mutant that cannot render is caught
                hm = f'render failed: {type(e).__name__}'
            r = run(r2, hm, gm)
        dead = not all(ok for _, ok, _ in r)
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}" + (f"  [{','.join(n for n, ok, _ in r if not ok)}]" if dead else ''))
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 gt-backlog-sync KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
