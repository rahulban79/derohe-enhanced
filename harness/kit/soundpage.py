"""soundpage.py — r25: the soundness review is a per-round page, like the ledger (artifacts/dero-rft.md §0.6, §6 step 13).

Until R25 every tool named one fixed page, artifacts/dero-soundness-r23.html. From R25 each round writes its own
review page, artifacts/dero-soundness-<round>.html, where <round> is harness/round.json `current`; earlier pages stay
unchanged as history (old ledger pages link them and must keep regenerating byte-exact). Every harness tool that needs
the soundness page asks this module, so no tool can keep pointing at a stale round:

  name(root)          'dero-soundness-<current>.html'  (raises ValueError when the registry has no current round)
  rel(root)           'artifacts/' + name(root)
  history(root)       the other dero-soundness-r*.html pages under artifacts/, oldest first (historic, not gated)
  page_round(fname)   'r25' for 'dero-soundness-r25.html', else None

Pure except the reads of harness/round.json and the artifacts/ listing. KAT: harness/kat/test_soundpage_r25.py.

r26 (forensics-frontend2, rft §0.8.9 "Where it shows", B114): the generator of the page's section "What can be known:
defect classes and bounds" (between <!--known:begin--> and <!--known:end-->, never hand-edited):

  known_section(root)       (html, claim entries): the class x {detectable per tx, amount observable, bound, present now}
                            matrix (a class block, G31), the DC2-present headline (G32), the missing-invariant
                            certificate and the rules; every number is a dataset fact span (G30) or a class figure
  write_known(root)         splices it into the current round's page (before the first dossier on first use) and
                            replaces the `known-*` entries of harness/loop/SOUNDNESS_CLAIMS.json (G22: one entry per unit)
  python3 -I harness/kit/soundpage.py --write-known | --check-known      (exit 0 · 3 the page section is stale)
KAT: harness/kat/test_forensics_frontend2_r26.py (FE6-FE8).

r27 (artifacts, rft §0.6): the page states when its round was MEASURED. Until R26 the only date-bearing record on it was
the G22 record (SOUNDNESS_LAST.json `run`, the implementation pipeline), so a reader could not tell an implemented round
from a measured one. One generated line, between <!--measured:begin--> and <!--measured:end--> at the end of the page
header, is read from harness/round.json (the current round's status and its 'MEASURED live <date>' evidence):

  measured_text(entry)      the sentence for one registry round entry (pending until the status is measured). Pure.
  measured_block(root)      the marked <p data-measured> block of the current round
  write_measured(root)      splices it into the page and replaces the `measured-*` entry of SOUNDNESS_CLAIMS.json
  python3 -I harness/kit/soundpage.py --write-measured | --check-measured     (exit 0 · 3 the line is stale)
G22 (harness/soundness.py) fails while the page lacks the current block. KAT: harness/kat/test_artifacts_memory_r27.py.

r34 (child rft §7 GT-B52, parent B118 precedent): the round-open step. Until R34 the current round's page was created
by hand when a round opened (a8674605 copied dero-soundness-r33.html to -r34 and edited the title and the claim
registry by hand). open_page() does it from the newest EARLIER round's page:

  open_page(root)           (created?, page rel, source page name): when artifacts/dero-soundness-<current>.html is
                            missing, copy the newest earlier round's page, retitle it (<title> and the
                            head-dero-soundness-review claim), point SOUNDNESS_CLAIMS.json `page` at it, then write the
                            generated blocks and the measured line (write_gen, write_measured); on any failure the new
                            page and the claim registry are restored (nothing half-opened). An existing page is never
                            touched (False).
  python3 -I harness/kit/soundpage.py --open      (exit 0 opened or already there · 2 no earlier page / a step failed)
  python3 -I harness/kit/soundpage.py --check-open   (exit 0 the page exists · 3 missing; harness/kit/regenclose.py)
Run by harness/pipeline/regen_round.py --apply (pre step; the regeneration a round opens with, rft §6 step 3a) and by
the pipeline's S7 before --check-gen. KAT: harness/kat/test_regen_close_r34.py RC1-RC3.
"""
import hashlib, html, importlib.util, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RX = re.compile(r'^dero-soundness-(r\d+[a-z]?)\.html$')


def current(root=ROOT):
    reg = json.loads((Path(root) / 'harness/round.json').read_text())
    cur = reg.get('current') if isinstance(reg, dict) else None
    if not isinstance(cur, str) or not re.fullmatch(r'r\d+[a-z]?', cur):
        raise ValueError(f'harness/round.json has no usable current round: {cur!r}')
    return cur


def name(root=ROOT):
    return f'dero-soundness-{current(root)}.html'


def rel(root=ROOT):
    return 'artifacts/' + name(root)


def page_round(fname):
    m = RX.match(Path(fname).name)
    return m.group(1) if m else None


def _key(r):
    m = re.match(r'r(\d+)([a-z]?)', r)
    return (int(m.group(1)), m.group(2))


def history(root=ROOT):
    cur = name(root)
    pages = [p.name for p in (Path(root) / 'artifacts').glob('dero-soundness-r*.html') if page_round(p.name) and p.name != cur]
    return sorted(pages, key=lambda n: _key(page_round(n)))



# ───────────────────────────── r26: the generated "What can be known" section ─────────────────────────────
KN_BEGIN, KN_END = '<!--known:begin-->', '<!--known:end-->'
KNOWN_ID = 'known-'
CLAIMS = 'harness/loop/SOUNDNESS_CLAIMS.json'


def _load(root, rel, tag):
    sp = importlib.util.spec_from_file_location(f'{tag}_for_soundpage_{len(sys.modules)}', Path(root) / rel)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def known_section(root=ROOT):
    """(html, [claim entries]) of the section, read from the newest dataset (v2 or later); raises when none is readable"""
    root = Path(root)
    FM = _load(root, 'harness/forensics/facts.py', 'facts')
    FS = _load(root, 'artifacts/src/forensics_section.py', 'fxsection')
    SN = _load(root, 'harness/soundness.py', 'soundness')
    F = FM.build(FM.newest_dataset(root), root)
    if not FM.is_v2(F.m):
        raise ValueError(f'{F.ds.name} is not a dataset with defect classes (manifest version 2)')
    if F.problems:
        raise ValueError(f'{F.ds.name}: {F.problems[0]}')
    N, C, I, figs = FS.renderers(F, FM, html.escape)
    B = lambda fid: f'<span class="fxbound">{N(fid)}</span>'
    h = [KN_BEGIN, '<section class="dossier" id="known">',
         f'<div class="dhead"><span class="pill" style="background:var(--bad)">Dataset {N("dataset")}</span>'
         '<h2>What can be known: defect classes and bounds</h2></div>',
         f'<p data-fc-headline="dc2-present"><b>Still open now:</b> {N("cl_headline")}</p>',
         '<p>Three defect classes are kept apart in every figure, and each figure names its class, scope, coverage and bound. '
         f'The figures below are read from the forensic dataset <code>forensics/{N("dataset")}</code> (manifest '
         f'<code>{N("manifest_sha256")}</code>); hover a number for its file and SHA-256.</p>',
         KN_BEGIN.replace('known', 'classes'),
         '<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">'
         '<thead><tr><th style="text-align:left">Class</th><th style="text-align:left">Detectable per transaction</th>'
         '<th style="text-align:left">Amount observable</th><th style="text-align:left">Bound</th>'
         '<th style="text-align:left">Present in the current code</th></tr></thead><tbody>',
         f'<tr><td>DC1 duplication ladder</td><td>yes: the structural facts of the {N("table_entries")} table TXIDs, '
         f'{N("bodies_raw")} bodies RAW</td><td>DC1-obs {C("dc1-obs-coverage")} of {N("clf:dc1-obs-coverage:den")}; '
         f'{N("cl_dc1_pending")} DC1-pending</td><td>{B("clf:dc1-obs-coverage:bound")}; amounts {C("dc1-obs-amount")}</td>'
         f'<td>{N("pr:DC1:HEAD:admits")} (closures {N("pr:DC1:HEAD:closures")} of {N("pr:DC1:HEAD:closures_total")})</td></tr>',
         f'<tr><td>DC2 proof soundness</td><td>no: {N("fq:FQ5:status")}</td><td>no</td>'
         f'<td>{B("clf:dc2-created-value:bound")}: {C("dc2-created-value")} over {N("clf:dc2-created-value:scope")}</td>'
         f'<td>{N("pr:DC2:HEAD:admits")} at the round head, {N("pr:DC2:Release153:admits")} at Release153, '
         f'{N("pr:DC2:DeroHE:admits")} at the genesis-era tag</td></tr>',
         f'<tr><td>DC3 public-value identities</td><td>yes: public fields</td><td>yes</td>'
         f'<td>{B("clf:dc3-window-emission:bound")}: window emission {C("dc3-window-emission")}; fees {C("dc3-window-fees")} '
         f'({B("clf:dc3-window-fees:bound")} in the class file; the audit&rsquo;s own sum over dataset v2 is '
         f'{N("v:V2-FEES:fig:v2-window-fees")}, {N("v:V2-FEES:fig:v2-window-fees:bound")}, challenge D2-19 '
         f'{N("ch:D2-19:result")})</td><td>{N("pr:DC3:HEAD:admits")}</td></tr>',
         f'<tr><td>DC0 outside every class</td><td>yes</td><td>not applicable</td><td>{B("clf:dc0-window-duplicates:bound")}: '
         f'{C("dc0-window-duplicates")}</td><td>not applicable</td></tr>',
         '</tbody></table></div>', KN_END.replace('known', 'classes'),
         '<div class="cols"><div class="box o"><h3>The missing-invariant certificate</h3><ul>',
         f'<li>{N("q2_question")} <b>{N("q2_answer")}</b> ({N("q2_anchors_ok")} of {N("q2_anchors")} code anchors re-read).</li>',
         f'<li>{N("q3_question")} <b>{N("q3_answer")}</b>.</li>',
         f'<li>Missing invariant: {N("q3_missing")}.</li>',
         f'<li>Shown absent by: {N("q3_shown_by")}.</li>',
         f'<li>Consequence: {N("q3_consequence")}.</li>',
         '</ul></div><div class="box"><h3>Rules on this page and the ledger</h3><ul>',
         '<li>A fixed path is not a restored supply: a fix status says that a code path admits no new cases; it changes no '
         'historical grade.</li>',
         '<li>An unknown is pending, never zero: an undecidable quantity shows as unbounded or pending.</li>',
         f'<li>A historical replay is not a current-state proof: the node replay of {N("mr_added")} blocks ends at our own '
         f'state root ({N("mr_end_match")}), which shows our state is consistent with the blocks it accepted and nothing about '
         'hidden amounts.</li>',
         '</ul></div></div>',
         '<p class="src">Generated by harness/kit/soundpage.py from the dataset files, never hand-edited; every figure is traced '
         'by gate G30 and every class figure by gates G31 and G32. The full sections are on the ledger page.</p>',
         '</section>', KN_END]
    out = '\n'.join(h)
    msha = F.facts['manifest_sha256']['value']
    entries, seen = [], set()
    for kind, u in SN.page_units(out):
        if u in seen:
            continue
        seen.add(u)
        entries.append({'id': f'{KNOWN_ID}{len(entries) + 1:02d}', 'kind': 'record', 'match': u, 'exact': True,
                        'source': (f'generated by harness/kit/soundpage.py known_section() from forensics/{F.ds.name} (manifest '
                                   f'{msha[:16]}); each figure is a data-src/data-sha span re-checked by gate G30, each class '
                                   'figure by G31/G32 against derived/classes.json')})
    return out, entries


def splice(page, section):
    """the page with its known block replaced (or inserted before the first dossier section on first use)"""
    if KN_BEGIN in page and KN_END in page:
        return page[:page.index(KN_BEGIN)] + section + page[page.index(KN_END) + len(KN_END):]
    i = page.find('<section class="dossier"')
    if i < 0:
        raise ValueError('no dossier section to insert the known block before')
    return page[:i] + section + '\n\n' + page[i:]


def merge_claims(reg, entries):
    reg = dict(reg)
    reg['claims'] = [c for c in reg.get('claims', []) if not str(c.get('id', '')).startswith(KNOWN_ID)] + entries
    return reg


def write_known(root=ROOT, check=False):
    """(changed, page rel): splice the section into the current page and refresh the known-* claim entries;
    check=True only compares (a stale section is a difference)"""
    root = Path(root)
    sec, ent = known_section(root)
    pp = root / rel(root)
    old = pp.read_text()
    new = splice(old, sec)
    cp = root / CLAIMS
    reg = json.loads(cp.read_text())
    reg2 = merge_claims(reg, ent)
    changed = new != old or reg2 != reg
    if not check and changed:
        pp.write_text(new)
        cp.write_text(json.dumps(reg2, indent=1, ensure_ascii=False) + '\n')
    return changed, rel(root)


# ───────────────────────────── R36 B400: the inflation-window forensics section ─────────────────────────────
# (R36 pre-HF3 VIS: every record, one block per window, see infwin_records; one record renders as before.)
# The newest harness/runtime/inflation_window_*.json record (harness/forensics/inflation_window_r36.py derive) is
# rendered by that tool's render() and spliced between IW_BEGIN and IW_END, right after the "What can be known" block
# (the forensics part of the page); its units become infwin-* claim entries (G22) sourced to the record and its SHA-256.
# No record: no section (the page is unchanged). Entry order: before the first gen-/measured-/known- entry, so the
# other three writers' checks stay current after this one writes (and this one's after theirs).
IW_BEGIN, IW_END = '<!--infwin-sec:begin-->', '<!--infwin-sec:end-->'
INFWIN_ID = 'infwin-'
INFWIN_GLOB = 'harness/runtime/inflation_window_*.json'


def infwin_record(root=ROOT):
    """the newest inflation-window record path (by name: the window dates sort), or None"""
    fs = sorted(Path(root).glob(INFWIN_GLOB))
    return fs[-1] if fs else None


def _iw_key(rec, name):
    """the window a record covers: its heights (h0, h1), else its dates (from, to); a record that names neither pair in
    full is its own window (keyed by its file name), so two such records never collide and drop one another (pure)"""
    w = rec['window']
    if w.get('h0') is not None and w.get('h1') is not None:
        return ('h', str(w['h0']), str(w['h1']))
    if w.get('from_utc') and w.get('to_utc'):
        return ('d', str(w['from_utc']), str(w['to_utc']))
    return ('f', str(name))


def _iw_order(item):
    p, rec, err = item
    w = (rec or {}).get('window') or {}
    h0 = w.get('h0')
    return (0, h0, '', p.name) if isinstance(h0, int) else (1, 0, str(w.get('from_utc', '')), p.name)


def infwin_records(root=ROOT):
    """R36 (pre-HF3 VIS): EVERY inflation-window record, one per window (rendering only the newest by file name hid an
    older window once a second record existed). For one window the newest file (by name) wins; an unreadable record
    stays listed with its error (rendered as pending, never dropped). [(path, record or None, error or None)] ordered by
    the window start."""
    out = {}
    for p in sorted(Path(root).glob(INFWIN_GLOB)):
        try:
            rec = json.loads(p.read_text())
            out[_iw_key(rec, p.name)] = (p, rec, None)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            out[('x', p.name)] = (p, None, type(e).__name__)
    return sorted(out.values(), key=_iw_order)


def _iw_one(IW, root, p, rec, err):
    """(html, rel, sha16) of one window's block inside a multi-window section"""
    rel_rp = p.relative_to(root).as_posix()
    dig = hashlib.sha256(p.read_bytes()).hexdigest()
    w = (rec or {}).get('window') or {}
    if rec is None:
        body = f'<p class="pending">This record could not be read ({html.escape(err)}): pending.</p>'
    else:
        try:
            body = IW.render(rec)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
            body = (f'<p class="pending">This record is not in the shape inflation_window_r36.py renders '
                    f'({html.escape(type(e).__name__)} {html.escape(str(e)[:60])}): pending.</p>')
    span = (f'heights {w["h0"]:,}..{w["h1"]:,}' if isinstance(w.get('h0'), int) and isinstance(w.get('h1'), int) else 'heights pending')
    when = (f'{w["from_utc"]} to {w["to_utc"]} (UTC), ' if w.get('from_utc') and w.get('to_utc') else '')
    slug = re.sub(r'[^0-9A-Za-z]+', '-', f'{w.get("h0", "")}-{w.get("h1", "")}-{p.stem}').strip('-')
    out = '\n'.join([f'<div class="iwrec" id="inflation-window-{html.escape(slug)}">',
                      f'<h3>Window {html.escape(when + span)}</h3>', body,
                      f'<p class="src">From <code>{html.escape(rel_rp)}</code> (SHA-256 <code>{dig[:16]}</code>).</p>', '</div>'])
    return out, rel_rp, dig[:16]


def _iw_count(recs):
    """the section header's count: readable windows and unreadable records named apart, singular for one (pure)"""
    n, bad = sum(r[1] is not None for r in recs), sum(r[1] is None for r in recs)
    parts = ([f'{n} window' + ('' if n == 1 else 's')] if n else []) + \
            ([f'{bad} unreadable record' + ('' if bad == 1 else 's') + ' (pending)'] if bad else [])
    return ', '.join(parts)


def infwin_section(root=ROOT):
    """(html, [claim entries]) or (None, []) when there is no record. One record: the R36 B400 section byte for byte;
    several windows: one block per window (infwin_records), each sourced to its own record."""
    root = Path(root)
    recs = infwin_records(root)
    if not recs:
        return None, []
    IW = _load(root, 'harness/forensics/inflation_window_r36.py', 'infwin')
    SN = _load(root, 'harness/soundness.py', 'soundness')
    one = recs[0][1] if len(recs) == 1 else None
    if one is not None and isinstance(one.get('window'), dict) and one['window'].get('from_utc') and one['window'].get('to_utc'):
        rp, rec = recs[0][0], recs[0][1]
        w = rec['window']
        rel_rp = rp.relative_to(root).as_posix()
        dig = hashlib.sha256(rp.read_bytes()).hexdigest()
        out = '\n'.join([IW_BEGIN, '<section class="dossier" id="inflation-window">',
                         '<div class="dhead"><span class="pill" style="background:var(--bad)">Forensics</span>'
                         f'<h2>Inflation-window forensics: {html.escape(w["from_utc"])} to {html.escape(w["to_utc"])} (UTC)</h2></div>',
                         '<p>Reports of DERO inflation in this window were tested against our own three nodes (read-only) with two '
                         'independent implementations of every formula. Public values are decidable; amounts inside encrypted '
                         'transfers are not, for any node (rft §0.8.2).</p>',
                         IW.render(rec),
                         f'<p class="src">Generated by harness/kit/soundpage.py from <code>{html.escape(rel_rp)}</code> (SHA-256 '
                         f'<code>{dig[:16]}</code>), written by harness/forensics/inflation_window_r36.py; never hand-edited.</p>',
                         '</section>', IW_END])
        entries = []
        for kind, u in SN.page_units(out):
            entries.append({'id': f'{INFWIN_ID}{len(entries) + 1:02d}', 'kind': 'record', 'match': u, 'exact': True,
                            'source': f'generated by harness/kit/soundpage.py infwin_section() from {rel_rp} (SHA-256 {dig[:16]})'})
        return out, entries
    blocks = [_iw_one(IW, root, *r) for r in recs]
    out = '\n'.join([IW_BEGIN, '<section class="dossier" id="inflation-window">',
                     '<div class="dhead"><span class="pill" style="background:var(--bad)">Forensics</span>'
                     f'<h2>Inflation-window forensics: {_iw_count(recs)}</h2></div>',
                     '<p>Reports of DERO inflation were tested window by window against the chain (read-only) with two '
                     'independent implementations of every formula. Public values are decidable; amounts inside encrypted '
                     'transfers are not, for any node (rft §0.8.2).</p>']
                    + [b for b, _, _ in blocks]
                    + ['<p class="src">Generated by harness/kit/soundpage.py from every <code>harness/runtime/inflation_window_*.json</code> '
                       'record (one block per window), written by harness/forensics/inflation_window_r36.py; never hand-edited.</p>',
                       '</section>', IW_END])
    own = [({u for _, u in SN.page_units(b)}, rel, d) for b, rel, d in blocks]
    every = '; '.join(f'{rel} (SHA-256 {d})' for _, rel, d in blocks)
    entries = []
    for kind, u in SN.page_units(out):
        src = next((f'{rel} (SHA-256 {d})' for us, rel, d in own if u in us), every)
        entries.append({'id': f'{INFWIN_ID}{len(entries) + 1:02d}', 'kind': 'record', 'match': u, 'exact': True,
                        'source': f'generated by harness/kit/soundpage.py infwin_section() from {src}'})
    return out, entries


def splice_infwin(page, section):
    """the page with its infwin block replaced, or inserted right after the known block (first use)"""
    if IW_BEGIN in page and IW_END in page:
        return page[:page.index(IW_BEGIN)] + section + page[page.index(IW_END) + len(IW_END):]
    if KN_END not in page:
        raise ValueError('no known block to place the inflation-window section after')
    i = page.index(KN_END) + len(KN_END)
    return page[:i] + '\n\n' + section + page[i:]


def merge_infwin(reg, entries):
    reg = dict(reg)
    keep = [c for c in reg.get('claims', []) if not str(c.get('id', '')).startswith(INFWIN_ID)]
    at = next((i for i, c in enumerate(keep) if str(c.get('id', '')).startswith((GEN_ID, MEASURED_ID, KNOWN_ID))), len(keep))
    reg['claims'] = keep[:at] + entries + keep[at:]
    return reg


def write_infwin(root=ROOT, check=False):
    """(changed, page rel): splice the inflation-window section and refresh the infwin-* entries; no record: unchanged"""
    root = Path(root)
    sec, ent = infwin_section(root)
    if sec is None:
        return False, rel(root)
    pp = root / rel(root)
    old = pp.read_text()
    new = splice_infwin(old, sec)
    cp = root / CLAIMS
    reg = json.loads(cp.read_text())
    reg2 = merge_infwin(reg, ent)
    changed = new != old or reg2 != reg
    if not check and changed:
        pp.write_text(new)
        cp.write_text(json.dumps(reg2, indent=1, ensure_ascii=False) + '\n')
    return changed, rel(root)


# ───────────────────────────── r27: the generated "measured" line ─────────────────────────────
MS_BEGIN, MS_END = '<!--measured:begin-->', '<!--measured:end-->'
MEASURED_ID = 'measured-'
MEASURED_RX = re.compile(r'MEASURED live (\d{4}-\d{2}-\d{2})')


def measured_text(entry):
    """the measured sentence of one harness/round.json round entry. Pure."""
    rid = str(entry.get('id', '?'))
    st = entry.get('status', 'pending')
    rec = entry.get('pipeline_full', 'pending')
    if st == 'measured':
        m = MEASURED_RX.search(str(entry.get('evidence', '')))
        when = f'live on {m.group(1)}' if m else 'on a date the registry does not state (pending)'
        return (f'Measured: {rid.upper()} was measured {when} on the installed build (harness/round.json {rid}, status '
                f'measured); the implementation record is {rec}.')
    return (f'Measured: pending. harness/round.json has {rid} at status {st}; a round is measured on the installed and '
            f'restarted build, after its implementation record ({rec}).')


def measured_block(root=ROOT):
    root = Path(root)
    cur = current(root)
    reg = json.loads((root / 'harness/round.json').read_text())
    entry = next((r for r in reg.get('rounds', []) if r.get('id') == cur), {'id': cur})
    return f'{MS_BEGIN}<p class="measured" data-measured="{html.escape(cur)}">{html.escape(measured_text(entry))}</p>{MS_END}'


def splice_measured(page, block):
    """the page with its measured block replaced (or inserted before the first </header> on first use)"""
    if MS_BEGIN in page and MS_END in page:
        return page[:page.index(MS_BEGIN)] + block + page[page.index(MS_END) + len(MS_END):]
    i = page.find('</header>')
    if i < 0:
        raise ValueError('no </header> to insert the measured line before')
    return page[:i] + '  ' + block + '\n' + page[i:]


def measured_entry(root=ROOT):
    blk = measured_block(root)
    text = html.unescape(re.sub(r'<[^>]+>', '', blk))
    return {'id': f'{MEASURED_ID}01', 'kind': 'record', 'match': text, 'exact': True,
            'source': (f'generated by harness/kit/soundpage.py measured_block() from harness/round.json rounds[{current(root)}] '
                       '(status and the MEASURED live <date> evidence)')}


def write_measured(root=ROOT, check=False):
    """(changed, page rel): splice the measured line into the current page and refresh the measured-* claim entry"""
    root = Path(root)
    pp = root / rel(root)
    old = pp.read_text()
    new = splice_measured(old, measured_block(root))
    cp = root / CLAIMS
    reg = json.loads(cp.read_text())
    reg2 = dict(reg)
    # the entry goes before the known-* entries: merge_claims keeps every other entry in order and appends known-*, so
    # both writers leave the other's order unchanged (write_known's check stays 'current' after a write_measured)
    rest = [c for c in reg.get('claims', []) if not str(c.get('id', '')).startswith(MEASURED_ID)]
    kn = [c for c in rest if str(c.get('id', '')).startswith(KNOWN_ID)]
    reg2['claims'] = [c for c in rest if c not in kn] + [measured_entry(root)] + kn
    changed = new != old or reg2 != reg
    if not check and changed:
        pp.write_text(new)
        cp.write_text(json.dumps(reg2, indent=1, ensure_ascii=False) + '\n')
    return changed, rel(root)


# ---------------------------------------------------------------- r30 (B225): the page's record blocks, generated
# Until R30 the header, section 0, the live tiles, the release list and the footer link were hand-typed: the r30 page
# opened with 'the Round 29 review is carried forward', 'What Round 28 re-checked', G13 '7 files' (the guard record
# lists 9), live tiles from 2026-10-30 and a footer link to dero-r1-r28.html. Each block below is computed from its
# records and spliced between <!--gen:<name>:begin--> and <!--gen:<name>:end-->; its claim entries carry `number`
# backings (G22, B226), so a block left behind by its record FAILS G22.
GEN_ID = 'gen-'


def _gen_wrap(name, inner):
    return f'<!--gen:{name}:begin-->{inner}<!--gen:{name}:end-->'


def _reg(root):
    return json.loads((Path(root) / 'harness/round.json').read_text())


def newest_measured(reg):
    """the newest registry round entry whose status is measured or shipped (None when none). Pure."""
    ms = [r for r in reg.get('rounds', []) if r.get('status') in ('measured', 'shipped')]
    return ms[-1] if ms else None


def guard_classes(guard):
    """{'logging-only': n, 'build-metadata': n, 'constructs': n, 'helper': n} of CONSENSUS_GUARD.json files[].verdict.
    Pure."""
    out = {'logging-only': 0, 'build-metadata': 0, 'constructs': 0, 'helper': 0}
    for f in guard.get('files') or []:
        v = str(f.get('verdict', ''))
        k = ('constructs' if '+' in v else 'build-metadata' if v.startswith('build-metadata') else
             'helper' if v.startswith('helper') else 'logging-only' if v == 'logging-only' else None)
        if k:
            out[k] += 1
    return out


def _r30s(root):
    return _load(Path(root), 'artifacts/src/r30_section.py', 'r30s')


def _ent(eid, text, source, numbers, kind='record'):
    return {'id': GEN_ID + eid, 'kind': kind, 'match': text, 'exact': True, 'source': source, 'backing': numbers}


def _txt(h):
    """a block's text as G22 cuts it into a unit (a tag boundary reads as a space). Pure."""
    return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', h))).strip()


def _ev_field(root, run, stage, field):
    """the field of the last non-START/INFO event of `stage` in harness/loop/runs/<run>.jsonl, as recorded (None when
    absent)."""
    try:
        ev = [json.loads(l) for l in (Path(root) / f'harness/loop/runs/{run}.jsonl').read_text().splitlines() if l.strip()]
    except (OSError, ValueError):
        return None
    xs = [e for e in ev if e.get('stage') == stage and e.get('status') not in ('START', 'INFO')]
    return xs[-1].get(field) if xs else None


def project_backing(root, P):
    """r30 B261: the number backing of the closing project-only run, or [] while that run is pending (the newest
    measured round has no project-only record yet: the sentence then says 'pending' and anchors nothing — an anchor to
    harness/loop/runs/pending.jsonl is a fabricated path, and LP8 failed on it). Pure apart from the record read."""
    run = str((P or {}).get('project_run', 'pending'))
    # pending, a missing record, or a project FAIL at a step (no 'kats' field; r30 run 5): _ev_field is None
    want = _ev_field(root, run, 'project', 'kats') if run not in ('', 'pending') else None
    if want is None:
        return []
    return [{'type': 'number', 'file': f'harness/loop/runs/{run}.jsonl', 'key': 'stage=project.kats', 'want': want}]


def status_word(entry):
    """r31 (B273): the page's word for a registry round status (in-progress -> 'in progress'); 'pending' when absent. Pure."""
    st = (entry or {}).get('status') or 'pending'
    return {'in-progress': 'in progress'}.get(st, st)


def span(a, b, one='R{a}', many='R{a}–R{b}'):
    """r31 (B273): a round range that reads 'R30' (not 'R30–R30') when both ends are the same round. Pure."""
    return (one if str(a) == str(b) else many).format(a=a, b=b)


TITLE_TAIL = 'inflation, double-spend and range proofs, re-verified'


def gen_blocks(root=ROOT):
    """[(name, html, entries)] of the generated record blocks of the current page. Reads harness/round.json,
    harness/loop/CONSENSUS_GUARD.json, the pipeline records, forensics/ledger.json, the newest live-window record and
    the artifacts/ listing."""
    root = Path(root)
    reg = _reg(root)
    cur = current(root)
    ce = next((r for r in reg.get('rounds', []) if r.get('id') == cur), {})
    nm = newest_measured(reg) or {}
    prev, n = nm.get('id', 'pending'), cur[1:]
    R = _r30s(root)
    out = []
    # header
    m = re.search(r'opened (\d{4}-\d\d-\d\d)', str(ce.get('evidence', '')))
    st = status_word(ce)
    own = prev == cur                      # r31 (B273): the current round is itself the newest measured one
    t = (f'DERO HE · node 3.6.0-153 +{nm.get("version_suffix", "pending")} · Round {n} review {st} (opened '
         f'{m.group(1) if m else "pending"}; the installed build is the newest measured round, {prev}) · first reviewed 2026-10-30 (Round 23)')
    out.append(('header', f'<div class="eyebrow">{html.escape(t)}</div>',
                [_ent('header', t, f'generated by harness/kit/soundpage.py gen_blocks() from harness/round.json (current {cur}, newest measured {prev})',
                      [{'type': 'number', 'file': 'harness/round.json', 'key': f'rounds[id={prev}].version_suffix', 'want': nm.get('version_suffix')}])]))
    # r31 (B273): the <h1> status word follows the registry (R30's hand-typed '(in progress)' outlived its measurement)
    tt = f'Round {n} soundness review ({st}): {TITLE_TAIL}'
    out.append(('title', f'<h1>Round {n} soundness review ({html.escape(st)}): <span>{html.escape(TITLE_TAIL)}</span></h1>',
                [_ent('title', tt, f'generated by harness/kit/soundpage.py gen_blocks() from harness/round.json (rounds[id={cur}].status)', [], kind='scope')]))
    # section 0
    guard = json.loads((root / 'harness/loop/CONSENSUS_GUARD.json').read_text())
    gc = guard_classes(guard)
    gtxt = ', '.join(f'{v} {k}' for k, v in gc.items())
    P = R.pipe_from_records(str(root), prev)
    led = json.loads((root / 'forensics/ledger.json').read_text())
    dv = (led.get('versions') or [{}])[-1]
    cls = json.loads((root / 'forensics' / dv.get('version', '') / 'derived/classes.json').read_text())
    n75 = cls['classes']['DC1']['table_entries']
    run = P['run_id']
    li = [(f'No consensus code changed in {prev.upper()}: the consensus guard passes on {len(guard.get("files") or [])} consensus-package files against {guard.get("base")} ({gtxt}).',
           [{'type': 'number', 'file': 'harness/loop/CONSENSUS_GUARD.json', 'key': 'files#len', 'want': len(guard.get('files') or [])}]),
          (f'{prev.upper()} full pipeline {run}: {P["mutations"]} code mutations caught, {P["race_packages"]}, shadow run {P["shadow_blocks"]} blocks with {P["shadow_mismatches"]} mismatches.',
           [{'type': 'number', 'file': f'harness/loop/runs/{run}.jsonl', 'key': 'stage=race.packages_ok', 'want': _ev_field(root, run, 'race', 'packages_ok')},
            {'type': 'number', 'file': f'harness/loop/runs/{run}.jsonl', 'key': 'stage=shadow.blocks_compared', 'want': _ev_field(root, run, 'shadow', 'blocks_compared')}])]
    if not own:                            # r31 (B273): a measured current round's run is the line above, not pending
        li.append((f'Round {n} pipeline: pending until its records exist ({ce.get("pipeline_full", "pending")}).', []))
    fx = [(f'The {n75} table transactions stay NOT-DECIDABLE-FROM-PUBLIC-DATA: no amount of theirs is observable from public data.',
           [{'type': 'number', 'file': f'forensics/{dv.get("version")}/derived/classes.json', 'key': 'classes.DC1.table_entries', 'want': n75}]),
          ('A second independent auditor, written without the builder’s code, re-ran every check from the raw files; its open items are listed in the Monetary forensics section of the ledger page.', []),
          ('No public-data test separates a proof accepted through the range-proof defect from an honest one, so value created that way has no bound, and the Foundation’s DERO figure stays not checkable.', [])]
    intro = (f'Round {prev[1:]} re-ran every check behind this review on the {prev} tree; the newest forensic dataset is '
             f'forensics/{dv.get("version")} ({"sealed" if dv.get("sealed") else "open"}, forensics/ledger.json), read by the section above. '
             + ('' if own else f'Round {n} is {st}: its own figures are pending until its records exist. ')
             + 'The sections below keep earlier figures with the round named beside each one.')
    pill = 'Re-verified in ' + span(prev[1:], n)
    h2 = f'0 · What {span(prev[1:], n, "Round {a}", "Rounds {a}–{b}")} re-checked'
    h = (f'<div class="dhead"><span class="pill watch" style="background:var(--cyan)">{html.escape(pill)}</span><h2>{html.escape(h2)}</h2></div>\n'
         f'  <p>{html.escape(intro)}</p>\n  <div class="cols">\n    <div class="box"><h3>Re-checked</h3>\n      <ul>\n'
         + ''.join(f'        <li>{html.escape(x)}</li>\n' for x, _ in li)
         + '      </ul></div>\n    <div class="box o"><h3>Forensics, by defect class</h3>\n      <ul>\n'
         + ''.join(f'        <li>{html.escape(x)}</li>\n' for x, _ in fx) + '      </ul></div>\n  </div>\n')
    src0 = f'generated by harness/kit/soundpage.py gen_blocks() from harness/round.json, harness/loop/CONSENSUS_GUARD.json, harness/loop/runs/{run}.jsonl and forensics/ledger.json'
    ents = [_ent('s0-h2', h2, src0, []), _ent('s0-pill', pill, src0, []),
            _ent('s0-intro', intro, src0, []), _ent('s0-h3a', 'Re-checked', src0, []), _ent('s0-h3b', 'Forensics, by defect class', src0, [])]
    ents += [_ent(f's0-{i}', x, src0, b) for i, (x, b) in enumerate(li + fx)]
    out.append(('section0', h, ents))
    # live tiles: the newest live-window record
    nl = [x for x in R.node_live(str(root)) if x[2].get('emission_us') is not None]
    if nl:
        lr, lp, _f = nl[-1]
        e = R.parse_emission((root / lp).read_text())
        txt = (root / lp).read_text()
        aud = json.loads(re.search(r'^GetEmissionAudit: (\{.*\})\s*$', txt, re.M).group(1))
        tiles = [(f'{e["audited"]:,}', f'blocks audited in the {lr} live window', [{'type': 'number', 'file': lp, 'key': 'GetEmissionAudit:audited', 'want': e['audited']}]),
                 (f'{e["alerts"]}', f'alerts ({lr} live window)', [{'type': 'number', 'file': lp, 'key': 'GetEmissionAudit:alerts', 'want': e['alerts'], 'shown': f'{e["alerts"]}'}]),
                 (f'{aud["observed_emission"]:,}', f'observed = formula emission (atomic units, {lr} window)', [{'type': 'number', 'file': lp, 'key': 'GetEmissionAudit:observed_emission', 'want': aud['observed_emission']},
                                                                                                                {'type': 'number', 'file': lp, 'key': 'GetEmissionAudit:formula_emission', 'want': aud['formula_emission'], 'shown': f'{aud["observed_emission"]:,}'}]),
                 (f'{e["payees_verified"]:,} / {e["payees"]:,}', f'reward payees verified ({lr} window)', [{'type': 'number', 'file': lp, 'key': 'GetEmissionAudit:payees_verified', 'want': e['payees_verified']}]),
                 (f'{e["mean_us"] / 1000:.1f} ms', f'mean CPU per block ({lr} window)', [{'type': 'number', 'file': lp, 'key': 'GetEmissionAudit:mean_micros', 'want': aud.get('mean_micros'), 'shown': f'{e["mean_us"] / 1000:.1f} ms'}])]
        h = ('<div class="figs" aria-label="Live emission audit">\n'
             + ''.join(f'    <div class="fig"><span class="v">{html.escape(v)}</span><span class="k">{html.escape(k)}</span></div>\n' for v, k, _ in tiles) + '  </div>')
        srct = f'generated by harness/kit/soundpage.py gen_blocks() from {lp} (GetEmissionAudit at the window end)'
        out.append(('tiles', h, [_ent(f'tile-{i}', f'{v} {k}', srct, b, kind='live-figure') for i, (v, k, b) in enumerate(tiles)]))
    # release list: G13, shadow, pipeline
    rel3 = [(f'Gate G13: every consensus-package change since upstream is logging-only or a reviewed allowed construct ({len(guard.get("files") or [])} files: {gtxt}).',
             [{'type': 'number', 'file': 'harness/loop/CONSENSUS_GUARD.json', 'key': 'files#len', 'want': len(guard.get('files') or [])}]),
            (f'Shadow run for Round {prev[1:]}: {P["shadow_blocks"]} blocks compared with a control node, {P["shadow_mismatches"]} mismatches.',
             [{'type': 'number', 'file': f'harness/loop/runs/{run}.jsonl', 'key': 'stage=shadow.mismatches', 'want': _ev_field(root, run, 'shadow', 'mismatches')}]),
            (f'Pipeline (Round {prev[1:]}): {P["mutations"]} code mutations caught, {P["race_packages"]}; closing project-only run {P["project_run"]}: gates {P["gates"]}, KATs {P["kats"]}.',
             project_backing(root, P))]
    srcr = src0
    out.append(('release', ''.join(f'<li>{html.escape(x)}</li>\n    ' for x, _ in rel3).rstrip(),
                [_ent(f'rel-{i}', x, srcr, b) for i, (x, b) in enumerate(rel3)]))
    # footer: the newest ledger page that exists
    lp_ = sorted((f for f in (root / 'artifacts').iterdir() if re.fullmatch(r'dero-r1-r(\d+)\.html', f.name)), key=lambda f: int(re.search(r'r(\d+)\.html', f.name).group(1)))
    ln = lp_[-1].name if lp_ else 'pending'
    k = re.search(r'r(\d+)\.html', ln)
    ft = (f'Related pages: the Enhancement Ledger (R1–R{k.group(1) if k else "pending"}, <a href="{ln}">{ln}</a>), the Source Architecture page, which holds the full disclosure audit (C1–C8), '
          'and the Round 23 review as first written (<a href="dero-soundness-r23.html">dero-soundness-r23.html</a>, kept unchanged as history).')
    out.append(('footer', f'<p>{ft}</p>', [_ent('footer', _txt(ft), 'generated by harness/kit/soundpage.py gen_blocks() from the artifacts/ listing (the newest dero-r1-r<N>.html)', [])]))
    return out


GEN_FIRST = {   # where a block goes on first use: (regex of the hand-typed text it replaces)
    'header': r'<div class="eyebrow">.*?</div>',
    'title': r'<h1>Round \d+[a-z]? soundness review \([^)]*\):.*?</h1>',
    'section0': r'(?<=<section class="dossier" id="r25">\n  )<div class="dhead">.*?(?=</section>)',
    'tiles': r'<div class="figs" aria-label="Live emission audit">.*?\n  </div>',
    'release': r'<li>Gate G13: every consensus-package change.*?</li>\s*<li>Shadow run for Round.*?</li>\s*<li>Pipeline: .*?</li>',
    'footer': r'<p>Related pages: .*?</p>',
}


def splice_gen(page, name, inner):
    b, e = f'<!--gen:{name}:begin-->', f'<!--gen:{name}:end-->'
    if b in page and e in page:
        return page[:page.index(b)] + _gen_wrap(name, inner) + page[page.index(e) + len(e):]
    m = re.search(GEN_FIRST[name], page, re.S)
    if not m:
        raise ValueError(f'no place for the generated block {name}')
    return page[:m.start()] + _gen_wrap(name, inner) + page[m.end():]


def write_gen(root=ROOT, check=False, retire=()):
    """(changed, page rel): splice every generated block and replace the gen-* claim entries (plus the hand entries
    named in `retire`, which the blocks replace on first use)."""
    root = Path(root)
    pp = root / rel(root)
    old = pp.read_text()
    new, ents = old, []
    first = set()
    for name, inner, es in gen_blocks(root):
        b = f'<!--gen:{name}:begin-->'
        if b not in new:                   # r31 (B273): first use replaces hand text; its hand claim retires with it
            m = re.search(GEN_FIRST[name], new, re.S)
            if m:
                first.add(_txt(m.group(0)))
        new = splice_gen(new, name, inner)
        ents += es
    cp = root / CLAIMS
    reg = json.loads(cp.read_text())
    reg2 = dict(reg)
    keep = [c for c in reg.get('claims', []) if not str(c.get('id', '')).startswith(GEN_ID) and c.get('id') not in retire
            and not (c.get('exact') and c.get('match') in first)]
    # gen-* entries go before the measured-* and known-* entries, so the other two writers' checks stay current
    at = next((i for i, c in enumerate(keep) if str(c.get('id', '')).startswith((MEASURED_ID, KNOWN_ID))), len(keep))
    reg2['claims'] = keep[:at] + ents + keep[at:]
    changed = new != old or reg2 != reg
    if not check and changed:
        pp.write_text(new)
        cp.write_text(json.dumps(reg2, indent=1, ensure_ascii=False) + '\n')
    return changed, rel(root)


TITLE_FMT = '<title>DERO Soundness Review {R}</title>'
HEAD_CLAIM = 'head-dero-soundness-review'


def open_page(root=ROOT):
    """r34 (GT-B52): create the current round's page from the newest earlier one (see the module doc). Returns
    (created, page rel, source name or None); raises ValueError when there is no earlier page or a step fails (the tree
    is restored first)."""
    root = Path(root)
    cur = current(root)
    pp = root / rel(root)
    if pp.exists():
        return False, rel(root), None
    earlier = [h for h in history(root) if _key(page_round(h)) < _key(cur)]
    if not earlier:
        raise ValueError(f'no earlier dero-soundness-r*.html to open {name(root)} from')
    src = earlier[-1]
    old_t, new_t = TITLE_FMT.format(R=page_round(src).upper()), TITLE_FMT.format(R=cur.upper())
    text = (root / 'artifacts' / src).read_text()
    if text.count(old_t) != 1:
        raise ValueError(f'{src}: its <title> is not {old_t!r}')
    cp = root / CLAIMS
    claims_old = cp.read_text()
    reg = json.loads(claims_old)
    head = [c for c in reg.get('claims', []) if c.get('id') == HEAD_CLAIM]
    if len(head) != 1:
        raise ValueError(f'{CLAIMS}: no single {HEAD_CLAIM} claim')
    head[0]['match'] = new_t[len('<title>'):-len('</title>')]
    reg['page'] = rel(root)
    try:
        pp.write_text(text.replace(old_t, new_t))
        cp.write_text(json.dumps(reg, indent=1, ensure_ascii=False) + '\n')
        write_gen(root)
        write_measured(root)
    except Exception as e:                          # noqa: BLE001 — restore, then report: never a half-opened round
        pp.unlink(missing_ok=True)
        cp.write_text(claims_old)
        raise ValueError(f'opening {name(root)} failed and was undone: {type(e).__name__}: {e}') from e
    return True, rel(root), src


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--write-known', action='store_true')
    ap.add_argument('--check-known', action='store_true')
    ap.add_argument('--write-measured', action='store_true')
    ap.add_argument('--check-measured', action='store_true')
    ap.add_argument('--write-gen', action='store_true', help='r30 (B225): splice the generated record blocks')
    ap.add_argument('--check-gen', action='store_true', help='r30 (B225): exit 3 when a generated block is stale')
    ap.add_argument('--retire', default='', help='comma-separated hand claim ids the blocks replace on first use')
    ap.add_argument('--open', action='store_true', help='r34 (GT-B52): create the current round page when it is missing')
    ap.add_argument('--check-open', action='store_true', help='r34 (GT-B52): exit 3 when the current round page is missing')
    ap.add_argument('--write-infwin', action='store_true', help='R36 B400: splice the inflation-window forensics section')
    ap.add_argument('--check-infwin', action='store_true', help='R36 B400: exit 3 when that section is stale')
    ap.add_argument('--root', default=str(ROOT))
    a = ap.parse_args(argv)
    if a.check_open:
        there = (Path(a.root) / rel(a.root)).exists()
        print(f'{rel(a.root)}: {"open" if there else "MISSING (run python3 -I harness/kit/soundpage.py --open)"}')
        return 0 if there else 3
    if a.open:
        try:
            made, r, src = open_page(a.root)
        except ValueError as e:
            print(f'soundpage --open: {e}')
            return 2
        print(f'{r}: opened from {src} (generated blocks and measured line written)' if made else f'{r}: already open')
        return 0
    if a.write_gen or a.check_gen:
        ch, r = write_gen(a.root, check=a.check_gen, retire=tuple(x for x in a.retire.split(',') if x))
        print(f'{r}: generated blocks {"stale" if a.check_gen and ch else "written" if ch else "current"}')
        return 3 if a.check_gen and ch else 0
    if a.write_measured or a.check_measured:
        ch, r = write_measured(a.root, check=a.check_measured)
        print(f'{r}: measured line {"stale" if a.check_measured and ch else "written" if ch else "current"}')
        return 3 if a.check_measured and ch else 0
    if a.write_infwin or a.check_infwin:
        ch, r = write_infwin(a.root, check=a.check_infwin)
        print(f'{r}: inflation-window section {"stale" if a.check_infwin and ch else "written" if ch else "current"}')
        return 3 if a.check_infwin and ch else 0
    if a.write_known or a.check_known:
        ch, r = write_known(a.root, check=a.check_known)
        print(f'{r}: known section {"stale" if a.check_known and ch else "written" if ch else "current"}')
        return 3 if a.check_known and ch else 0
    print(name(a.root))
    return 0


if __name__ == '__main__':
    sys.exit(main())
