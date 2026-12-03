#!/usr/bin/env python3
"""freshness.py (R36 B373) — gate G40: the every-round instruments are fresh, by their age in ROUNDS.

R32-R34 let every-round instruments lapse without any gate noticing (R35-B38): the disclosure live read and census,
event_scenarios (p2p changed after 2026-11-14 while the newest record was older), the live window, the determinism
double run (last 2026-11-12) and the meta review (only r28 and r31 existed). Each was 'run when someone remembered'.

An instrument's age is the number of registry rounds MEASURED after its newest record: a round closes at the time of
its certifying project-only record (pipeline_project, else pipeline_full), and a record taken after the newest close
is age 0. Per instrument (FRESHNESS below, max_age_rounds):
  PASS   age <= max_age_rounds
  WATCH  age == max_age_rounds + 1 (the round that must re-run it; G40 reads INFO, report-only)
  FAIL   older, or no record at all
event_scenarios also carries a source stamp (sha256 of p2p/*.go, written by harness/intel/event_scenarios.py since
R36): a record whose stamp differs from the tree FAILS (the scenarios ran on other code); a record without a stamp is
at best WATCH. The meta review is judged by round: the newest measured round must have its
harness/loop/runs/<round>_meta_review.json (not the interim) and it must pass meta_review check; else FAIL.

  python3 -I harness/kit/freshness.py [--json]     # exit 0 PASS · 1 WATCH · 3 FAIL
Library: g40(root) -> (status 'PASS'|'WATCH'|'FAIL', detail, rows). KAT harness/kat/test_instrument_freshness_r36a.py.
"""
import datetime, glob, hashlib, importlib.util, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
LOCAL = datetime.datetime.now().astimezone().tzinfo
# (id, glob under the repo, how the record time is read, max_age_rounds)
FRESHNESS = [
    ('disclosure_live', 'harness/runtime/disclosure_live_*Z.txt', 'utc_name', 0),
    ('disclosure_census', 'harness/runtime/disclosure_census_*Z.json', 'utc_name', 0),
    ('live_window', 'harness/runtime/r*_live_window_*.txt', 'local_date_name', 0),
    ('event_scenarios', 'harness/runtime/event_scenarios_*.json', 'local_name', 0),
    ('determinism', 'harness/runtime/tooling_2*.json', 'determinism', 0),
]
NAME_TS = re.compile(r'(\d{8}T\d{6})')
NAME_DATE = re.compile(r'_(\d{8})\.txt$')


def p2p_source_hash(root=ROOT):
    """sha256 over the sorted p2p/*.go files (name and content): the event_scenarios source stamp."""
    h = hashlib.sha256()
    for p in sorted((Path(root) / 'p2p').glob('*.go')):
        h.update(p.name.encode() + b'\0' + p.read_bytes() + b'\0')
    return h.hexdigest()


def record_time(path, how):
    """the aware datetime of one record from its name (or its 'captured' for determinism), else None."""
    n = Path(path).name
    try:
        if how == 'utc_name':
            return datetime.datetime.strptime(NAME_TS.search(n).group(1), '%Y%m%dT%H%M%S').replace(tzinfo=datetime.timezone.utc)
        if how == 'local_name':
            return datetime.datetime.strptime(NAME_TS.search(n).group(1), '%Y%m%dT%H%M%S').replace(tzinfo=LOCAL)
        if how == 'local_date_name':          # a live window is named by its day: read as the END of that day
            return datetime.datetime.strptime(NAME_DATE.search(n).group(1), '%Y%m%d').replace(
                hour=23, minute=59, second=59, tzinfo=LOCAL)
    except (AttributeError, ValueError):
        return None
    return None


def round_closes(registry):
    """[(round id, close datetime)] of the measured rounds, by their certifying record's timestamp. Pure."""
    out = []
    for r in registry.get('rounds') or []:
        if r.get('status') != 'measured':
            continue
        rec = next((r.get(k) for k in ('pipeline_project', 'pipeline_full')
                    if NAME_TS.search(str(r.get(k) or ''))), None)
        if rec:
            out.append((r.get('id'), datetime.datetime.strptime(NAME_TS.search(rec).group(1),
                                                                 '%Y%m%dT%H%M%S').replace(tzinfo=LOCAL)))
    return out


def age_rounds(t, closes):
    """how many measured rounds closed after `t`. Pure."""
    return sum(1 for _, c in closes if c > t)


def grade(age, max_age):
    """PASS / WATCH / FAIL of one age (None = no record). Pure."""
    if age is None:
        return 'FAIL'
    if age <= max_age:
        return 'PASS'
    return 'WATCH' if age == max_age + 1 else 'FAIL'


def newest(root, pattern, how):
    """(path, datetime) of the newest record of one instrument, else (None, None). Reads files for determinism."""
    best = (None, None)
    for p in glob.glob(str(Path(root) / pattern)):
        if how == 'determinism':
            try:
                rec = json.loads(Path(p).read_text())
                det = (rec.get('kpis') or {}).get('determinism')
                t = datetime.datetime.fromisoformat(rec.get('captured')) if isinstance(det, dict) and det else None
            except (OSError, ValueError, TypeError):
                t = None
        else:
            t = record_time(p, how)
        if t is not None and (best[1] is None or t > best[1]):
            best = (p, t)
    return best


def meta_review_row(root, registry):
    """(status, detail) of the meta review: the newest measured round's record exists and passes check."""
    measured = [r.get('id') for r in registry.get('rounds') or [] if r.get('status') == 'measured']
    if not measured:
        return 'FAIL', 'no measured round'
    rid = measured[-1]
    p = Path(root) / f'harness/loop/runs/{rid}_meta_review.json'
    if not p.exists():
        return 'FAIL', f'{p.name} missing (the newest measured round {rid} has no meta review)'
    try:
        spec = importlib.util.spec_from_file_location(f'meta_review_for_fresh_{id(p)}', Path(root) / 'harness/loop/meta_review.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        probs = m.check(json.loads(p.read_text()), Path(root))
    except Exception as e:                                           # noqa: BLE001 — a check that cannot run fails
        return 'FAIL', f'{p.name}: meta_review check could not run ({type(e).__name__}: {e})'
    return ('PASS', f'{p.name} check PASS') if not probs else ('FAIL', f'{p.name}: {len(probs)} problem(s): {probs[:2]}')


def g40(root=ROOT, registry=None, src_hash=None):
    """(status, detail, rows) of gate G40; rows = [(instrument, status, detail)]. Reads files."""
    root = Path(root)
    reg = registry if registry is not None else json.loads((root / 'harness/round.json').read_text())
    closes = round_closes(reg)
    rows = []
    for iid, pattern, how, mx in FRESHNESS:
        p, t = newest(root, pattern, how)
        age = None if t is None else age_rounds(t, closes)
        st = grade(age, mx)
        det = f'none found ({pattern})' if p is None else f'{Path(p).name} age {age} round(s) (max {mx})'
        if iid == 'event_scenarios' and p is not None:
            try:
                stamp = json.loads(Path(p).read_text()).get('source_sha256')
            except (OSError, ValueError):
                stamp = None
            cur = src_hash if src_hash is not None else p2p_source_hash(root)
            if stamp is None:
                st = 'WATCH' if st == 'PASS' else st
                det += ' · no source stamp (record before R36: re-run event_scenarios)'
            elif stamp != cur:
                st, det = 'FAIL', det + ' · p2p sources changed since the record (stamp differs): re-run event_scenarios'
            else:
                det += ' · source stamp = tree'
        rows.append((iid, st, det))
    rows.append(('meta_review', *meta_review_row(root, reg)))
    worst = 'FAIL' if any(s == 'FAIL' for _, s, _ in rows) else ('WATCH' if any(s == 'WATCH' for _, s, _ in rows) else 'PASS')
    detail = ' · '.join(f'{i} {s}: {d}' for i, s, d in rows)
    return worst, detail, rows


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    st, det, rows = g40(ROOT)
    if '--json' in argv:
        print(json.dumps({'status': st, 'rows': [{'instrument': i, 'status': s, 'detail': d} for i, s, d in rows]}, indent=1))
    else:
        for i, s, d in rows:
            print(f'{s:5} {i}: {d}')
        print(f'G40 instrument freshness: {st}')
    return {'PASS': 0, 'WATCH': 1}.get(st, 3)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
