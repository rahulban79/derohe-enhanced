#!/usr/bin/env python3
"""R35 B338 / GT-B156 / R35-P2 (FX35-01, FX35-03, FX35-04): the emission-audit segment join.

Before R35 nothing joined the per-run emission-audit segments into height coverage: the live GetEmissionAudit
segment of each derod run (disclosure_live_*.txt integrity.emission.segment_from/to), the live auditor's checkpoint
series (<datadir>/emission_series.jsonl) and the clone-side `emission-audit -archive` runs were separate records, so
"the auditor saw every post-prune block" and "every mainnet GT epoch was audited" could not be checked from harness
files (FX35-03: the disclosure_live segments covered 12.5 % of 7,844,298..7,903,953). This tool computes coverage
ONLY from recorded segments:

  segment sources   --archive-json F   an `emission-audit -archive -json F` summary (segments[] with gap_heights)
                    --series F         a checkpoint series (the -series-out file of an archive run, or a READ-ONLY
                                       COPY of a datadir's emission_series.jsonl): the newest checkpoint per seg_start
                    --disclosure GLOB  disclosure_live_*.txt (integrity.emission.*), default harness/runtime/
  clean segment     alerts 0, emission_consistent, 0 gap heights (gap_heights, or audited < to-from+1), payees known
                    and payees == payees_explained, and (archive) issued_matches_formula; anything else is listed in
                    `segments` with its reasons and does NOT count as covered
  join              the union of the clean segments (overlapping or adjacent ones merge), `covered`; `uncovered` =
                    [floor, tip] minus `covered`
  epochs            every mainnet GT record (gt_pool_mainnet_*, gt_cycle_mainnet_*, gt_pool_close_mainnet_*): its
                    height range = start/end_height and every recorded call/proof height; a record with no height
                    is bound by [floor, tip] (it happened inside the store's window; its own heights were not kept)
  --bound R=lo:hi:why  the stated external bound of a record that kept no height (else [floor, tip]); it is written
                    into the record (`bounds`) and --check re-applies it
  rule (S7)         every epoch range lies inside ONE covered interval (`epochs_inside`), and with --require-full
                    `uncovered` is empty

  python3 -I harness/forensics/emission_coverage.py --archive-json A.json [--series S.jsonl ...] [--tip H]
         [--floor 7498540] [--out harness/runtime/emission_coverage_<ts>.json]
  python3 -I harness/forensics/emission_coverage.py --check harness/runtime/emission_coverage_<ts>.json [--require-full]
      re-derives the join from the file's own segments (a hand-edited `covered` cannot pass) and re-scans the
      CURRENT epoch records (an epoch newer than the file fails until it is covered); exit 0 PASS, 1 FAIL, 2 usage
Offline: reads files only (no RPC, no store). KAT harness/kat/test_emission_coverage_r35w.py.
Privacy: the written record is scanned with the shared recogniser harness/kit/privkit.py (64/66-hex id, DERO
address, home path, non-reserved IPv4/IPv6); a hit refuses the write.
"""
import argparse, glob, json, re, sys, time, zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RUNTIME = ROOT / 'harness' / 'runtime'
FLOOR = 7498540  # node 1's first post-HF3 state (rft hard floor); nothing below it is read
EPOCH_GLOBS = ('gt_pool_mainnet_*.json', 'gt_cycle_mainnet_*.json', 'gt_pool_close_mainnet_*.json')
sys.path.insert(0, str(ROOT / 'harness' / 'kit'))
import privkit  # noqa: E402  R35 B375: the shared privacy recogniser (no local copies of its regexes)
HEX_RX, ADDR_RX = privkit.HEX_KEY_RX, privkit.ADDR_RX


def _rel(p):
    """a path as written into the record: repo-relative when inside the tree, else the bare file name (no home path)."""
    p = Path(p).resolve()
    try:
        return str(p.relative_to(ROOT))
    except ValueError:
        return p.name


def _int(v, d=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


def judge(seg):
    """the reasons a segment is NOT clean ([] = clean). Pure."""
    why = []
    if seg['to'] < seg['from']:
        why.append('reversed')
    if seg.get('alerts') != 0:
        why.append(f"alerts {seg.get('alerts')}")
    if seg.get('consistent') is not True:
        why.append('emission not consistent')
    if seg.get('gaps') != 0:
        why.append(f"gap heights {seg.get('gaps')}")
    if not seg.get('payees_known'):
        why.append('payees not recorded')
    elif seg.get('payees') != seg.get('payees_explained'):
        why.append(f"payees {seg.get('payees')} != explained {seg.get('payees_explained')}")
    if seg.get('issued_matches_formula') is False:
        why.append('issued != formula')
    return why


def _finish(seg):
    seg['heights'] = seg['to'] - seg['from'] + 1
    seg['why_not_clean'] = judge(seg)
    seg['clean'] = not seg['why_not_clean']
    return seg


def from_archive(doc, source):
    """segments of an emission-audit -archive -json summary (glue/emission ArchiveSummary). Pure."""
    out = []
    for c in doc.get('segments') or []:
        out.append(_finish({
            'source': source, 'kind': 'archive', 'from': _int(c.get('from')), 'to': _int(c.get('to')),
            'audited': _int(c.get('blocks')), 'verified': _int(c.get('verified_heights')),
            'unverified': _int(c.get('unverified_heights')), 'alerts': _int(c.get('alerts'), None),
            'consistent': c.get('emission_consistent'), 'gaps': _int(c.get('gap_heights'), None),
            'payees_known': 'payees' in c, 'payees': _int(c.get('payees')),
            'payees_verified': _int(c.get('payees_verified')), 'payees_explained': _int(c.get('payees_explained')),
            'issued_matches_formula': c.get('issued_matches_formula'), 'fees': _int(c.get('fees')),
            'burns': _int(c.get('burns')), 'sc_deposits': _int(c.get('sc_deposits')),
            'sc_payouts': _int(c.get('sc_payouts'))}))
    return out


def parse_series(text):
    """(records, dropped) of a checkpoint series: each line 'json crc32hex'; a torn or corrupt line is dropped. Pure."""
    recs, bad = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        body, _, crc = line.rpartition(' ')
        try:
            if f'{zlib.crc32(body.encode()) & 0xffffffff:08x}' != crc.strip():
                raise ValueError('crc')
            recs.append(json.loads(body))
        except ValueError:
            bad += 1
    return recs, bad


def from_series(recs, source):
    """one segment per seg_start (its newest checkpoint) of a checkpoint series. Gap heights = to-from+1 minus the
    audited (verified + unverified) heights. Pure."""
    newest = {}
    for r in recs:
        if r.get('kind') != 'checkpoint':
            continue
        k = r.get('seg_start')
        if k not in newest or _int(r.get('segment_to')) >= _int(newest[k].get('segment_to')):
            newest[k] = r
    out = []
    for k in sorted(newest, key=lambda x: _int(x)):
        r = newest[k]
        lo, hi = _int(r.get('segment_from')), _int(r.get('segment_to'))
        audited = _int(r.get('verified_heights')) + _int(r.get('unverified_heights'))
        out.append(_finish({
            'source': source, 'kind': 'series', 'seg_start': k, 'from': lo, 'to': hi, 'audited': audited,
            'verified': _int(r.get('verified_heights')), 'unverified': _int(r.get('unverified_heights')),
            'alerts': _int(r.get('alerts'), None), 'consistent': r.get('emission_consistent'),
            'gaps': (hi - lo + 1) - audited, 'payees_known': _int(r.get('v')) >= 2, 'payees': _int(r.get('payees')),
            'payees_verified': _int(r.get('payees_verified')), 'payees_explained': _int(r.get('payees_explained')),
            'issued_matches_formula': (r.get('issued_emission') == r.get('observed_emission')),
            'fees': _int(r.get('fees')), 'burns': _int(r.get('burns')), 'sc_deposits': _int(r.get('sc_deposits')),
            'sc_payouts': _int(r.get('sc_payouts'))}))
    return out


def buckets(recs, source):
    """per-checkpoint-interval deltas of one series (the -every N buckets of an archive run). Pure."""
    by = {}
    for r in recs:
        if r.get('kind') == 'checkpoint':
            by.setdefault(r.get('seg_start'), []).append(r)
    out, fields = [], ('verified_heights', 'unverified_heights', 'alerts', 'payees', 'payees_explained', 'fees',
                       'burns', 'sc_deposits', 'sc_payouts')
    for k in sorted(by, key=lambda x: _int(x)):
        prev = None
        for r in sorted(by[k], key=lambda x: _int(x.get('segment_to'))):
            lo = _int(r.get('segment_from')) if prev is None else _int(prev.get('segment_to')) + 1
            b = {'source': source, 'from': lo, 'to': _int(r.get('segment_to'))}
            for f in fields:
                b[f] = _int(r.get(f)) - (_int(prev.get(f)) if prev else 0)
            out.append(b)
            prev = r
    return out


def from_disclosure(text, source):
    """the live GetEmissionAudit segment of one disclosure_live_*.txt (integrity.emission.* lines), or None. Pure."""
    kv = {}
    for line in text.splitlines():
        m = re.match(r'\s*integrity\.emission\.(\w+) (.*)$', line)
        if m:
            kv[m.group(1)] = m.group(2).strip()
    if 'segment_from' not in kv or 'segment_to' not in kv:
        return None
    b = lambda k: {'True': True, 'False': False}.get(kv.get(k))
    return _finish({
        'source': source, 'kind': 'live', 'from': _int(kv['segment_from']), 'to': _int(kv['segment_to']),
        'audited': _int(kv.get('audited')), 'alerts': _int(kv.get('alerts'), None), 'consistent': b('emission_consistent'),
        'gaps': _int(kv.get('gaps'), None), 'payees_known': 'payees' in kv, 'payees': _int(kv.get('payees')),
        'payees_verified': _int(kv.get('payees_verified')), 'payees_explained': _int(kv.get('payees_explained')),
        'issued_matches_formula': b('issued_matches_formula'), 'burns': _int(kv.get('burns'))})


def join(segs):
    """the union of the CLEAN segments as merged [lo, hi] intervals (adjacent ones merge). Pure."""
    iv = sorted((s['from'], s['to']) for s in segs if s.get('clean') and s['to'] >= s['from'])
    out = []
    for lo, hi in iv:
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out


def uncovered(cov, lo, hi):
    """[lo, hi] minus the merged intervals `cov`, as [a, b] ranges. Pure."""
    out, cur = [], lo
    for a, b in cov:
        if b < cur:
            continue
        if a > hi:
            break
        if a > cur:
            out.append([cur, min(a - 1, hi)])
        cur = max(cur, b + 1)
        if cur > hi:
            break
    if cur <= hi:
        out.append([cur, hi])
    return out


def epoch_range(doc):
    """(lo, hi) of a GT record from start/end_height and every recorded call/proof/wallet height, or None. Pure."""
    hs = []
    for k in ('start_height', 'end_height'):
        if isinstance(doc.get(k), int):
            hs.append(doc[k])
    for lst, key in (('calls', 'bh'), ('proofs', 'h'), ('setup_calls', 'bh')):
        for c in doc.get(lst) or []:
            if isinstance(c, dict) and isinstance(c.get(key), int):
                hs.append(c[key])
    for side in ((doc.get('wallet_heights') or {}).values() if isinstance(doc.get('wallet_heights'), dict) else []):
        if isinstance(side, dict):
            hs += [v for v in side.values() if isinstance(v, int)]
    hs = [h for h in hs if h > 0]
    return (min(hs), max(hs)) if hs else None


def parse_bounds(items):
    """{record: (lo, hi, why)} from 'record=lo:hi[:why]' items (--bound). Raises ValueError on a malformed item. Pure."""
    out = {}
    for it in items or []:
        name, _, rng = it.partition('=')
        parts = rng.split(':', 2)
        lo, hi = int(parts[0]), int(parts[1])
        if not name or hi < lo:
            raise ValueError(f'bad --bound {it!r}')
        out[name] = (lo, hi, parts[2] if len(parts) > 2 else '')
    return out


def epochs(runtime, floor, tip, bounds=None):
    """the mainnet GT records of `runtime` with their height ranges. A record with no height is bound by --bound
    (an external, stated bound, e.g. block timestamps around its measured_at window) or else by [floor, tip]."""
    bounds = bounds or {}
    out = []
    for g in EPOCH_GLOBS:
        for p in sorted(Path(runtime).glob(g)):
            try:
                d = json.loads(p.read_text())
            except (OSError, ValueError) as e:
                out.append({'record': p.name, 'error': type(e).__name__, 'from': floor, 'to': tip,
                            'heights_recorded': False})
                continue
            if d.get('network') != 'mainnet':
                continue
            r = epoch_range(d)
            e = {'record': p.name, 'run': d.get('run'), 'epoch': d.get('epoch'),
                 'from': r[0] if r else floor, 'to': r[1] if r else tip, 'heights_recorded': bool(r)}
            if not r and p.name in bounds:
                e['from'], e['to'], e['bound_by'] = bounds[p.name][0], bounds[p.name][1], bounds[p.name][2] or 'cli'
            out.append(e)
    return out


def inside(e, cov):
    """the covered interval holding the whole epoch range, or None. Pure."""
    return next(([a, b] for a, b in cov if a <= e['from'] and e['to'] <= b), None)


def rule(eps, cov, unc, require_full=False):
    """(ok, problems) of the S7 rule. Pure."""
    probs = [f"epoch {e['record']} heights {e['from']}..{e['to']} not inside one covered segment" for e in eps
             if inside(e, cov) is None]
    probs += [f"record {e['record']} unreadable ({e['error']})" for e in eps if e.get('error')]
    if require_full and unc:
        probs.append(f'{sum(b - a + 1 for a, b in unc)} uncovered heights in {len(unc)} ranges: {unc[:5]}')
    return not probs, probs


def build(segs, bks, runtime, floor, tip, sources, now=None, bounds=None):
    """the emission_coverage document. Pure apart from reading the epoch records."""
    segs = [s for s in segs if s['to'] >= floor]
    for s in segs:  # nothing below the floor counts (and nothing below it was read)
        if s['from'] < floor:
            s['clipped_from'] = s['from']
            s['from'] = floor
            _finish(s)
    cov = join(segs)
    cov = [[a, min(b, tip)] for a, b in cov if a <= tip]
    unc = uncovered(cov, floor, tip)
    eps = epochs(runtime, floor, tip, bounds)
    for e in eps:
        e['inside'] = inside(e, cov)
    ok, probs = rule(eps, cov, unc)
    clean = [s for s in segs if s['clean']]
    doc = {
        'record': 'R35 B338 / GT-B156 / R35-P2: emission-audit segment join (harness/forensics/emission_coverage.py)',
        'measured_at': now or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'floor': floor, 'tip': tip, 'span': tip - floor + 1, 'sources': sources,
        'bounds': {k: list(v) for k, v in (bounds or {}).items()},
        'segments': segs, 'covered': cov, 'covered_heights': sum(b - a + 1 for a, b in cov),
        'uncovered': unc, 'uncovered_heights': sum(b - a + 1 for a, b in unc),
        'clean_segments': len(clean), 'dirty_segments': [{'source': s['source'], 'from': s['from'], 'to': s['to'],
                                                          'why': s['why_not_clean']} for s in segs if not s['clean']],
        'alerts_total': sum(_int(s.get('alerts')) for s in segs),
        # over the CLEAN archive segments only (a superseded dirty run would count the same heights twice)
        'payees_clean_archive': sum(s['payees'] for s in clean if s['kind'] == 'archive'),
        'payees_explained_clean_archive': sum(s['payees_explained'] for s in clean if s['kind'] == 'archive'),
        'sc_payouts_clean_archive': sum(s.get('sc_payouts', 0) for s in clean if s['kind'] == 'archive'),
        'sc_deposits_clean_archive': sum(s.get('sc_deposits', 0) for s in clean if s['kind'] == 'archive'),
        'buckets': bks, 'epochs': eps, 'epochs_total': len(eps),
        'epochs_inside': sum(1 for e in eps if e['inside']),
        'rule': {'name': 'every mainnet GT epoch range inside one covered (clean) segment', 'ok': ok,
                 'problems': probs},
    }
    return doc


def leaks(text):
    """private material in a rendered record: a hex key/id, a DERO address, a home path (any user's, privkit.HOME_RX,
    or this one's) or a non-reserved IPv4/IPv6 literal (privkit.page_ip_leaks). Pure apart from home."""
    out = []
    if HEX_RX.search(text):
        out.append('hex key/id')
    if ADDR_RX.search(text):
        out.append('DERO address')
    home = str(Path.home())
    if privkit.HOME_RX.search(text) or (home and home != '/' and home in text):
        out.append('home path')
    if privkit.page_ip_leaks(text):
        out.append('IP address')
    return out


def check(path, runtime, require_full=False):
    """(ok, problems) of a written coverage file: the join re-derived from its own segments, the epochs re-scanned."""
    try:
        d = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        return False, [f'unreadable: {type(e).__name__}']
    segs = [_finish(dict(s)) for s in d.get('segments') or []]
    floor, tip = _int(d.get('floor'), None), _int(d.get('tip'), None)
    if floor is None or tip is None or tip < floor:
        return False, ['no floor/tip']
    cov = [[a, min(b, tip)] for a, b in join(segs) if a <= tip]
    probs = []
    if cov != d.get('covered'):
        probs.append('recorded `covered` differs from the join of its segments')
    unc = uncovered(cov, floor, tip)
    eps = epochs(runtime, floor, tip, {k: tuple(v) for k, v in (d.get('bounds') or {}).items()})
    ok, p2 = rule(eps, cov, unc, require_full)
    return ok and not probs, probs + p2


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--archive-json', action='append', default=[])
    ap.add_argument('--series', action='append', default=[])
    ap.add_argument('--disclosure', default=str(RUNTIME / 'disclosure_live_*.txt'))
    ap.add_argument('--runtime', default=str(RUNTIME))
    ap.add_argument('--floor', type=int, default=FLOOR)
    ap.add_argument('--tip', type=int, default=0, help='stable tip (default: the highest recorded segment end)')
    ap.add_argument('--out', default='')
    ap.add_argument('--check', default='')
    ap.add_argument('--require-full', action='store_true')
    ap.add_argument('--bound', action='append', default=[],
                    help="record=lo:hi[:why] for a record that kept no height (its stated external bound)")
    a = ap.parse_args(argv)
    if a.check:
        ok, probs = check(a.check, a.runtime, a.require_full)
        print(f"emission coverage {'PASS' if ok else 'FAIL'}: {_rel(a.check)}" + ''.join(f'\n  {p}' for p in probs))
        return 0 if ok else 1
    segs, bks, sources = [], [], []
    for f in a.archive_json:
        segs += from_archive(json.loads(Path(f).read_text()), _rel(f))
        sources.append({'kind': 'archive', 'file': _rel(f)})
    for f in a.series:
        recs, bad = parse_series(Path(f).read_text())
        segs += from_series(recs, _rel(f))
        bks += buckets(recs, _rel(f))
        sources.append({'kind': 'series', 'file': _rel(f), 'records': len(recs), 'dropped': bad})
    for f in sorted(glob.glob(a.disclosure)):
        s = from_disclosure(Path(f).read_text(), _rel(f))
        if s:
            segs.append(s)
    sources.append({'kind': 'live', 'glob': _rel(a.disclosure)})
    if not segs:
        print('emission coverage: no recorded segment', file=sys.stderr)
        return 2
    tip = a.tip or max(s['to'] for s in segs)
    doc = build(segs, bks, a.runtime, a.floor, tip, sources, bounds=parse_bounds(a.bound))
    text = json.dumps(doc, indent=1, sort_keys=False) + '\n'
    bad = leaks(text)
    if bad:
        print(f'emission coverage: refusing to write ({", ".join(bad)})', file=sys.stderr)
        return 1
    out = Path(a.out or RUNTIME / f"emission_coverage_{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.json")
    out.write_text(text)
    print(f"emission coverage {_rel(out)}: {doc['covered_heights']}/{doc['span']} heights covered "
          f"({doc['floor']}..{doc['tip']}), uncovered {doc['uncovered_heights']} in {len(doc['uncovered'])} ranges, "
          f"alerts {doc['alerts_total']}, dirty segments {len(doc['dirty_segments'])}, epochs inside "
          f"{doc['epochs_inside']}/{doc['epochs_total']}: rule {'PASS' if doc['rule']['ok'] else 'FAIL'}")
    return 0 if doc['rule']['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
