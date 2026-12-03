#!/usr/bin/env python3
"""disclosure_s7.py — R36 GT-B156: `disclosure_track --live` as a FAIL-CLOSED S7 step, per GT epoch.

disclosure_track.py --live is fail-open by design for an operator read: an unreadable node ('ok' None) prints and keeps
the exit code (disclosure_track.py main, r24 verifier note). A pipeline step must not pass on no reading, and the live
read must cover the game blocks: the emission auditor's segment [segment_from, segment_to] has to contain every GT
mainnet record's [start_height, end_height] made since the round start (gt_pool_mainnet_*, gt_cycle_mainnet_*,
gt_pool_close_mainnet_*; their file-name timestamp dates them). This step FAILS (exit 3) when
  F1  the live read raised or returned ok None (no reading)
  F2  the live cross-checks returned ok False (S0..S6 of disclosure_track)
  F3  segment_from or segment_to is absent / not an integer
  F4  a round GT record's [start_height, end_height] lies inside no covered interval: the covered intervals are this
      read's live segment joined with the CLEAN live segments of the earlier disclosure_live_*.txt records (a derod
      restart starts a new auditor segment; an epoch audited by the previous run stays covered by its record). Clean,
      the join and 'inside' are harness/forensics/emission_coverage.py's (from_disclosure / join / inside).
      R36 B404: also joined, the segments of the newest harness/runtime/emission_coverage_*.json (archive runs and
      auditor series copies), each re-judged from its own fields by emission_coverage._finish (a hand-set 'clean'
      never counts): a derod restart with no disclosure_live read in the previous run's life left that run's
      segment, audited and recorded in the series, outside every interval (project run pipeline_20261130T113219)
and PASSES (exit 0) otherwise; with no GT mainnet record in the round it judges F1..F3 and says 'no GT epoch'.
The audit segment is read from the record disclosure_track writes (audit.segment_from / audit.segment_to lines).

  python3 -I harness/intel/disclosure_s7.py [--since ISO] [--root R]     read-only RPC 127.0.0.1:10102 (live node)
Step registration (fix_build_verify S7, lane L4): [sys.executable, 'harness/intel/disclosure_s7.py'] exit 0 / 3.
"""
import argparse, datetime, importlib.util, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
GT_GLOBS = ('gt_pool_mainnet_*.json', 'gt_cycle_mainnet_*.json', 'gt_pool_close_mainnet_*.json')
TS_RE = re.compile(r'_(\d{8}T\d{6})(Z?)\.json$')
SEG_RE = re.compile(r'^audit\.(segment_from|segment_to) (\S+)$', re.M)


def _load(rel, name, root=ROOT):
    sp = importlib.util.spec_from_file_location(f'{name}_{id(root)}', Path(root) / rel)
    m = importlib.util.module_from_spec(sp)
    sys.path.insert(0, str((Path(root) / rel).parent))
    sp.loader.exec_module(m)
    return m


def record_time(p):
    m = TS_RE.search(Path(p).name)
    if not m:
        return None
    return datetime.datetime.strptime(m.group(1), '%Y%m%dT%H%M%S').replace(tzinfo=datetime.timezone.utc)


def round_epochs(rt, start):
    """[(name, start_height, end_height)] of the GT mainnet records dated after the round start. A record with no
    integer heights is returned with None (F4 then fails: it cannot be shown covered)."""
    out = []
    for g in GT_GLOBS:
        for p in sorted(Path(rt).glob(g)):
            t = record_time(p)
            if t is None or t <= start:
                continue
            try:
                d = json.loads(p.read_text())
            except (OSError, ValueError):
                out.append((p.name, None, None))
                continue
            a, b = d.get('start_height'), d.get('end_height')
            out.append((p.name, a if isinstance(a, int) else None, b if isinstance(b, int) else None))
    return out


def segment_of(text):
    seg = {}
    for k, v in SEG_RE.findall(text or ''):
        try:
            seg[k] = int(v)
        except ValueError:
            seg[k] = None
    return seg.get('segment_from'), seg.get('segment_to')


def recorded_segments(runtime, ec):
    """(R36 B404) the segments of the newest emission_coverage_*.json in runtime, each re-judged by ec._finish from its
    own fields (its recorded 'clean' / 'why_not_clean' are dropped first); [] when there is none or it is unreadable."""
    recs = sorted(Path(runtime).glob('emission_coverage_*.json'))
    if not recs:
        return []
    try:
        d = json.loads(recs[-1].read_text())
    except (OSError, ValueError):
        return []
    out = []
    for s in d.get('segments') or []:
        s = {k: v for k, v in s.items() if k not in ('clean', 'why_not_clean')}
        out.append(ec._finish(s))
    return out


def covered(seg, earlier, ec, recorded=()):
    """merged covered intervals: the live segment (its cleanliness is the live checks' verdict) plus the clean earlier
    live segments and (R36 B404) the clean recorded segments. earlier: [(name, text)] of disclosure_live_*.txt;
    recorded: recorded_segments(); ec: the emission_coverage module. Pure."""
    segs = [s for s in (ec.from_disclosure(t, n) for n, t in earlier) if s] + [s for s in recorded if s.get('clean')]
    if isinstance(seg[0], int) and isinstance(seg[1], int):
        segs.append({'from': seg[0], 'to': seg[1], 'clean': True})
    return ec.join(segs)


def judge(live, seg, epochs, cov=None):
    """(ok, [problems]). live: run_live()'s dict or an exception; seg: (from, to); epochs: round_epochs(); cov: the
    covered intervals (default the live segment alone). Pure."""
    why = []
    if isinstance(live, BaseException) or not isinstance(live, dict) or live.get('ok') is None:
        why.append(f'F1 no live reading ({type(live).__name__}: {live})' if isinstance(live, BaseException)
                   else 'F1 no live reading (ok None)')
        return False, why
    if live.get('ok') is not True:
        bad = [n.split()[0] for n, c, _ in (live.get('checks') or []) if not c]
        why.append(f"F2 live cross-check FAIL: {', '.join(bad) or '?'} ({live.get('file')})")
    sf, st = seg
    if not isinstance(sf, int) or not isinstance(st, int):
        why.append(f'F3 audit segment unreadable: segment_from {sf}, segment_to {st}')
        return False, why
    cov = [[sf, st]] if cov is None else cov
    for name, a, b in epochs:
        if a is None or b is None:
            why.append(f'F4 {name}: no integer start_height/end_height')
        elif not any(x <= a and b <= y for x, y in cov):
            why.append(f'F4 {name}: heights {a}..{b} inside no covered interval (live segment {sf}..{st}; covered {cov[:4]})')
    return not why, why


def main(argv=None, get=None, metrics=None, out=print, dt=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default=str(ROOT))
    ap.add_argument('--since', default=None, help='the round start (ISO; default harness/round.json)')
    a = ap.parse_args(argv)
    root = Path(a.root)
    if a.since:
        start = datetime.datetime.fromisoformat(a.since)
        start = start if start.tzinfo else start.replace(tzinfo=datetime.timezone.utc)
    else:
        start = _load('harness/gametheory/gt_gate.py', 'ds7_gate', ROOT).round_start(root)
    if start is None:
        out('FAIL  disclosure_s7 the round start is unknown')
        return 3
    dt = dt or _load('harness/intel/disclosure_track.py', 'ds7_dt', ROOT)
    kw = {k: v for k, v in (('get', get), ('metrics', metrics)) if v is not None}
    try:
        live = dt.run_live(root, **kw)
    except Exception as e:                                         # noqa: BLE001 — no reading is a FAIL here
        live = e
    seg = (None, None)
    if isinstance(live, dict) and live.get('file'):
        try:
            seg = segment_of((Path(root) / live['file']).read_text())
        except OSError:
            pass
    epochs = round_epochs(root / 'harness/runtime', start)
    ec = _load('harness/forensics/emission_coverage.py', 'ds7_ec', ROOT)
    own = live.get('file') if isinstance(live, dict) else None
    earlier = [(p.name, p.read_text(errors='replace')) for p in sorted((root / 'harness/runtime').glob('disclosure_live_*.txt'))
               if own is None or str(p.relative_to(root)) != own]
    ok, why = judge(live, seg, epochs, covered(seg, earlier, ec, recorded_segments(root / 'harness/runtime', ec)))
    det = (f"live {live.get('file') if isinstance(live, dict) else 'unreadable'}, segment {seg[0]}..{seg[1]}, "
           f"{len(epochs)} GT epoch record(s) since {start.isoformat()}" + ('' if epochs else ' (no GT epoch)'))
    out(('PASS' if ok else 'FAIL') + '  disclosure_s7 ' + det + ('' if ok else ' · ' + '; '.join(why)))
    return 0 if ok else 3


if __name__ == '__main__':
    sys.exit(main())
