#!/usr/bin/env python3
"""R36 B340: the genesis census cursor (rolling tile E). Each census run scans only cursor..tip, never genesis again.

The R30 genesis..tip census (genesis_r30.py run, the stage ~/derohe-persist/forensics_raw_r30/genesis/run) verified
0..7,876,000; its checkpoint is append-only and resumable (progress.json next_topo, txids.bin / regkeys.bin sidecars
truncated to the checkpointed count on resume). The coverage map (derived/coverage.json, coverage.py) names the last
done tile (D, ..7,876,000) and the rolling pending tile E (7,876,001..tip). The cursor is the first height NOT yet
verified: it must equal both the stage's next_topo and the last done tile's hi + 1. A run planned from anywhere else
(genesis, or a height the checkpoint has not reached) is refused.

  python3 -I harness/forensics/census_cursor_r36.py plan --tip T [--stage DIR] [--coverage FILE] [--out FILE]
`plan` is offline: it writes the cursor record and prints the resume command (the run itself is a network step for the
coordinator: public read-only endpoints, never our own node).
"""
import argparse, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
STAGE = Path.home() / 'derohe-persist' / 'forensics_raw_r30' / 'genesis' / 'run'
COV = 'forensics/r30/derived/coverage.json'
OUT = 'harness/runtime/r36_census_cursor.json'


def last_done_hi(cov):
    """hi of the last tile whose every non-undecidable cell is done, scanning tiles in height order (pure)"""
    hi = None
    for t in sorted(cov.get('tiles') or [], key=lambda t: t['lo']):
        states = {c.get('state') for k, c in (t.get('cells') or {}).items() if k not in ('dc2', 'sc_payouts', 'state_root')}
        if states == {'done'}:
            hi = t['hi']
        else:
            break
    return hi


def plan(cov, progress, tip):
    """the next scan range from the coverage map and the stage progress (pure). Refuses instead of guessing."""
    hi = last_done_hi(cov)
    nxt = (progress or {}).get('next_topo')
    why = []
    if hi is None:
        why.append('no done tile in the coverage map')
    if not isinstance(nxt, int):
        why.append('the stage has no next_topo')
    if hi is not None and isinstance(nxt, int) and nxt != hi + 1:
        why.append(f'stage next_topo {nxt} != last done tile hi + 1 ({hi + 1})')
    cursor = hi + 1 if hi is not None else None
    if cursor is not None and cursor <= 0:
        why.append('a cursor at genesis would rescan the whole chain')
    if cursor is not None and not (isinstance(tip, int) and tip >= cursor):
        why.append(f'tip {tip} is not above the cursor {cursor}')
    ok = not why
    return {'kind': 'r36_census_cursor', 'row': 'B340', 'cursor': cursor if ok else 'refused', 'to': tip if ok else 'refused',
            'blocks': (tip - cursor + 1) if ok else 0, 'last_done_tile_hi': hi, 'stage_next_topo': nxt,
            'rescan_avoided_blocks': cursor if ok else 0, 'refused': why,
            'tile': 'E (rolling: cursor..tip; it becomes done when the run ends and the next E starts at its hi + 1)'}


def command(p, stage='<APFS clone of the genesis run stage>'):
    if p['cursor'] == 'refused':
        return None
    return (f"nice -n 15 python3 -I harness/forensics/genesis_r30.py run --priv ~/derohe-persist/forensics_private "
            f"--stage {stage} --decoder <tools/forensics/b182deep2 binary> --from 0 --to {p['to']}"
            f"  # resumes at the checkpoint's next topo {p['cursor']} (R36: genesis_r30 refuses a mid-chain --from)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    p = sp.add_parser('plan'); p.add_argument('--tip', type=int, required=True); p.add_argument('--stage', default=str(STAGE))
    p.add_argument('--coverage', default=str(ROOT / COV)); p.add_argument('--out', default=str(ROOT / OUT))
    a = ap.parse_args(argv)
    cov = json.loads(Path(a.coverage).read_text())
    pp = Path(a.stage) / 'progress.json'
    prog = json.loads(pp.read_text()) if pp.exists() else None
    rec = plan(cov, prog, a.tip)
    rec['command'] = command(rec)
    Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    print(json.dumps({k: rec[k] for k in ('cursor', 'to', 'blocks', 'refused')}))
    return 0 if rec['cursor'] != 'refused' else 4


if __name__ == '__main__':
    sys.exit(main())
