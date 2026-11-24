#!/usr/bin/env python3
"""gt_progress.py — read-only progress of a game-theory run from its own event log (R34f, 2026-11-21).

Why: at a GT-B12 check-in two progress lookups failed (rc 1, no impact): the run's stdout file (b12.out) is empty by
design, the events go to <GT_HOME>/runs/<run>/events.jsonl, and the GT_HOME lookup guessed the wrong module path. The
path is now derived here from gtlib.GT_HOME (the one definition), never guessed, and a missing log is a clear answer,
not a failed command (game-theory rft lesson 46).

A run id can be launched more than once and every launch appends to the same log (r34e-pool-mainnet-v4 holds a
06:01 and a 10:08 epoch before the 20:56 launch), so by default only the latest launch is read, from its last
`pool_cycle_start` event; --all reads the whole log. Counting an earlier launch's epochs would overstate an
"unattended N epochs" claim (GT-B12).

Prints the last event, the epochs done with their pool-audit verdicts, any failure events, and the current wait
(height / target / blocks left). No addresses, SCIDs or txids are printed. Never writes, never signals a process.
  python3 -I playbooks/gt_progress.py --run r34e-pool-mainnet-v4 [--since 2026-11-21T22:00] [--all] [--json]
exit 0 log read · 3 no event log for the run (the path is printed)
"""
import argparse, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gtlib  # noqa: E402

FAIL_KINDS = ('error', 'fail', 'abort', 'stop_failures', 'refused')
# R34 (2026-11-22, the chunked mainnet epoch): an event_walk with ok false is the proof budget refusing a walk BY DESIGN
# (gtlib.proof_budget_ok: "fees per credit 11151 > cap 8915", nothing sent); it is a refusal, listed apart, not a failure
BUDGET_REFUSALS = ('event_walk',)
# R34 (2026-11-22, the two-node mainnet audit run r34e-mainnet-v4): gt_cycle launches start with cycle_start, not
# pool_cycle_start, so a gt_cycle run read as '0 launches' and listed failures of the run id's earlier launches as current
START_KINDS = ('pool_cycle_start', 'cycle_start')


def events_path(run, gt_home=None):
    return Path(gt_home or gtlib.GT_HOME) / 'runs' / run / 'events.jsonl'


def summarize(lines, since='', whole=False):
    ev = []
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        try:
            ev.append(json.loads(ln))
        except ValueError:
            continue
    starts = [i for i, e in enumerate(ev) if e.get('kind') in START_KINDS]
    launches = len(starts)
    if starts and not whole:
        ev = ev[starts[-1]:]
    audits, done, fails, refusals = {}, [], [], []
    for e in ev:
        k = str(e.get('kind', ''))
        if since and str(e.get('ts', '')) < since:
            continue
        if k == 'pool_audit':
            audits[e.get('epoch')] = e.get('verdict') or ('PASS' if e.get('ok') else 'FAIL')
        elif k == 'loop_epoch_done':
            done.append(e.get('epoch'))
        if k in BUDGET_REFUSALS and e.get('ok') is False:
            refusals.append({'ts': e.get('ts'), 'kind': k, 'reason': str(e.get('reason', ''))[:160]})
        elif any(f in k for f in FAIL_KINDS) or e.get('ok') is False:
            fails.append({'ts': e.get('ts'), 'kind': k, 'error': str(e.get('error', ''))[:160]})
    last = ev[-1] if ev else {}
    wait = None
    for e in reversed(ev):
        if e.get('kind') == 'wait':
            wait = {'ts': e.get('ts'), 'height': e.get('height'), 'target': e.get('target'), 'left': e.get('left')}
            break
    return {'events': len(ev), 'launches': launches, 'scope': 'all' if whole else 'latest launch', 'last': {'ts': last.get('ts'), 'kind': last.get('kind')},
            'epochs_done': [{'epoch': x, 'audit': audits.get(x)} for x in done], 'failures': fails, 'refusals': refusals,
            'wait': wait}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('--run', required=True)
    p.add_argument('--since', default='')
    p.add_argument('--all', action='store_true', help='read every launch of the run id, not only the latest')
    p.add_argument('--json', action='store_true')
    a = p.parse_args(argv)
    f = events_path(a.run)
    if not f.is_file():
        print(f'no event log for run {a.run}: {f} does not exist (not started, or another GT_HOME)')
        return 3
    s = summarize(f.read_text(encoding='utf-8', errors='replace').splitlines(), a.since, a.all)
    if a.json:
        print(json.dumps(s, indent=1))
        return 0
    print(f"run {a.run} ({s['scope']}, {s['launches']} launches in the log): {s['events']} events · last {s['last']['ts']} {s['last']['kind']}")
    for d in s['epochs_done']:
        print(f"  epoch {d['epoch']} done · pool audit {d['audit']}")
    for x in s['failures']:
        print(f"  FAILURE {x['ts']} {x['kind']} {x['error']}")
    for x in s['refusals']:
        print(f"  refused by the proof budget (by design, nothing sent) {x['ts']} {x['kind']} {x['reason']}")
    if s['wait']:
        w = s['wait']
        print(f"  waiting at {w['height']} for {w['target']} ({w['left']} blocks left, {w['ts']})")
    return 0


if __name__ == '__main__':
    sys.exit(main())
