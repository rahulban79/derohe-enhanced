#!/usr/bin/env python3
"""covratchet.py (R35 B385, FX35-11) — gate G16 'risk coverage does not drop', as a pure function.

Before R35 the ratchet compared the newest coverage snapshot only with earlier snapshots of the SAME miner method
(the hash of harness/miners/mine_coverage.py), so every method change reset it: blockchain/difficulty.go::CheckPowHash
(covered last on 2026-10-22, method None) and p2p/bans.go::load_ban_list (covered last 2026-11-05, method 8ce2e4418369)
lost their page coverage while G16 passed.

Now there are two checks:
  same method    as before: a risk function covered by an earlier snapshot of the newest method and not covered now
                 (and still present) fails G16;
  method change  a risk function covered by ANY earlier snapshot (any method) that still exists and is not covered now
                 must be listed in the carry-over file with a reason ({function, reason}); an unlisted one fails G16,
                 and so does an entry without a reason or one that no longer matches a lost function (the list
                 cannot rot, as harness/intel/detector_allow.json).
The detail also states the blockchain package's risk coverage against the R35 target (B385: >= 20 of its risk
functions); since R36 a snapshot below the target fails G16 (the rows that reach it: mine_findings RISK_PINS).

  covratchet.g16(snapshots, carry)  snapshots = [(name, doc)] oldest first (doc = coverage_<ts>.json), carry = the
                                    parsed carry-over file (or None) -> (ok, detail, info)
"""
import json, re
from pathlib import Path

CARRY_FILE = 'harness/intel/coverage_carryover.json'
COVERED = re.compile(r'coverage risk-function (\S+) covered=1$')
EXISTS = re.compile(r'coverage risk-function (\S+) covered=\d$')
BLOCKCHAIN_TARGET = 20          # R35 B385 target for blockchain/ risk functions covered; gated since R36


def covered_set(doc):
    return {m.group(1) for f in doc.get('facts') or [] for m in [COVERED.match(f)] if m}


def existing_set(doc):
    return {m.group(1) for f in doc.get('facts') or [] for m in [EXISTS.match(f)] if m}


def load_carry(root):
    """the carry-over file parsed, None when absent; ValueError text when unreadable (G16 then fails)."""
    p = Path(root) / CARRY_FILE
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError) as e:
        return {'_error': f'{type(e).__name__}: {e}'}


def g16(snapshots, carry=None):
    """(ok, detail, info) of G16 over [(name, doc)] oldest first. Pure."""
    if not snapshots:
        return False, 'no coverage snapshot: run harness/miners/mine_coverage.py', {}
    name, now = snapshots[-1]
    meth = now.get('method')
    earlier = snapshots[:-1]
    same = [d for _, d in earlier if d.get('method') == meth]
    now_cov, now_all = covered_set(now), existing_set(now)
    ever_same = set().union(*[covered_set(d) for d in same]) if same else set()
    lost_same = sorted((ever_same & now_all) - now_cov)
    ever_any = set().union(*[covered_set(d) for _, d in earlier]) if earlier else set()
    lost_change = sorted((ever_any & now_all) - now_cov - set(lost_same))
    problems = []
    entries = {}
    if isinstance(carry, dict) and carry.get('_error'):
        problems.append(f"{CARRY_FILE} unreadable ({carry['_error']})")
    for e in ((carry.get('carry') or []) if isinstance(carry, dict) else []):
        fn = e.get('function') if isinstance(e, dict) else None
        if not fn or not str(e.get('reason') or '').strip():
            problems.append(f'carry-over entry {fn!r} has no reason')
            continue
        entries[fn] = e
    unlisted = [f for f in lost_change if f not in entries]
    stale = sorted(f for f in entries if f not in lost_change)
    if stale:
        problems.append(f'stale carry-over entr(y/ies) (no longer lost): {stale[:5]}')
    pk = (now.get('packages') or {}).get('blockchain') or {}
    bc = f"blockchain risk {pk.get('risk_covered')}/{pk.get('risk')} (target >= {BLOCKCHAIN_TARGET}, gated)" if pk else 'blockchain risk ?'
    tot = now.get('total') or {}
    # R36 B385: the blockchain target is GATED (it was only reported in R35): below it, G16 fails
    below = bool(pk) and int(pk.get('risk_covered') or 0) < BLOCKCHAIN_TARGET
    if below:
        problems.append(f"blockchain risk coverage {pk.get('risk_covered')}/{pk.get('risk')} below the target {BLOCKCHAIN_TARGET}")
    ok = bool(now_all) and not lost_same and not unlisted and not problems
    det = (f"risk {tot.get('risk_covered')}/{tot.get('risk')}; ratchet over {len(same)} earlier snapshot(s) of method {meth}: "
           f"{len(ever_same)} function(s) ever covered, lost {lost_same[:5]}; across method changes ({len(earlier)} snapshots): "
           f"{len(lost_change)} lost, {len(lost_change) - len(unlisted)} carried over with a reason"
           + (f", UNLISTED {unlisted[:5]}" if unlisted else '') + (f" · {'; '.join(problems)}" if problems else '')
           + f'; {bc}' + ('' if now_all else ' · snapshot has no risk-function facts'))
    return ok, det, {'lost_same': lost_same, 'lost_change': lost_change, 'unlisted': unlisted, 'stale': stale, 'snapshot': name}
