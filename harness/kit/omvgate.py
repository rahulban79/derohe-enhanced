#!/usr/bin/env python3
"""omvgate.py — R34 WS2 KIT gate: the records of the outside-miner value workstream are present, consistent and honest,
and no page or rft text claims a MEASURED network hashrate gain below its detection threshold.

  OMV1  harness/runtime/gt_omv_mainnet.json passes miner_value.check (split = fees, OMV = outside part, no key/address/
        path, MAT valued 0 DERO, no challenge on a non-over-claim) and every recorded call is resolved (bh at read time)
  OMV2  harness/runtime/gt_watch_mainnet.json passes gt_watch.check (only definite over-claims challenged, coverage =
        checked / outside claims, poll interval <= 100 blocks)
  OMV3  harness/runtime/gt_watch_drill_sim.json: the drill passed with an upheld challenge and no false challenge
  OMV4  harness/runtime/gt_sponsor_preflight_sim.json passes gt_sponsor.preflight_check (T/R <= 0.1, DVM ok)
  OMV5  harness/runtime/gt_sizing_last.json carries an R8 decision that is ok (fee reserve first, the split declared)
        and its planned_calls cover min_calls (the calls the plan's own amounts imply; verifier fix B2)
  OMV6  every hashrate sentence of the texts (default: artifacts/dero-game-theory-rft.md and
        artifacts/dero-enhanced-game-theory.html) passes miner_value.claim_ok against the OMV record

  python3 -I harness/kit/omvgate.py [--root DIR] [--text FILE ...]      exit 0 PASS · 3 FAIL
Library: gate(records, texts, mods) -> [(id, ok, detail)] (pure given the loaded modules).
"""
import argparse, importlib.util, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RECORDS = {'omv': 'harness/runtime/gt_omv_mainnet.json', 'watch': 'harness/runtime/gt_watch_mainnet.json',
           'drill': 'harness/runtime/gt_watch_drill_sim.json', 'preflight': 'harness/runtime/gt_sponsor_preflight_sim.json',
           'sizing': 'harness/runtime/gt_sizing_last.json'}
TEXTS = ('artifacts/dero-game-theory-rft.md', 'artifacts/dero-enhanced-game-theory.html')


def load_mods(root):
    out = {}
    for n, rel in (('mv', 'harness/gametheory/miner_value.py'), ('gw', 'playbooks/gt_watch.py'), ('gs', 'playbooks/gt_sponsor.py')):
        for p in (Path(root) / 'harness/gametheory', Path(root) / 'playbooks'):
            if str(p) not in sys.path:
                sys.path.insert(0, str(p))
        spec = importlib.util.spec_from_file_location(f'omvgate_{n}', Path(root) / rel)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        out[n] = m
    return out


def gate(records, texts, mods):
    """records = {name: dict or None}, texts = {name: str}. Pure given mods."""
    mv, gw, gs = mods['mv'], mods['gw'], mods['gs']
    res = []
    o = records.get('omv')
    if o is None:
        res.append(('OMV1', False, 'no OMV record'))
    else:
        bad = mv.check(o)
        un = (o.get('total') or {}).get('unresolved')
        res.append(('OMV1', not bad and un == 0, '; '.join(bad) or f'unresolved calls {un}'))
    w = records.get('watch')
    res.append(('OMV2', w is not None and not gw.check(w), 'no watcher record' if w is None else ('; '.join(gw.check(w)) or f'coverage {w.get("coverage")}')))
    d = records.get('drill') or {}
    res.append(('OMV3', d.get('ok') is True and d.get('upheld_challenge') is True and d.get('false_challenges') == 0,
                f"ok {d.get('ok')} upheld {d.get('upheld_challenge')} false {d.get('false_challenges')}"))
    p = records.get('preflight')
    res.append(('OMV4', p is not None and not gs.preflight_check(p), 'no preflight record' if p is None else ('; '.join(gs.preflight_check(p)) or 'ok')))
    r8 = (records.get('sizing') or {}).get('r8') or {}
    calls_ok = isinstance(r8.get('min_calls'), int) and int(r8.get('planned_calls') or 0) >= r8['min_calls']    # B2
    res.append(('OMV5', r8.get('ok') is True and (r8.get('tiers') or {}).get('1_fee_reserve', 0) > 0 and calls_ok,
                r8.get('refused') or (f"tiers {r8.get('tiers')}, planned_calls {r8.get('planned_calls')} >= min_calls {r8.get('min_calls')}"
                                      if calls_ok else f"planned_calls {r8.get('planned_calls')} below min_calls {r8.get('min_calls')}")))
    refused = []
    for name, t in texts.items():
        for s, ok, why in mv.scan_text(t, o or {}):
            if not ok:
                refused.append(f'{name}: {s[:80]} ({why[:80]})')
    res.append(('OMV6', not refused, '; '.join(refused) or f'{sum(len(mv.scan_text(t, o or {})) for t in texts.values())} hashrate sentence(s) ok'))
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--root', default=str(ROOT))
    ap.add_argument('--text', action='append', default=None)
    a = ap.parse_args(argv)
    root = Path(a.root)
    recs = {}
    for k, rel in RECORDS.items():
        f = root / rel
        recs[k] = json.loads(f.read_text()) if f.exists() else None
    texts = {}
    for rel in a.text or TEXTS:
        f = Path(rel) if Path(rel).is_absolute() else root / rel
        if f.exists():
            texts[f.name] = f.read_text(errors='replace')
    res = gate(recs, texts, load_mods(root))
    for i, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {i} {det[:300]}")
    good = all(ok for _, ok, _ in res)
    print(f'omvgate: {"PASS" if good else "FAIL"} {sum(ok for _, ok, _ in res)}/{len(res)}')
    return 0 if good else 3


if __name__ == '__main__':
    sys.exit(main())
