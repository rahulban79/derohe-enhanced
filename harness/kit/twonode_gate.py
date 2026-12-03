#!/usr/bin/env python3
"""twonode_gate.py — R35 KIT check of the two-node round (child rft GT-B129 GT-B130 GT-B133, parent rft B368 / R35-P13).

Over harness/runtime and the record outbox (the newer copy wins; gtlib.runtime_records), against the round start
(gt_gate.round_start: harness/round.json current started_at, else its new_tests_base commit time):
  T1 round       the newest gt_twonode_round_<ts>.json is newer than the round start, names both nodes (`nodes` roles
                 node1, node2) and its gates re-derived (twonode_round.gates, never its own `ok` alone) hold:
                 consensus_intel compare agree, live_window compare agree
  T2 overlap     peer overlap node 1 / node 2 == 0 and node 2 has >= 1 peer (independence gate, N2-08)
  T3 diversity   the diversity vector carries every axis (build, host, peers, bootstrap, restart) with a `diverse` flag
                 and axes_diverse (a report: the number is shown, a missing axis fails)
  T4 bootstrap   one bootstrap provenance entry per node, each with tree_agree True at the common check point
  T5 positive    the newest gt_positive_control_<ts>.json is newer than the round start, every control is caught
                 (re-derived with twonode_round.judge_controls), the relay was stopped, and the sentinel_response record
                 it names exists, is not a dry run, carries the drill label, has triggers >= 1 and passes
                 sentinel_respond.check. A round without a positive-control record FAILS here
  T6 pool pairs  every epoch with both gt_pool_reaudit_mainnet_e<E>.json and _node2.json: pool_audit.pair_records ok
                 (both records name their node, same epoch, identical results); >= 1 pair
  T7 propagation (R36 GT-B159) the newest gt_twonode_propagation_<ts>.json is newer than the round start and its gates
                 re-derived (twonode_round.propagation_gates, never its own `ok` alone) hold: both nodes > 0 first
                 miniblock deliveries in the window and min/max >= the module's PROP_RATIO_MIN (a record's own lower
                 ratio_min is not trusted). A round without a propagation record FAILS here
  python3 -I harness/kit/twonode_gate.py [--json]      exit 0 PASS · 3 FAIL
"""
import argparse, glob, importlib.util, json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
AXES = ('build', 'host', 'peers', 'bootstrap', 'restart')


def _mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def records(pattern, root=ROOT, box=None):
    """[(name, doc or None)] of harness/runtime/<pattern> in the tree and the outbox (outbox wins), sorted by name."""
    bx = Path(box or os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist' / 'record-outbox')
    fs = {Path(f).name: Path(f) for f in glob.glob(str(Path(root) / 'harness/runtime' / pattern))}
    fs.update({Path(f).name: Path(f) for f in glob.glob(str(bx / 'harness/runtime' / pattern))})
    out = []
    for k in sorted(fs):
        try:
            out.append((k, json.loads(fs[k].read_text())))
        except (OSError, ValueError):
            out.append((k, None))
    return out


def _newer(rec, start, GG):
    mt = GG._iso((rec or {}).get('measured_at'))
    return mt is not None and start is not None and mt > start


def gate(root=ROOT, box=None, start=None, mods=None):
    """[{'id', 'ok', 'why'}] (see the module doc). mods = (TR, GG, SR, PA) injectable."""
    TR, GG, SR, PA = mods or (_mod('harness/gametheory/twonode_round.py', 'tg_tr'), _mod('harness/gametheory/gt_gate.py', 'tg_gg'),
                              _mod('playbooks/sentinel_respond.py', 'tg_sr'), _mod('harness/gametheory/pool_audit.py', 'tg_pa'))
    start = start if start is not None else GG.round_start(root)
    out = []

    def add(i, ok, why):
        out.append({'id': i, 'ok': bool(ok), 'why': why})
    rr = records('gt_twonode_round_2*.json', root, box)
    name, rec = rr[-1] if rr else (None, None)
    if not isinstance(rec, dict):
        for i in ('T1', 'T2', 'T3', 'T4'):
            add(i, False, f'no readable gt_twonode_round record ({name}): run twonode_round.py round (or s7)')
    else:
        g, ok = TR.gates(rec)
        new = _newer(rec, start, GG)
        add('T1', new and g['provenance'] and g['consensus_agree'] and g['live_window_agree'] and rec.get('ok') is ok,
            f"{name}: newer than the round start {new}, nodes {[n.get('role') for n in rec.get('nodes') or []]}, consensus "
            f"agree {g['consensus_agree']}, live_window agree {g['live_window_agree']}, record ok {rec.get('ok')} re-derived {ok}")
        pe = rec.get('peers') or {}
        add('T2', g['peer_overlap_zero'], f"peers n1 {pe.get('n1')} n2 {pe.get('n2')} overlap {pe.get('overlap')}")
        dv = rec.get('diversity') or {}
        miss = [a for a in AXES if not isinstance(dv.get(a), dict) or 'diverse' not in dv[a]]
        add('T3', not miss and isinstance(dv.get('axes_diverse'), int),
            f"axes diverse {dv.get('axes_diverse')}/{dv.get('axes')} " + ' '.join(f"{a} {(dv.get(a) or {}).get('diverse')}" for a in AXES)
            + (f' · missing {miss}' if miss else ''))
        bt = rec.get('bootstrap') or []
        add('T4', g['bootstrap_tree_agree'] and [b.get('role') for b in bt] == ['node1', 'node2'],
            '; '.join(f"{b.get('role')} pruned {b.get('prunedheight')} tree_agree {b.get('tree_agree')} at {b.get('check_topoheight')}" for b in bt) or 'no entries')
    pr = records('gt_positive_control_2*.json', root, box)
    pname, pc = pr[-1] if pr else (None, None)
    if not isinstance(pc, dict):
        add('T5', False, 'no positive-control record this round: run twonode_round.py positive-control')
    else:
        caught = TR.judge_controls(pc.get('controls') or {})
        sname = ((pc.get('controls') or {}).get('sentinel_respond') or {}).get('record')
        sdoc = dict(records(sname, root, box)).get(sname) if sname and re.fullmatch(r'sentinel_response_[\w.-]+\.json', sname) else None
        st = (sdoc or {}).get('status') or {}
        sr_ok = (isinstance(sdoc, dict) and not SR.check(sdoc) and st.get('dry_run') is False and st.get('drill') == TR.DRILL
                 and len(st.get('triggers') or []) >= 1)
        new = _newer(pc, start, GG)
        add('T5', new and all(caught.values()) and (pc.get('relay') or {}).get('stopped') is True and sr_ok,
            f"{pname}: newer than the round start {new}, caught {caught}, relay stopped {(pc.get('relay') or {}).get('stopped')}, "
            f"sentinel record {sname} non-dry-run drill with triggers {len(st.get('triggers') or [])} {'ok' if sr_ok else 'NOT ok'}")
    a = dict(records('gt_pool_reaudit_mainnet_e*.json', root, box))
    pairs = []
    for k in sorted(a):
        m = re.fullmatch(r'gt_pool_reaudit_mainnet_e(\d+)\.json', k)
        if m and f'gt_pool_reaudit_mainnet_e{m.group(1)}_node2.json' in a:
            pairs.append((m.group(1), PA.pair_records(a[k], a[f'gt_pool_reaudit_mainnet_e{m.group(1)}_node2.json'])))
    add('T6', bool(pairs) and all(p['ok'] for _, p in pairs),
        '; '.join(f"e{e} roles {p['roles']} match {p['match']} ok {p['ok']}" for e, p in pairs) or 'no node1/node2 re-audit pair')
    pp = records('gt_twonode_propagation_2*.json', root, box)
    qname, prop = pp[-1] if pp else (None, None)
    if not isinstance(prop, dict):
        add('T7', False, 'no propagation record this round: run twonode_round.py propagation')
    else:
        g, ok, ratio = TR.propagation_gates(prop, TR.PROP_RATIO_MIN)
        new = _newer(prop, start, GG)
        nd = prop.get('nodes') or {}
        add('T7', new and ok,
            f"{qname}: newer than the round start {new}, first deliveries n1 {(nd.get('node1') or {}).get('first')} n2 "
            f"{(nd.get('node2') or {}).get('first')} over {prop.get('window_s')} s, ratio {ratio} (bound {TR.PROP_RATIO_MIN}), "
            f"gates {g}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    res = gate()
    if a.json:
        print(json.dumps(res, indent=1))
    for r in res:
        print(f"{'PASS' if r['ok'] else 'FAIL'}  {r['id']} {r['why'][:400]}")
    ok = all(r['ok'] for r in res)
    print(f"twonode_gate: {'PASS' if ok else 'FAIL'} ({sum(r['ok'] for r in res)}/{len(res)})")
    return 0 if ok else 3


if __name__ == '__main__':
    sys.exit(main())
