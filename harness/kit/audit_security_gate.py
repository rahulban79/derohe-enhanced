#!/usr/bin/env python3
"""audit_security_gate.py — r34 WS3 KIT check (D-GT-51/52, GT-B71..75): the records that answer the user's security
concern must exist, be well-formed and say what they measured, before a round can claim them.

Checks, over harness/runtime (and the record outbox, the newer copy wins):
  V1 gt_audit_verify_<net>.json      audit_verify.check() passes; every settled round has a verdict; no round outside
                                     the vocabulary; every alarm (alarms_not_drill, and drill_failures: a failed
                                     positive control) is ANSWERED: a sentinel_response record that is not a dry run,
                                     whose status.triggers names that round (source C1 / drill), whose notify step ran
                                     ok, and whose record time `at` is not before the verify record's measured_at
                                     (record timestamps, never file mtimes: a checkout or copy rewrites those). A quiet
                                     response or a response to another round answers nothing (r34 WS3 fix B2)
  V2 gt_auditor_identity_<net>.json  auditor_identity.check() passes; tags_ok; the rounds' independently_audited equals
                                     weight_external > 0 (never a raw count)
  V3 gt_audit_cluster_<net>.json     audit_cluster.check() passes (optional: absent is reported, not failed)
  V4 sentinel_response_*.json        sentinel_respond.check() passes for each
  V5 detection_capable               from the newest cycle_audit record: `nodes_distinct` >= 2 AND no round with
                                     chain_agree False (its `detection` list). R34 GT-B102: on mainnet V5 FAILS when
                                     nodes_distinct < 2 or a round's chain_agree is False (it passed always before:
                                     record 20261121T021759 round 1 had chain_agree False and still read detection-
                                     capable); no cycle_audit record is reported (ok None), not failed; the sim reports.
                                     R35 GT-B126: on mainnet V5 reads min(cycle_audit nodes_distinct, the newest
                                     audit_verify verifier_nodes_distinct) and FAILS when the two differ, either is < 2
                                     or absent, or a round's chain_agree is not True (None: a tree hash not compared)
  R35 GT-B126: V1 on mainnet also FAILS when the record's verifier_nodes_distinct < 2 (one seal over every verifier node)
  and (GT-B127) when its verifier_chain_agree is not True (False: the verifier nodes differ at upto; None: not compared)
  python3 -I harness/kit/audit_security_gate.py [--network mainnet] [--json]
Exit 0 PASS · 3 FAIL · 2 a required record is missing.
"""
import argparse, glob, importlib.util, json, os, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str((ROOT / rel).parent))
    spec.loader.exec_module(m)
    return m


def newest(pattern, box=None):
    """the newest of harness/runtime/<pattern> in the tree and the record outbox (by name, then the outbox copy)."""
    box = Path(box or os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist/record-outbox')
    fs = {Path(f).name: Path(f) for f in glob.glob(str(ROOT / 'harness/runtime' / pattern))}
    fs.update({Path(f).name: Path(f) for f in glob.glob(str(box / 'harness/runtime' / pattern))})
    return [fs[k] for k in sorted(fs)]


def _ts(s):
    """an ISO-8601 record time (+00:00 or -0800 offsets) as epoch seconds, None when absent or unparseable. Pure."""
    import datetime
    try:
        d = datetime.datetime.fromisoformat(str(s))
    except (TypeError, ValueError):
        return None
    return d.timestamp() if d.tzinfo else None


def answered(alarm, source, vdoc, responses):
    """True when one of the response docs answers verify alarm round `alarm` of `source` (see V1). Pure."""
    vt = _ts(vdoc.get('measured_at'))
    if vt is None:
        return False
    for r in responses:
        st = (r or {}).get('status') or {}
        rt = _ts((r or {}).get('at'))
        if st.get('dry_run') or rt is None or rt < vt:
            continue
        if not any(s.get('step') == 'notify' and s.get('ok') for s in r.get('steps') or []):
            continue
        if any(x.get('source') == source and x.get('round') == alarm for x in st.get('triggers') or []):
            return True
    return False


def gate(network='mainnet', box=None):
    out = {'network': network, 'checks': [], 'detection_capable': None}

    def add(cid, ok, why):
        out['checks'].append({'id': cid, 'ok': ok, 'why': why})
    AV = _mod('harness/gametheory/audit_verify.py', 'audit_verify_gate')
    AI = _mod('harness/gametheory/auditor_identity.py', 'auditor_identity_gate')
    AC = _mod('harness/gametheory/audit_cluster.py', 'audit_cluster_gate')
    SR = _mod('playbooks/sentinel_respond.py', 'sentinel_respond_gate')
    CA = _mod('harness/gametheory/cycle_audit.py', 'cycle_audit_gate')     # R35 GT-B132: mixed_source
    vf = newest(f'gt_audit_verify_{network}.json', box)
    resp = newest('sentinel_response_*.json', box)
    if not vf:
        add('V1', None, 'no gt_audit_verify record')
    else:
        d = json.loads(vf[-1].read_text())
        bad = AV.check(d)
        alarms = [('C1', a) for a in d.get('alarms_not_drill') or []] + [('drill', a) for a in d.get('drill_failures') or []]
        docs = []
        for f in resp:
            try:
                docs.append(json.loads(f.read_text()))
            except (OSError, ValueError):
                continue
        open_ = [f'{s} {a}' for s, a in alarms if not answered(a, s, d, docs)]
        vnd = d.get('verifier_nodes_distinct')
        out['verifier_nodes_distinct'] = vnd
        if network == 'mainnet' and not (isinstance(vnd, int) and vnd >= 2):      # R35 GT-B126
            bad = list(bad) + [f'verifier_nodes_distinct {vnd} < 2 (one verifier node)']
        vca = d.get('verifier_chain_agree')
        out['verifier_chain_agree'] = vca
        if network == 'mainnet' and vca is not True:      # R35 GT-B127 verifier: a fork / tree split is never a pass
            bad = list(bad) + [f'verifier_chain_agree {vca} (the verifier nodes did not prove the same hash and tree hash at upto)']
        add('V1', not bad and not open_,
            '; '.join(bad) or ((f"alarms {[f'{s} {a}' for s, a in alarms]} " + (f'NOT answered by sentinel_respond: {open_}' if open_ else 'answered'))
                               if alarms else f"{len(d['rounds'])} rounds: " + ', '.join(f"{k} {v}" for k, v in d['summary'].items() if v)))
    idf = newest(f'gt_auditor_identity_{network}.json', box)
    if not idf:
        add('V2', None, 'no auditor_identity record')
    else:
        d = json.loads(idf[-1].read_text())
        bad = AI.check(d)
        add('V2', not bad and d['summary']['tags_ok'], '; '.join(bad) or
            f"weight ours {d['summary']['weight_ours']} external {d['summary']['weight_external']}, "
            f"rounds independently audited {d['summary']['rounds_independently_audited']}")
    cf = newest(f'gt_audit_cluster_{network}.json', box)
    if cf:
        d = json.loads(cf[-1].read_text())
        bad = AC.check(d)
        add('V3', not bad, '; '.join(bad) or f"clusters {[c['members'] for c in d['clusters']]}")
    else:
        add('V3', True, 'no cluster record (optional)')
    sb = [f.name for f in resp if SR.check(json.loads(f.read_text()))]
    add('V4', not sb, f'{len(resp)} response record(s)' + (f'; bad: {sb}' if sb else ''))
    ca = newest(f'gt_cycle_audit_{network}*.json', box)
    nd, det, mixed = None, [], False
    for f in reversed(ca):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        nd, det = d.get('nodes_distinct'), d.get('detection') or []
        if nd is not None:
            mixed = CA.mixed_source(d)          # R35 GT-B132: this audit's chain side came from more than one node
            break
    agree = None if nd is None else not any(x.get('chain_agree') is False for x in det)
    vnd = out.get('verifier_nodes_distinct')
    if network == 'mainnet' and nd is not None:     # R35 GT-B126/B127: both counts, one truth; None is not agreement
        agree = agree and all(x.get('chain_agree') is True for x in det)
        nd_eff = min(nd, vnd) if isinstance(vnd, int) else None
        out['detection_capable'] = bool(nd_eff is not None and nd_eff >= 2 and vnd == nd and agree and not mixed)
    else:
        nd_eff = nd
        out['detection_capable'] = bool(nd is not None and nd >= 2 and agree and not mixed)
    out['nodes_distinct'] = nd
    out['nodes_distinct_min'] = nd_eff
    out['chain_agree'] = agree
    out['mixed_source'] = mixed
    v5 = None if nd is None else (out['detection_capable'] if network == 'mainnet' else True)   # R34 GT-B102
    add('V5', v5, f'nodes_distinct {nd} (cycle_audit), verifier_nodes_distinct {vnd} (audit_verify), min {nd_eff}, '
        f'chain_agree {agree}, mixed_source {mixed}: ' + ('detection-capable' if out['detection_capable'] else
        ('NOT detection-capable: ' + ('no cycle_audit record' if nd is None else
                                      ('mixed-source audit: single-source not proven, re-read pinned (cycle_audit.py --pin --write)'
                                       if mixed else
                                       ('one node' if (nd_eff if nd_eff is not None else 0) < 2 else
                                        ('the two counts differ' if network == 'mainnet' and vnd != nd else
                                         'the nodes disagree at upto (chain_agree not True)')))))))
    req = [c for c in out['checks'] if c['id'] in ('V1', 'V2')]
    out['missing'] = [c['id'] for c in req if c['ok'] is None]
    out['ok'] = all(c['ok'] for c in out['checks'] if c['ok'] is not None) and not out['missing']
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', default='mainnet')
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    g = gate(a.network)
    if a.json:
        print(json.dumps(g, indent=1))
    for c in g['checks']:
        print(f"{'PASS' if c['ok'] else ('MISSING' if c['ok'] is None else 'FAIL')} {c['id']} {c['why']}")
    print(f"audit security gate {'PASS' if g['ok'] else 'FAIL'} (detection_capable {g['detection_capable']})")
    return 2 if g['missing'] else (0 if g['ok'] else 3)


if __name__ == '__main__':
    sys.exit(main())
