#!/usr/bin/env python3
"""gt_gate.py — r32 gate G35 (artifacts/dero-game-theory-rft.md §0.2): the game-theory layer is proven and private.

G35 passes iff
  1. harness/runtime/gt_pipeline_last.json exists, is at most MAX_AGE_DAYS old, and every stage it ran PASSED, with the
     research, discovery, implementation, debug and enhancement stages among them (the playbook stage too);
  2. every econsim check in it is ok;
  3. every GO mechanism of gametheory/mechanisms.json has its contract file, and every NO-GO entry carries a reason;
     r34 (W34-10): the ledger is linked to econsim (econsim.mechanism_ledger_issues: every alternative has a reason, a
     parent entry and a registered econsim check; every GO-CANDIDATE is listed), and those checks hold NOW (econsim of
     this tree is run, so a GO-CANDIDATE whose safety check fails fails G35 even before the pipeline record is renewed);
  4. no banned address (banguard, D-GT-2) occurs in gametheory/, playbooks/, harness/gametheory/, the child rft or the
     game-theory artifact page; where the private ban file is absent (a public clone) this part is labelled SKIPPED.

r34 G37 (WS1; child rft §4 goal 6, §6 step G; D-GT-47/48): the R32–R34 objectives are coherent. PASS iff
  1. the KAT harness/kat/test_gt_objective_coherence_r34.py passes (OC1..OC8, a planted defect and a mutation each);
  2. this tree's gt_coherence evaluation is sound (36 pairs, every tension with its rule and proof) and EVERY tension
     pair's proof holds (a missing record is UNMEASURED and fails here; it is never read as 0 or as true), with no
     check FAILED or PENDING;
  3. harness/runtime/gt_objectives_mainnet.json carries step G for the current round (harness/round.json current),
     is at most MAX_AGE_DAYS old and equals the live evaluation (else: stale, re-run step G).

r34 G38 (integration; child rft D-GT-49..56, §6 step G): the WS2-WS5 records that feed step G are sound NOW. PASS iff
  omvgate (WS2 OMV1..OMV6), audit_security_gate (WS3 V1..V5), supply_lock --check (WS4), pool_v4 --check and
  --integration (WS5: pre-flight + lock exercise; lock gates, S record, R8 surplus) and coherence_feeds --check (the
  K1..K4 / R6 / R7 / R2 fields equal their derivation) all pass, and (r34 close GT-B39) retired_audit --check: every
  retired contract of ours holds 0 DERO and 0 assets (a retired pool: 0 stakes, balance = pots + burned). A part that
  cannot run fails the gate.

  python3 -I harness/gametheory/gt_gate.py         prints G35, G36, G37 and G38; exit 0 G35 PASS · 3 G35 FAIL
  python3 -I harness/gametheory/gt_gate.py --g38   G38 only; exit 0 PASS · 3 FAIL
  python3 -I harness/gametheory/gt_gate.py --g37   G37 only (PASS / PENDING / FAIL); exit 0 PASS · 3 PENDING or FAIL
"""
import datetime, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import banguard  # noqa: E402

MAX_AGE_DAYS = 14
NEED = ('research', 'discovery', 'implementation', 'debug', 'enhancement', 'playbook')
SCAN = ['gametheory', 'playbooks', 'harness/gametheory', 'artifacts/dero-game-theory-rft.md',
        'artifacts/dero-enhanced-game-theory.html']


def r34_ledger(root, mech, why):
    """r34 W34-10: run THIS tree's econsim, check the mechanisms ledger against its registry and the alternatives'
    checks; appends to why; returns 'G/N/X ok k/n' (GO-CANDIDATE / NEEDS-RESEARCH / NO-GO counts, linked checks ok)."""
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location('econsim_g35', Path(root) / 'harness/gametheory/econsim.py')
        e = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(e)
        res = e.analyse(32)
    except Exception as x:  # noqa: BLE001 — an econsim that does not run fails the gate
        why.append(f'econsim does not run: {type(x).__name__}: {x}')
        return 'n/a'
    for i in e.mechanism_ledger_issues(mech, dict(e.R34_CHECKS)):
        why.append(f'ledger: {i}')
    ok_by = {}
    for c in res['checks']:
        if c['check'].startswith('['):
            ok_by[c['check'][1:c['check'].index(']')]] = c['ok']
    linked = [m for m in mech if str(m.get('id', '')).startswith('ALT-')]
    bad = [m['id'] for m in linked if m.get('econsim_check') and not ok_by.get(m['econsim_check'])]
    if bad:
        why.append(f'alternatives whose econsim check fails: {bad[:4]}')
    n = {s: sum(1 for m in linked if m.get('status') == s) for s in ('GO-CANDIDATE', 'NEEDS-RESEARCH', 'NO-GO')}
    return (f"{n['GO-CANDIDATE']}/{n['NEEDS-RESEARCH']}/{n['NO-GO']} (GO-CANDIDATE/NEEDS-RESEARCH/NO-GO), "
            f"checks ok {len(linked) - len(bad)}/{len(linked)}")


def g35(root=ROOT, now=None):
    root = Path(root)
    now = now or datetime.datetime.now().astimezone()
    why = []
    lp = root / 'harness/runtime/gt_pipeline_last.json'
    try:
        last = json.loads(lp.read_text())
    except (OSError, ValueError):
        return False, 'no gt_pipeline record (run harness/gametheory/gt_pipeline.py)'
    try:
        ts = datetime.datetime.strptime(last['ts'], '%Y%m%dT%H%M%S').astimezone()
        if (now - ts).days > MAX_AGE_DAYS:
            why.append(f"record {last['ts']} older than {MAX_AGE_DAYS} days")
    except (KeyError, ValueError):
        why.append('record without a timestamp')
    v = last.get('verdict', {})
    missing = [s for s in NEED if s not in v]
    failed = [s for s, ok in v.items() if not ok]
    if missing:
        why.append(f'stages not run: {missing}')
    if failed:
        why.append(f'stages failed: {failed}')
    checks = last.get('econsim_checks') or []
    bad = [c['check'] for c in checks if not c.get('ok')]
    if not checks:
        why.append('no econsim checks in the record')
    if bad:
        why.append(f'econsim checks failed: {bad[:3]}')
    try:
        mech = json.loads((root / 'gametheory/mechanisms.json').read_text())['mechanisms']
    except (OSError, ValueError, KeyError):
        mech = []
        why.append('gametheory/mechanisms.json unreadable')
    for m in mech:
        if m.get('status') == 'GO' and not (root / 'gametheory/contracts' / m.get('contract', '?')).exists():
            why.append(f"{m['id']}: contract file missing")
        if m.get('status') == 'NO-GO' and not m.get('reason'):
            why.append(f"{m['id']}: NO-GO without a reason")
    alts = r34_ledger(root, mech, why)
    scan = 'SKIPPED (no private ban file)'
    try:
        hs = banguard.load_hashes()
        hits = []
        for rel in SCAN:
            p = root / rel
            files = [p] if p.is_file() else [f for f in p.rglob('*') if f.is_file() and f.suffix in ('.py', '.go', '.bas', '.json', '.md', '.html', '.txt')] if p.exists() else []
            for f in files:
                if banguard.scan_text(f.read_text(errors='ignore'), hs):
                    hits.append(str(f.relative_to(root)))
        scan = f'{len(hits)} banned-address file(s)'
        if hits:
            why.append(f'banned address in {hits[:3]}')
    except (OSError, ValueError):
        pass
    det = (f"record {last.get('ts')} stages {sum(1 for x in v.values() if x)}/{len(v)} · econsim "
           f"{len(checks) - len(bad)}/{len(checks)} · mechanisms {len(mech)} · alternatives {alts} · scan {scan}")
    return (not why), det + ('' if not why else ' · ' + '; '.join(why))



# r32 G36 (the user, 2026-11-15: "i need a working real solution and not just simulation"; child rft D-GT-5): the round
# is DONE only when one full MAINNET cycle is measured end to end. Report-only (INFO) until then, with the blocker.
CYCLE = ('registered', 'mined_credited', 'roles_funded', 'contract_deployed', 'game_settled')


def g36(root=ROOT):
    p = Path(root) / 'harness/runtime/gt_mainnet_cycle.json'
    try:
        c = json.loads(p.read_text())
    except (OSError, ValueError):
        return 'INFO', 'IN PROGRESS: no mainnet cycle record (harness/runtime/gt_mainnet_cycle.json)'
    steps = c.get('steps', {})
    done = [s for s in CYCLE if (steps.get(s) or {}).get('status') == 'measured' and (steps.get(s) or {}).get('evidence')]
    if len(done) == len(CYCLE):
        # r32 run 9: game_settled stands only with the chain audit of the same record (entrants read from the contract,
        # mining taken out of the payoffs, payoffs summing to -fees); a record's own verdict is not enough
        try:
            au = json.loads((Path(root) / 'harness/runtime/gt_cycle_audit_mainnet.json').read_text())
        except (OSError, ValueError):
            return 'INFO', 'IN PROGRESS: mainnet cycle 5/5 recorded; game_settled awaits the chain audit (cycle_audit.py --write)'
        ev = (steps.get('game_settled') or {}).get('evidence')
        if au.get('record') != ev or not au.get('game_settled') or not (au.get('sum_check') or {}).get('ok'):
            return 'INFO', (f"IN PROGRESS: the chain audit does not confirm game_settled (record {au.get('record')} vs {ev}, "
                            f"settled {au.get('game_settled')}, sum_check {(au.get('sum_check') or {}).get('ok')})")
        return True, (f"mainnet cycle measured {len(done)}/{len(CYCLE)}; chain audit: genuine rounds {au.get('genuine_rounds')}, "
                      f"solo {au.get('solo_rounds')}, net payoff {au.get('net_game_payoff_atomic')}, fees {au.get('fees_total_atomic')}")
    nxt = next(s for s in CYCLE if s not in done)
    return 'INFO', (f"IN PROGRESS: mainnet cycle {len(done)}/{len(CYCLE)} measured; next {nxt}; blocker: "
                    f"{(steps.get(nxt) or {}).get('blocker') or c.get('blocker') or 'pending'}")


KAT37 = 'harness/kat/test_gt_objective_coherence_r34.py'


def _coherence(root):
    import importlib.util
    spec = importlib.util.spec_from_file_location(f'gt_coherence_g37_{abs(hash(str(root)))}', Path(root) / 'harness/gametheory/gt_coherence.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def g37(root=ROOT, kat=None, now=None, ev=None):
    """(ok, detail). kat: None runs the KAT (subprocess), else its given rc; ev: an evaluation to judge (the KAT
    injects one), else this tree's."""
    st, det = g37_status(root, kat, now, ev)
    return st == 'PASS', det


def g37_status(root=ROOT, kat=None, now=None, ev=None):
    """('PASS' | 'PENDING' | 'FAIL', detail): PENDING when the ONLY reasons are tension proofs still UNMEASURED and
    checks still PENDING (their record / input not yet in the tree); any failed check or proof, a KAT failure, a
    missing, stale or foreign-round step-G record is FAIL. run_gates reports PENDING as INFO until the round closes."""
    import subprocess
    soft = []
    root = Path(root)
    now = now or datetime.datetime.now().astimezone()
    why = []
    if kat is None:
        try:
            kat = subprocess.run(['nice', '-n', '15', sys.executable, '-I', str(root / KAT37)], cwd=root, capture_output=True,
                                 text=True, timeout=600).returncode
        except (OSError, subprocess.TimeoutExpired) as x:
            kat = f'{type(x).__name__}'
    if kat != 0:
        why.append(f'KAT {KAT37} rc {kat}')
    try:
        C = _coherence(root)
        ev = ev or C.evaluate(root)
    except Exception as x:  # noqa: BLE001 — an evaluation that does not run fails the gate
        return False, f'gt_coherence does not run: {type(x).__name__}: {x}'
    sp = C.structure_problems(ev)
    if sp:
        why.append(f'structure: {sp[:2]}')
    tens = {p: e for p, e in ev['pairs'].items() if e['v'] == 'T'}
    open_ = {p: e['holds'] for p, e in tens.items() if e['holds'] is not True}
    if open_:
        (why if False in open_.values() else soft).append(
            'tension proofs not true: ' + ', '.join(f'{p} {e} ({tens[p]["rule"]})' for p, e in list(open_.items())[:6]))
    bad = {k: ('FAIL' if c['ok'] is False else 'PENDING') for k, c in ev['checks'].items() if c['ok'] is not True}
    if bad:
        (why if 'FAIL' in bad.values() else soft).append(f'checks not PASS: {bad}')
    rec = C.load(C.OBJ_REL, root)
    if rec is None:
        why.append(f'no step G record ({C.OBJ_REL}; run gt_coherence.py --write)')
    else:
        sg = rec.get('step_G') or {}
        cur = C.current_round(root)
        if sg.get('round') != cur:
            why.append(f"step G record is for round {sg.get('round')}, current {cur}")
        try:
            ts = datetime.datetime.fromisoformat(sg.get('ran_at'))
            if (now - ts).days > MAX_AGE_DAYS:
                why.append(f'step G record older than {MAX_AGE_DAYS} days')
        except (TypeError, ValueError):
            why.append('step G record without ran_at')
        if C.comparable(rec) != C.comparable(json.loads(C.dumps(C.record(ev, root)))):
            why.append('step G record stale against the live evaluation (re-run gt_coherence.py --write)')
    s = ev['summary']
    det = (f"pairs {s['pairs']} · tensions {s['tensions']} ({s['tensions_proven']} proven) · checks "
           f"{sum(1 for c in ev['checks'].values() if c['ok'] is True)}/{len(ev['checks'])} · KAT rc {kat}")
    allw = why + soft
    return ('FAIL' if why else ('PENDING' if soft else 'PASS')), det + ('' if not allw else ' · ' + '; '.join(allw))


def _load(root, rel, name):
    import importlib.util as _iu
    p = Path(root) / rel
    sys.path.insert(0, str(p.parent))
    sp = _iu.spec_from_file_location(f'{name}_{id(p)}', p)
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def g38_parts(root=ROOT):
    """the G38 parts as {name: callable() -> (ok, detail)} over this tree (read-only)."""
    root = Path(root)

    def omv():
        G = _load(root, 'harness/kit/omvgate.py', 'g38_omv')
        rs = G.gate({k: (json.loads((root / v).read_text()) if (root / v).exists() else None) for k, v in G.RECORDS.items()},
                    {t: (root / t).read_text() for t in G.TEXTS if (root / t).exists()}, G.load_mods(root))
        bad = [r[0] for r in rs if not r[1]]
        return not bad, f'{len(rs) - len(bad)}/{len(rs)}' + (f' failed {bad}' if bad else '')

    def audit():
        G = _load(root, 'harness/kit/audit_security_gate.py', 'g38_asg')
        g = G.gate('mainnet')
        return bool(g['ok']), f"{sum(1 for c in g['checks'] if c['ok'])}/{len(g['checks'])} detection_capable {g['detection_capable']}"

    def supply():
        SL = _load(root, 'harness/gametheory/supply_lock.py', 'g38_sl')
        rec = json.loads((root / 'harness/runtime/gt_supply_lock_mainnet.json').read_text())
        bad = SL.check({k: v for k, v in rec.items() if k not in ('kpis', 'transfer_bound')}, root)
        return not bad, '; '.join(bad[:2]) or f"height {rec.get('height')}"

    def v4():
        PV = _load(root, 'harness/gametheory/pool_v4.py', 'g38_pv')
        # R34g-A2-F1: pool_v4.gate_records picks by the name's timestamp (never name order, where 'mainnet' < 'plan' <
        # 'sim'): the newest pre-flight, every mainnet exercise and the newest sim exercise
        sel, probs = PV.gate_records([root / 'harness/runtime'])
        for kind, pat in (('preflight', 'gt_pool_v4_sim_preflight*.json'), ('exercise', 'gt_pool_lockex_*.json')):
            if not any(k == kind for k, _ in sel):
                probs.append(f'no {pat}')
        for kind, f in sel:
            fn = PV.check_preflight if kind == 'preflight' else PV.check_exercise
            probs += [f'{Path(f).name}: {x}' for x in fn(json.loads(Path(f).read_text()))]
        it = PV.integration(rt=root / 'harness/runtime', econsim_path=root / 'harness/gametheory/econsim.py',
                            sizing_path=root / 'harness/runtime/gt_sizing_last.json')
        if it['status'] != 'PASS':
            probs.append(f"integration {it['status']}: {(it['fail'] + it['pending'])[:2]}")
        return not probs, '; '.join(probs[:3]) or 'pre-flight, exercise, integration PASS'

    def feeds():
        CF = _load(root, 'harness/gametheory/coherence_feeds.py', 'g38_cf')
        st = CF.stale(root)
        return not st, (f'stale {st[:3]}' if st else 'fields current')

    def retired():
        RA = _load(root, 'harness/gametheory/retired_audit.py', 'g38_ra')
        rec = json.loads((root / 'harness/runtime/gt_retired_mainnet.json').read_text())
        bad = RA.check(rec)
        return not bad, '; '.join(bad[:2]) or f"retired {rec.get('retired')} hold nothing at topoheight {rec.get('topoheight')}"
    return {'omv': omv, 'audit_security': audit, 'supply_lock': supply, 'pool_v4': v4, 'coherence_feeds': feeds,
            'retired_contracts': retired}


def g38(root=ROOT, parts=None):
    """(ok, detail) over g38_parts (injectable). A part that raises fails the gate with its reason."""
    res = {}
    for name, fn in (parts or g38_parts(root)).items():
        try:
            ok, det = fn()
        except Exception as x:  # noqa: BLE001 — a part that cannot look fails the gate
            ok, det = False, f'could not run: {type(x).__name__}: {x}'
        res[name] = (ok is True, det)
    ok = bool(res) and all(o for o, _ in res.values())
    return ok, ' · '.join(f"{n} {'ok' if o else 'FAIL'} ({d})" for n, (o, d) in res.items())


if __name__ == '__main__':
    if {'-h', '--help'} & set(sys.argv[1:]):
        print(__doc__)
        sys.exit(0)
    if '--g37' in sys.argv[1:]:
        st37, det37 = g37_status()
        print(f'{st37}  G37 ' + det37)
        sys.exit(0 if st37 == 'PASS' else 3)
    if '--g38' in sys.argv[1:]:
        ok38, det38 = g38()
        print(('PASS' if ok38 else 'FAIL') + '  G38 ' + det38)
        sys.exit(0 if ok38 else 3)
    ok, det = g35()
    print(('PASS' if ok else 'FAIL') + '  G35 ' + det)
    ok36, det36 = g36()
    print(('PASS' if ok36 is True else 'INFO') + '  G36 ' + det36)
    ok37, det37 = g37()
    print(('PASS' if ok37 else 'FAIL') + '  G37 ' + det37 + '   (own exit: --g37)')
    ok38, det38 = g38()
    print(('PASS' if ok38 else 'FAIL') + '  G38 ' + det38 + '   (own exit: --g38)')
    sys.exit(0 if ok else 3)
