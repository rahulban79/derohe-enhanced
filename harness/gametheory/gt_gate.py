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

R35 G37 (GT-B143): a tension that holds with ZERO exercised instances is VACUOUS and keeps G37 at PENDING (never PASS);
  R6 / R7 are proven by checks OC9 / OC10 (gt_coherence).

R35 G39 'node2 live' (child rft GT-B128, D-GT-86): node 2 is checked every round, not once. PASS iff the newest
  harness/runtime/gt_node2_mainnet_<YYYYmmddTHHMMSS>.json (tree or record outbox; node2_check.py --write) has
  measured_at newer than the round start (harness/round.json current: `started_at`, else the commit time of its
  new_tests_base), and node2_check.verdict re-derived from the record (never its own `ok` alone) passes A1..A9 with
  every R35 field present: node 1's tip age (A1 both nodes), the pinned tree hashes (A3), node 1's AND node 2's health
  (A7), the hand-over bans (A8; a ban expiring in < 48 h is a WARN in the detail, an expired one FAILS).

  python3 -I harness/gametheory/gt_gate.py         prints G35, G36, G37 and G38; exit 0 G35 PASS · 3 G35 FAIL
  python3 -I harness/gametheory/gt_gate.py --g39   G39 only; exit 0 PASS · 3 FAIL
  python3 -I harness/gametheory/gt_gate.py --gtestnet  R36 G-TESTNET only (GT-B134): every two-node feature used on mainnet
                                                     in 14 d has a passing testnet record <= 7 d old (testnet_ready)
  python3 -I harness/gametheory/gt_gate.py --gfresh  R35 G-FRESH only (gt_fresh.py: feeder freshness + consistency)
  python3 -I harness/gametheory/gt_gate.py --attain  R35 G-ATTAIN only (gt_coherence attainment: UNMET >= 2 rounds
                                                     without a D-GT row FAILS; BLOCKED-ON-USER is listed, not failed)
  python3 -I harness/gametheory/gt_gate.py --g38   G38 only; exit 0 PASS · 3 FAIL
  python3 -I harness/gametheory/gt_gate.py --g37   G37 only (PASS / PENDING / FAIL); exit 0 PASS · 3 PENDING or FAIL
"""
import datetime, json, re, sys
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
        import cycle_audit  # noqa: E402 (HERE is on sys.path; stdlib-only at import)
        if cycle_audit.mixed_source(au):
            # R35 GT-B132: node 1 failed for some reads and node 2 answered them; one audit then mixes two views
            return 'INFO', ('IN PROGRESS: the chain audit is mixed-source (reads answered by '
                            f"{sorted((au.get('daemon') or {}).get('reads_by_node') or {}) or 'more than its declared node'}): "
                            'single-source not proven; re-read pinned (cycle_audit.py --pin --write)')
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
    # R35 GT-B143 (R35-GT18): a tension that holds with ZERO exercised instances is VACUOUS: never PASS, reported as
    # PENDING (INFO until the round closes) with the proofs that had nothing to prove
    vac = {p: e.get('vacuous_proofs') for p, e in tens.items() if e.get('state') == 'VACUOUS'}
    if vac:
        soft.append(f'VACUOUS (holds with 0 exercised instances): {sorted(vac)}')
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
    det = (f"pairs {s['pairs']} · tensions {s['tensions']} ({s['tensions_proven']} proven"
           + (f", {s.get('tensions_vacuous')} vacuous" if 'tensions_vacuous' in s else '') + ") · checks "
           f"{sum(1 for c in ev['checks'].values() if c['ok'] is True)}/{len(ev['checks'])} · KAT rc {kat}")
    allw = why + soft
    return ('FAIL' if why else ('PENDING' if soft else 'PASS')), det + ('' if not allw else ' · ' + '; '.join(allw))


VAC_RX = re.compile(r"VACUOUS \(holds with 0 exercised instances\): \[([^\]]*)\]")


def g37_vacuous(det):
    """R35 D-53: the vacuous tension pairs named in a g37_status detail ('O1-O6', ...), [] when none. Pure."""
    m = VAC_RX.search(det or '')
    return re.findall(r"'([^']+)'", m.group(1)) if m else []


def g37_carry(root=ROOT, pairs=()):
    """R35 D-53: (every pair carried, [pairs not carried]). A vacuous tension may leave a round only when ONE child rft
    §0.4 decision row (D-GT-n) moves it by an explicit '<pair> -> R<n>' token to a round later than the registry's
    current round (the roundrows carry rule, kit/roundrows.py carry_tokens / later_round). Read-only."""
    rr = _load(root, 'harness/kit/roundrows.py', 'roundrows_g37')
    text = (Path(root) / rr.CHILD['rft']).read_text(errors='replace')
    reg = json.loads((Path(root) / 'harness/round.json').read_text())
    decs = rr.decisions(text, rr.CHILD)
    missing = [p for p in pairs if not rr.carried_by(p, decs, reg.get('current'))]
    return (bool(pairs) and not missing), missing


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


G39_SERIES = 'gt_node2_mainnet_2*.json'
G39_REQUIRED = ('A1_at_tip', 'A2_headers', 'A3_supply', 'A4_sc_state', 'A5_independent', 'A6_distinct', 'A7_health',
                'A8_handover', 'A9_own_port')          # R36 B365: A9 each node on its own RPC port


def _iso(s):
    """an ISO-8601 time with an offset (+00:00 / -0800) as an aware datetime, else None. Pure."""
    try:
        d = datetime.datetime.fromisoformat(str(s))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else None


def round_start(root=ROOT, git=None):
    """the current round's start (aware datetime) or None: harness/round.json current `started_at`, else the commit
    time of its new_tests_base (git: injectable (root, sha) -> ISO text)."""
    try:
        reg = json.loads((Path(root) / 'harness/round.json').read_text())
    except (OSError, ValueError):
        return None
    cur = next((r for r in reg.get('rounds') or [] if r.get('id') == reg.get('current')), {})
    if _iso(cur.get('started_at')):
        return _iso(cur['started_at'])
    base = cur.get('new_tests_base')
    if not base or base == 'pending':
        return None
    if git is None:
        import subprocess

        def git(r, sha):
            return subprocess.run(['git', '-C', str(r), 'log', '-1', '--format=%cI', sha], capture_output=True, text=True,
                                  timeout=30).stdout.strip()
    try:
        return _iso(git(root, base))
    except Exception:  # noqa: BLE001 — no git: the start is unknown, G39 fails
        return None


def g39(root=ROOT, box=None, start=None, records=None):
    """(ok, detail) of G39 'node2 live' (see the module doc). records: [(name, doc)] injectable; start: the round
    start (aware datetime) injectable."""
    root = Path(root)
    N2 = _load(root, 'harness/gametheory/node2_check.py', 'g39_n2')
    AT = _load(root, 'harness/gametheory/audit_tasks.py', 'g39_at')
    if records is None:
        import glob, os
        bx = Path(box or os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist/record-outbox')
        fs = {Path(f).name: Path(f) for f in glob.glob(str(root / 'harness/runtime' / G39_SERIES))}
        fs.update({Path(f).name: Path(f) for f in glob.glob(str(bx / 'harness/runtime' / G39_SERIES))})
        records = []
        for k in sorted(fs):
            try:
                records.append((k, json.loads(fs[k].read_text())))
            except (OSError, ValueError):
                records.append((k, None))
    if not records:
        return False, 'no gt_node2_mainnet_<ts>.json record: run node2_check.py --scids <private list> --write'
    name, rec = records[-1]
    if not isinstance(rec, dict):
        return False, f'{name}: unreadable'
    start = start if start is not None else round_start(root)
    mt = _iso(rec.get('measured_at'))
    if start is None:
        return False, f'{name}: the round start is unknown (round.json started_at / new_tests_base)'
    if mt is None or mt <= start:
        return False, f"{name}: measured_at {rec.get('measured_at')} is not newer than the round start {start.isoformat()}"
    ok, checks = N2.verdict(rec, AT.same_node)
    why = [k for k in G39_REQUIRED if checks.get(k) is not True]
    miss = [f for f, have in (('tip.main_tip_age_s', 'main_tip_age_s' in (rec.get('tip') or {})), ('tree', 'tree' in rec),
                              ('health', 'health' in rec), ('health_main', 'health_main' in rec),
                              ('handover', 'handover' in rec), ('own_port', 'own_port' in rec)) if not have]
    if rec.get('ok') is not ok:
        why.append(f"the record says ok {rec.get('ok')}, re-derived {ok}")
    warn = N2.handover_ok(rec.get('handover'))[1] if 'handover' in rec else None
    t, ho = rec.get('tip') or {}, rec.get('handover') or {}
    det = (f"{name} measured {rec.get('measured_at')}: " + ' '.join(f"{k.split('_')[0]} {'PASS' if checks.get(k) else 'FAIL'}"
                                                                    for k in G39_REQUIRED)
           + f" · tip age n1 {t.get('main_tip_age_s')} s n2 {t.get('n2_tip_age_s')} s · hand-over bans held {ho.get('held')}"
           f"/{ho.get('n2_peers')}, soonest {round((ho.get('min_remaining_s') or 0) / 3600, 1)} h")
    if miss or why:
        return False, det + ' · FAIL ' + '; '.join(why + [f'missing {m}' for m in miss])
    return True, ('WARN ' + warn + ' · ' if warn else '') + det


def gfresh(root=ROOT, recs=None):
    """R35 G-FRESH (GT-B144 / R35-GT19, parent R35-P17): every step-G feeder record is within its cadence of the round's
    status height (or STALE-labelled) and no two records contradict each other (harness/gametheory/gt_fresh.py)."""
    try:
        F = _load(root, 'harness/gametheory/gt_fresh.py', 'gfresh')
        g = F.gate(root, recs)
    except Exception as x:  # noqa: BLE001 — a gate that cannot look fails
        return False, f'gt_fresh could not run: {type(x).__name__}: {x}'
    return g['ok'], F.summary(g)


def gattain(root=ROOT, ev=None):
    """R35 attainment gate (GT-B143 / R35-GT18, GT-R35-O8): no objective O1..O9 is UNMET (and not blocked on a user
    decision) for >= 2 rounds without a D-GT row naming it; the detail lists every objective's status."""
    try:
        C = _coherence(root)
        ev = ev or C.evaluate(root)
    except Exception as x:  # noqa: BLE001
        return False, f'gt_coherence does not run: {type(x).__name__}: {x}'
    att = ev.get('attainment') or {}
    if not att:
        return False, 'the evaluation has no attainment block'
    probs = C.attainment_problems(att)
    det = ' · '.join(f"{o} {a['status']}" + (f" ({a['rounds_open']} rounds)" if a['rounds_open'] else '') for o, a in att.items())
    return not probs, det + ('' if not probs else ' · FAIL ' + '; '.join(probs))


# R36 G-TESTNET (child rft GT-B134 / R35-GT9, D-GT-86): a two-node feature runs on mainnet only after it ran on the
# isolated testnet (testnet/gt-testnet, playbooks --network testnet). Each family names its mainnet records, the marker
# that makes a record a two-node run, its testnet records, and what a passing testnet record holds.
TESTNET_MAX_AGE_DAYS = 7         # a testnet record older than this no longer vouches for the code on mainnet
TESTNET_USE_DAYS = 14            # a family is in use when a two-node mainnet record of it is at most this old
_TS = re.compile(r'_(\d{8}T\d{6})\.json$')


def _rec_time(name, rec):
    """the record's time: measured_at (aware) when it has one, else the <YYYYmmddTHHMMSS> of its file name (UTC: the
    playbooks name records by datetime.now(timezone.utc), gt_pool_cycle.py record ts), else None. Pure."""
    t = _iso((rec or {}).get('measured_at')) if isinstance(rec, dict) else None
    if t is not None:
        return t
    m = _TS.search(str(name))
    if not m:
        return None
    return datetime.datetime.strptime(m.group(1), '%Y%m%dT%H%M%S').replace(tzinfo=datetime.timezone.utc)


def _pool_testnet_pass(rec):
    """a gt_pool_testnet record that vouches for the two-node pool epoch: network testnet, the chain audit PASS with
    at least one proven block, the second node's audit PASS and matching, a claim made, no prove error. -> [why]. Pure."""
    why = []
    au, a2 = rec.get('audit') or {}, rec.get('audit_2node') or {}
    if rec.get('network') != 'testnet':
        why.append(f"network {rec.get('network')!r}")
    if not (au.get('ok') is True and au.get('verdict') == 'PASS'):
        why.append(f"audit {au.get('verdict')}")
    if int(au.get('proven', 0) or 0) < 1:
        why.append('no proven block')
    if not (a2.get('verdict') == 'PASS' and a2.get('match') is True):
        why.append(f"audit_2node {a2.get('verdict')} match {a2.get('match')}")
    if not rec.get('claims'):
        why.append('no claim')
    if rec.get('prove_error'):
        why.append('prove_error')
    return why


TESTNET_FAMILIES = {
    'gt_pool': {'mainnet': 'gt_pool_mainnet_2*.json', 'testnet': 'gt_pool_testnet_2*.json',
                'two_node': lambda r: bool((r or {}).get('audit_2node')), 'passing': _pool_testnet_pass},
}


def _series(root, pattern, box=None):
    """[(name, doc)] of harness/runtime/<pattern> in the tree and the record outbox, by name."""
    import glob, os
    bx = Path(box or os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist/record-outbox')
    fs = {Path(f).name: Path(f) for f in glob.glob(str(Path(root) / 'harness/runtime' / pattern))}
    fs.update({Path(f).name: Path(f) for f in glob.glob(str(bx / 'harness/runtime' / pattern))})
    out = []
    for k in sorted(fs):
        try:
            out.append((k, json.loads(fs[k].read_text())))
        except (OSError, ValueError):
            out.append((k, None))
    return out


def testnet_ready(family, now=None, root=ROOT, records=None):
    """(ok, detail): the newest passing testnet record of `family` is at most TESTNET_MAX_AGE_DAYS old at `now`.
    records: {'testnet': [(name, doc)]} injectable. The pre-flight a playbook asks before a two-node mainnet run."""
    fam = TESTNET_FAMILIES[family]
    now = now or datetime.datetime.now().astimezone()
    recs = (records or {}).get('testnet') if records is not None else _series(root, fam['testnet'])
    best, fails = None, []
    for name, rec in recs or []:
        if not isinstance(rec, dict):
            fails.append(f'{name}: unreadable')
            continue
        why = fam['passing'](rec)
        t = _rec_time(name, rec)
        if why or t is None:
            fails.append(f"{name}: {'; '.join(why) or 'no time'}")
            continue
        if best is None or t > best[0]:
            best = (t, name)
    if best is None:
        return False, f'{family}: no passing testnet record' + (f" ({'; '.join(fails[-2:])})" if fails else '')
    age = (now - best[0]).total_seconds() / 86400
    if age > TESTNET_MAX_AGE_DAYS:
        return False, f'{family}: newest passing testnet record {best[1]} is {age:.1f} d old (> {TESTNET_MAX_AGE_DAYS} d)'
    if age < -0.01:
        return False, f'{family}: {best[1]} is dated in the future'
    return True, f'{family}: {best[1]} ({age:.1f} d old)'


def gtestnet(root=ROOT, now=None, records=None):
    """R36 G-TESTNET: (ok, detail). PASS iff every family with a two-node MAINNET record at most TESTNET_USE_DAYS old
    has a passing testnet record at most TESTNET_MAX_AGE_DAYS old (testnet_ready). A family with no recent two-node
    mainnet use is idle (listed, not required). records: {family: {'mainnet': [...], 'testnet': [...]}} injectable."""
    now = now or datetime.datetime.now().astimezone()
    ok, parts = True, []
    for fam, spec in TESTNET_FAMILIES.items():
        rs = (records or {}).get(fam) if records is not None else None
        main = rs.get('mainnet') if rs is not None else _series(root, spec['mainnet'])
        used = [n for n, r in main or [] if isinstance(r, dict) and r.get('network', 'mainnet') == 'mainnet'
                and spec['two_node'](r) and (_rec_time(n, r) is not None)
                and (now - _rec_time(n, r)).total_seconds() / 86400 <= TESTNET_USE_DAYS]
        if not used:
            parts.append(f'{fam}: idle (no two-node mainnet record in {TESTNET_USE_DAYS} d)')
            continue
        r_ok, det = testnet_ready(fam, now, root, records=rs if rs is not None else None)
        ok = ok and r_ok
        parts.append(f"{'PASS' if r_ok else 'FAIL'} {det} · {len(used)} two-node mainnet record(s)")
    return ok, ' · '.join(parts)


if __name__ == '__main__':
    if '--gtestnet' in sys.argv[1:]:
        okt, dett = gtestnet()
        print(('PASS' if okt else 'FAIL') + '  G-TESTNET ' + dett)
        sys.exit(0 if okt else 3)
    if '--gfresh' in sys.argv[1:]:
        okf, detf = gfresh()
        print(('PASS' if okf else 'FAIL') + '  G-FRESH ' + detf)
        sys.exit(0 if okf else 3)
    if '--attain' in sys.argv[1:]:
        oka, deta = gattain()
        print(('PASS' if oka else 'FAIL') + '  G-ATTAIN ' + deta)
        sys.exit(0 if oka else 3)
    if '--g39' in sys.argv[1:]:
        ok39, det39 = g39()
        print(('PASS' if ok39 else 'FAIL') + '  G39 ' + det39)
        sys.exit(0 if ok39 else 3)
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
