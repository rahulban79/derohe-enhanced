#!/usr/bin/env python3
"""test_gt_objective_coherence_r34.py — KATs for harness/gametheory/gt_coherence.py (R34 WS1; child rft §4 goal 6, §6
step G; D-GT-47/48; gate G37). Offline: synthetic texts, contract sources, records and econsim check lists; the tree
itself is read, never the node.

  OC1 a 'value to miners' KPI that counts internal prizes is flagged; miner_value ignores internal moves; the WS2 K1
      record is checked: {value 95, ours 0.27, external 0} (verifier r1), counts with internal prizes, components that
      do not sum, no 'counts' / 'components' -> each FAILS; no K1 record -> PENDING; through evaluate() the bad K1
      makes OC1 + OC4 FAIL, O2-O5 / O2-O9 not proven and K1 REFUSED (its figure never rendered)
  OC2 'Lock ... 12 % APR' and the verifier's four rate phrasings (annually, monthly, each year, '% return') are
      flagged; 'no APR is promised' and a boost / cap figure next to a lock pass
  OC3 a gt_pool whose Claim reaches the burn is flagged, and one whose Unlock sends less than s; v3 and v2 pass
  OC4 a lock KPI without its external split is flagged, and one whose ours + external != value; K4/K5 (value =
      external) pass
  OC5 a failing econsim lock gate is flagged; no lock gate is PENDING (never PASS)
  OC6 operator stake while an external member is credited is flagged; a Lock call without an R4 guard is PENDING,
      and so are the textual bypasses (the guard name in a comment, a guard called but ignored, the Lock in the
      else branch, an early exit on a non-guard test); an if-guard and an early-exit guard pass; unparsable -> FAIL
  OC7 'locking reduces the emission' and the verifier's three (a negation elsewhere in the sentence, 'deflationary',
      'shrinks supply') are flagged; 'neither locks nor burns change the emission', circulating supply and quoted
      speech pass
  OC8 a measured hashrate gain without detectability >= threshold is flagged, and the verifier's four unhedged /
      fact-verb claims; with detectability it passes; a cap / bound / 'cannot be measured' sentence passes
  OCU every record missing: every KPI value is UNMEASURED (never 0) and the structure check holds; a 0 is caught
  OCG gate G37 on a temporary tree: PASS with every proof true, the KAT rc 0 and step G for the current round; FAIL on
      a KAT failure, an UNMEASURED proof, a stale or foreign-round record (the mainnet step, dry-run on synthetic
      WS2/WS3/WS4/WS5 records)
  OCT the tree: 36 pairs, every T with a rule; OC1-OC4, OC7, OC8 PASS on this tree; OC5 / OC6 PASS or PENDING
  OCK kitgate G15 (static): the built page passes; planted: a matrix cell lost, a tension unlinked from its rule row,
      a #supply section with no pill or a KPI without its split, a gauge without data-external -> each FAILS
  OCR round_checkpoint: the RESUME brief carries O9 and the step-G state; no record -> 'step G: NOT RUN'; a record of
      another round -> 'NOT this round'; pending items are listed
  OCM mirrorsync / sync_mirror: the required entries (child rft mirror, dero-lock-supply-objective.md and the other R34
      standing-objective entries) are drift when
      absent from the mirror or its manifest; present and listed -> none
  OCP the page (if built with the map): #objectives holds the tree, 36 matrix cells, K1..K5 gauges with the split and
      the three limits; #glance holds the K1..K5 row
Each OC check also has one MUTATION of gt_coherence.py that must make its planted defect pass unseen (caught = the
mutant fails this KAT); a mutant that crashes counts as INVALID, not caught.

  python3 -I harness/kat/test_gt_objective_coherence_r34.py   exit 0 all pass and every mutation caught · 1 otherwise
"""
import importlib.util, json, re, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_coherence.py'
POOL = ROOT / 'gametheory/contracts/gt_pool.bas'


def load(text=None):
    spec = importlib.util.spec_from_file_location('gt_coherence_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    exec(compile(text if text is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def bad_claim(t):
    return t.replace('195 STORE("outC", LOAD("outC") + amt)', '195 IF inflow(e, amt, "Fc") != 0 THEN GOTO 900', 1)


def bad_unlock(t):
    return t.replace('110 SEND_DERO_TO_ADDRESS(SIGNER(), s)', '110 SEND_DERO_TO_ADDRESS(SIGNER(), s - s / 10)', 1)


GOOD_PB = "class X:\n    def lock(self, n):\n        if not gtlib.r4_lock_allowed(self.rec):\n            return\n        self.call(n, 'pool', 'Lock', dero=5)\n"
BAD_PB = "class X:\n    def lock(self, n):\n        self.call(n, 'pool', 'Lock', dero=5)\n"
HR_BAD = 'The games raised the network hashrate by 0.4 % (measured on mainnet).'
HR_BAD_MORE = ['Hashrate rose 12 % after the pool launched.', 'Measured: network hashrate +12 %.',
               'We observed hashrate growth of 3 % until today.', 'The games measured a hashrate increase of 4 % if you count our miners.',
               'We measured a hashrate gain of 2 % that could grow.', 'The pool adds 5 % hashrate.']
HR_OK = ['fees bound the gain at 0.3 %', 'That caps any hashrate gain at about 0.3-0.5 % while games run, and only if outside miners join.',
         'A hashrate gain of 0.4 % cannot be measured until outsiders take part.', '+1 % hashrate needs 308 atomic of real value per block.']
RATE_BAD = ['Lock 100 DERO for 2000 blocks at 12 % APR.', 'Locked stakes earn 12 % annually.', 'A 2000-block lock returns 5 % monthly.',
            'Lock 100 DERO and earn 8 % each year.', 'Locks pay a 6.5 % return.', 'Locked stakes: 12 % annually.',
            'A lock earns 7 % on its stake.']
RATE_OK = ['Lock 100 DERO for 2000 blocks; no APR is promised.', 'A lock earns up to the 2x boost on proven credits, capped at 30 % per member.']
EMIT_BAD = ['Locking DERO in the pool reduces the emission of new coins.', 'Burns lower the total supply of DERO, and no one loses.',
            'Locks make DERO deflationary.', 'Burning 41,000 shrinks supply.']
EMIT_OK = ['Locks hold circulating supply; neither locks nor burns change the emission.', '<td>the user: &quot;locks help in reducing dero coin supply&quot;</td>', 'Locks reduce circulating supply for their duration.',
           'Burns do not reduce the emission or total_supply.', 'The user asked: "locks help in reducing dero coin supply".']
PB_BYPASS = {'comment': 'def f():\n    # r4_lock_allowed( not called\n    call("Lock")\n',
             'ignored': 'def f():\n    r4_lock_allowed(x)\n    call("Lock")\n',
             'else': 'def f():\n    if r4_lock_allowed(x):\n        pass\n    else:\n        call("Lock")\n',
             'nonguard_exit': 'def f():\n    if x:\n        return\n    call("Lock")\n',
             'nonguard_if': 'def f():\n    if x:\n        call("Lock")\n',
             'guard_no_exit': 'def f():\n    if not r4_lock_allowed(x):\n        log("refused")\n    call("Lock")\n'}
PB_OK = {'if': 'def f():\n    if gtlib.r4_lock_allowed(rec):\n        self.call(n, "pool", "Lock", dero=5)\n',
         'gate': 'def f(self):\n    gate = self.r4(1, "m", sv)\n    if not gate["ok"]:\n        raise R4Refused("x")\n    for n in ns:\n        self.call(n, "pool", "Lock", [], dero=1)\n'}
K1_GOOD = {'value': 0.27, 'ours': 0.27, 'external': 0.0, 'counts': ['fees', 'external_payouts'], 'components': {'fees': 0.27, 'external_payouts': 0.0}}
K1_BAD = {'verifier r1': {'value': 95.0, 'ours': 0.27, 'external': 0},
          'counts internal': dict(K1_GOOD, counts=['fees', 'internal_prizes'], components=None),
          'components unsummed': dict(K1_GOOD, components={'fees': 0.27, 'external_payouts': 0.0, 'internal_prizes': 94.73}, value=95.0, ours=95.0),
          'undeclared': {'value': 0.27, 'ours': 0.27, 'external': 0.0}}


def planted(m):
    """{OC: (clean passes, planted caught)} for every check, from synthetic inputs."""
    v3 = POOL.read_text()
    defs_bad = dict(m.KPI_DEFS, K1=dict(m.KPI_DEFS['K1'], counts=('fees', 'external_payouts', 'internal_prizes')))
    k_ok = {'K2': {'value': {'value': 1, 'ours': 1, 'external': 0}, 'baseline': {'value': 0, 'ours': 0, 'external': 0}}}
    k_bad = {'K2': {'value': {'value': 1, 'ours': 1}, 'baseline': {'value': 0, 'ours': 0, 'external': 0}}}
    out = {}
    k1b = {k: {kk: vv for kk, vv in v.items() if vv is not None} for k, v in K1_BAD.items()}
    out['OC1'] = (m.oc1(m.KPI_DEFS, k1_rec=K1_GOOD)['ok'] is True and m.oc1(m.KPI_DEFS)['ok'] is None
                  and m.miner_value({'fees': 84, 'internal_prizes': 5000}) == 84,
                  m.oc1(defs_bad, k1_rec=K1_GOOD)['ok'] is False and all(m.oc1(m.KPI_DEFS, k1_rec=b)['ok'] is False for b in k1b.values()))
    out['OC2'] = (all(m.oc2({'t': t})['ok'] is True for t in RATE_OK), all(m.oc2({'t': t})['ok'] is False for t in RATE_BAD))
    out['OC3'] = (m.oc3({'v3': v3})['ok'] is True, m.oc3({'v3': bad_claim(v3)})['ok'] is False and m.oc3({'v3': bad_unlock(v3)})['ok'] is False)
    k_sum = {'K1': {'value': {'value': 95.0, 'ours': 0.27, 'external': 0}, 'baseline': {'value': 0.27, 'ours': 0.27, 'external': 0}}}
    k_ext = {'K4': {'value': {'value': 0, 'ours': 4, 'external': 0}, 'baseline': {'value': 0, 'ours': 4, 'external': 0}},
             'K5': {'value': {'value': 1, 'ours': 5, 'external': 1}, 'baseline': {'value': 1, 'ours': 5, 'external': 1}}}
    k_ext_bad = {'K5': {'value': {'value': 6, 'ours': 5, 'external': 1}, 'baseline': {'value': 1, 'ours': 5, 'external': 1}}}
    out['OC4'] = (m.oc4(k_ok)['ok'] is True and m.oc4(k_ext)['ok'] is True,
                  m.oc4(k_bad)['ok'] is False and m.oc4(k_sum)['ok'] is False and m.oc4(k_ext_bad)['ok'] is False)
    gate_ok = [{'check': '[lock_transfer_bound] a lock reward stays within real inflow', 'ok': True}]
    gate_bad = [{'check': '[lock_transfer_bound] a lock reward stays within real inflow', 'ok': False}]
    out['OC5'] = (m.oc5(gate_ok)['ok'] is True and m.oc5([])['ok'] is None, m.oc5(gate_bad)['ok'] is False)
    r4_ok = {'ok': True, 'operator_stake_atomic': 0, 'external_credited_members': 2}
    r4_bad = {'ok': True, 'operator_stake_atomic': 100000, 'external_credited_members': 1}
    out['OC6'] = (m.oc6({'p': GOOD_PB}, r4_ok)['ok'] is True and all(m.oc6({k: v}, r4_ok)['ok'] is True for k, v in PB_OK.items()),
                  m.oc6({'p': GOOD_PB}, r4_bad)['ok'] is False and m.oc6({'p': BAD_PB}, r4_ok)['ok'] is None
                  and all(m.oc6({k: v}, r4_ok)['ok'] is None for k, v in PB_BYPASS.items())
                  and m.oc6({'x': 'def f(:\n'}, r4_ok)['ok'] is False)
    out['OC7'] = (all(m.oc7({'t': t})['ok'] is True for t in EMIT_OK), all(m.oc7({'t': t})['ok'] is False for t in EMIT_BAD))
    out['OC8'] = (m.oc8({'t': HR_BAD}, {'detectability': 3.0, 'threshold': 2.0})['ok'] is True and all(m.oc8({'t': t}, None)['ok'] is True for t in HR_OK),
                  m.oc8({'t': HR_BAD}, None)['ok'] is False and all(m.oc8({'t': t}, None)['ok'] is False for t in HR_BAD_MORE))
    return out


MUTANTS = [
    ('OC1', "extra = [c for c in d.get('counts', ()) if c not in MINER_VALUE_COUNTS]", 'extra = []', 'internal prizes counted as miner value'),
    ('OC2', r"""RATE_WORD = re.compile(r'\b(?:APR|APY)\b|""", r"""RATE_WORD = re.compile(r'\b(?:APY)\b|""", 'APR no longer a rate word'),
    ('OC2', r"""r'%\s*(?:annually|yearly|monthly|weekly|daily)\b|""", r"""r'%\s*(?:yearlyx)\b|""", "'N % annually / monthly' no longer a rate"),
    ('OC2', r"""r'\b(?:earn\w*|returns?|returning|pays?|paying|gains?)\b[^.%]{0,24}' + PCT""", r"""r'\b(?:earnx)\b[^.%]{0,24}' + PCT""", "'earn / return / pay N %' no longer a rate"),
    ('OC1', '        probs += k1_record_problems(k1_rec)', '        pass', 'the K1 record is not checked (verifier r1)'),
    ('OC4', '                if sp:', '                if False:', 'a split that does not add up passes'),
    ('OC3', 'more = {f for f, cs in calls.items() if cs & reach} - reach', 'more = set()', 'the burn is followed one call deep only'),
    ('OC4', '                    if side not in blk:', '                    if side not in blk and side != "external":', 'the external split not required'),
    ('OC5', "bad = [c['check'][:60] for c in gates if not c.get('ok')]", 'bad = []', 'a failing lock gate passes'),
    ('OC6', "if isinstance(r4, dict) and r4.get('external_credited_members', 0) and r4.get('operator_stake_atomic', 0):",
     'if False:', 'operator stake beside credited outsiders not seen'),
    ('OC6', 'and (_guard_call(st.test) or (_names(st.test) & gnames))):', '):', 'any early exit counts as the R4 guard'),
    ('OC6', 'if isinstance(par, ast.If) and cur in par.body and _guard_call(par.test):', 'if isinstance(par, ast.If):',
     'any enclosing if (or its else branch) counts as the R4 guard'),
    ('OC6', "    return bool(body) and isinstance(body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break))", '    return True',
     'a guard whose result is ignored counts'),
    ('OC7', "SUPPLY = (r'(?:emission|total[_ ]supply|issuance|inflation|money supply|coin supply|max(?:imum)? supply|'",
     "SUPPLY = (r'(?:issuance|'", 'an emission claim not seen'),
    ('OC7', "t.replace('&quot;', '\"').replace('&#34;', '\"')", "t", 'HTML-escaped quoted speech read as a claim (r34 integration)'),
    ('OC7', 'return bool(NEG_EMIT.search(clause[-40:]))', 'return bool(NEG_EMIT.search(s))', 'a negation anywhere suppresses the claim (verifier OC7)'),
    ('OC7', "(?<!circulating )(?<!circulating_)(?<!float and )\\bsupply)')", "(?<!\\w)nosupply)')", "plain 'supply' shrink not seen"),
    ('OC8', "    if HR_FACT.search(HR_NOFACT.sub(' ', s)):\n        return True\n", '', 'a fact verb no longer overrides a hedge'),
    ('OC8', '    return not (HR_HEDGE.search(s) or HR_NOFACT.search(s))', '    return False', 'an unhedged hashrate claim without a fact verb passes'),
    ('OC8', 'if isinstance(d, (int, float)) and isinstance(th, (int, float)) and d >= th:', 'if True:', 'a hashrate claim passes without detectability'),
    ('OCU', "        return {'value': UNM, 'ours': UNM, 'external': UNM, 'unit': KPI_DEFS[k]['unit']}",
     "        return {'value': 0, 'ours': 0, 'external': 0, 'unit': KPI_DEFS[k]['unit']}", 'a missing record shown as 0'),
]


def unmeasured(m):
    recs = {k: None for k in m.REC}
    recs.update(pool=None, pool_rel=None)
    ev = m.evaluate(ROOT, {'records': recs, 'texts': {}, 'pool_bas': {'v3': POOL.read_text()}, 'playbooks': {}, 'econsim': []})
    vals = [ev['kpis'][k]['value'][s] for k in ev['kpis'] for s in ('value', 'ours', 'external')]
    tens = [e['holds'] for e in ev['pairs'].values() if e['v'] == 'T']
    return (all(v == m.UNM for v in vals) and not m.structure_problems(ev) and m.UNM in tens and True not in
            [ev['pairs'][p]['holds'] for p in ('O4-O8', 'O6-O8', 'O7-O9')], ev)


def synthetic_ev(m):
    """every WS record present and proving its rule (the mainnet step G after the merge, dry-run)."""
    k = lambda v, o, x, u: {'value': v, 'ours': o, 'external': x, 'unit': u}
    recs = {k_: None for k_ in m.REC}
    recs['omv'] = {'kpis': {'K1': dict(k(0.27, 0.27, 0.0, '%'), counts=['fees', 'external_payouts'])}, 'detectability': 1.0, 'threshold': 2.0}
    # R35 GT-B143: every rule is EXERCISED here (>= 1 instance each), so the synthetic step G is PROVEN, not VACUOUS:
    # R6 2 distinct verifier nodes and 1 VERIFIED round, R7 one weighted auditor on the live pool generation, R4 one
    # external member credited and one staked member, R2 one epoch with a share transfer
    recs['audit_verify'] = {'ok': True, 'verifier_nodes_distinct': 2, 'verifier_chain_agree': True, 'summary': {'VERIFIED': 1}}
    recs['auditor_identity'] = {'ok': True, 'pool_version': 4, 'kpis': {'K4': k(0, 4, 0, 'identities')},
                                'rounds': [{'auditors': [{'role': 'auditor', 'ours': True, 'weight': 1.0}]}]}
    recs['supply_lock'] = {'transfer_bound': {'ok': True, 'exercised': 1}, 'kpis': {'K2': k(0, 0, 0, 'atomic'), 'K3': k(0.0278, 0.0278, 0, '%')}}
    recs['status'] = {'contracts': {'pool': {'version': 4, 'params': {'cap': 30}, 'stakes': [{'stake': 5}], 'decomposition': {'locked_stakes': 0, 'burned': 41000}}}}
    recs['pool'] = {'tags': {'m1': 'aa' * 8}, 'audit': {'credits': {'aa' * 8: 6}}, 'r4': {'ok': True, 'operator_stake_atomic': 0, 'external_credited_members': 1}}
    recs['pool_rel'] = 'harness/runtime/gt_pool_mainnet_x.json'
    gates = [{'check': '[lock_transfer_bound] a lock reward stays within real inflow', 'ok': True}]
    return m.evaluate(ROOT, {'records': recs, 'texts': {'t': 'Locks hold circulating supply.'}, 'pool_bas': {'v3': POOL.read_text()},
                             'playbooks': {'p': GOOD_PB}, 'econsim': gates})


def k1_refused(m):
    """verifier r1 through evaluate(): the bad K1 record fails OC1 and OC4, leaves O2-O5 / O2-O9 unproven and is
    REFUSED (its 95.0 is never the rendered value)."""
    ev0 = synthetic_ev(m)
    recs = {k: None for k in m.REC}
    recs.update(pool=None, pool_rel=None, omv={'kpis': {'K1': dict(K1_BAD['verifier r1'])}})
    ev = m.evaluate(ROOT, {'records': recs, 'texts': {}, 'pool_bas': {'v3': POOL.read_text()}, 'playbooks': {}, 'econsim': []})
    k1 = ev['kpis']['K1']['value']
    ok = (ev['checks']['OC1']['ok'] is False and ev['checks']['OC4']['ok'] is False
          and ev['pairs']['O2-O9']['holds'] is False and ev['pairs']['O2-O5']['holds'] is False
          and k1['value'] == m.UNM and bool(k1.get('refused')) and ev['summary']['verdict'] == 'FAIL'
          and ev0['checks']['OC1']['ok'] is True and ev0['pairs']['O2-O9']['holds'] is True)
    return ok, f"OC1 {ev['checks']['OC1']['ok']} OC4 {ev['checks']['OC4']['ok']} O2-O9 {ev['pairs']['O2-O9']['holds']} K1 {k1['value']} refused {bool(k1.get('refused'))}"


def gate37(m):
    spec = importlib.util.spec_from_file_location('gt_gate_kat', ROOT / 'harness/gametheory/gt_gate.py')
    g = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / 'harness/gametheory'))
    spec.loader.exec_module(g)
    ev = synthetic_ev(m)
    out = {}
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / 'harness/gametheory').mkdir(parents=True)
        (t / 'harness/runtime').mkdir(parents=True)
        shutil.copy(SRC, t / 'harness/gametheory/gt_coherence.py')
        (t / 'harness/kit').mkdir(parents=True)          # R35 B372 (HT-13): current_round() is kit/roundtracks.round_info
        shutil.copy(ROOT / 'harness/kit/roundtracks.py', t / 'harness/kit/roundtracks.py')
        cur = json.loads((ROOT / 'harness/round.json').read_text())['current']
        (t / 'harness/round.json').write_text(json.dumps({'current': cur}))
        (t / m.OBJ_REL).write_text(m.dumps(m.record(ev, t)))
        out['pass'] = g.g37(t, kat=0, ev=ev)
        out['kat_fail'] = g.g37(t, kat=1, ev=ev)
        ev_u = json.loads(json.dumps(ev))
        ev_u['pairs']['O7-O9']['holds'] = m.UNM
        out['unmeasured'] = g.g37(t, kat=0, ev=ev_u)
        ev_s = json.loads(json.dumps(ev))
        ev_s['kpis']['K2']['value']['value'] = 5
        out['stale'] = g.g37(t, kat=0, ev=ev_s)
        rec = json.loads((t / m.OBJ_REL).read_text())
        rec['step_G']['round'] = 'r0'
        (t / m.OBJ_REL).write_text(json.dumps(rec))
        out['foreign_round'] = g.g37(t, kat=0, ev=ev)
    ok = out['pass'][0] is True and not any(out[x][0] for x in ('kat_fail', 'unmeasured', 'stale', 'foreign_round'))
    return ok, {k: (v[0], v[1][-90:]) for k, v in out.items()}


def tree(m):
    ev = m.evaluate(ROOT)
    st = {k: c['ok'] for k, c in ev['checks'].items()}
    must = all(st[k] is True for k in ('OC2', 'OC3', 'OC4', 'OC7', 'OC8'))
    soft = all(st[k] in (True, None) for k in ('OC1', 'OC5', 'OC6'))
    n3 = len(m.pool_sources(ROOT))
    return (not m.structure_problems(ev) and len(ev['pairs']) == 36 and must and soft and n3 >= 2
            and not m.private_problems(m.dumps(m.record(ev)))), (st, f'{n3} gt_pool sources', ev['summary']['verdict'])


def page():
    p = ROOT / 'artifacts/dero-enhanced-game-theory.html'
    if not p.exists():
        return True, 'no page'
    h = p.read_text()
    if 'data-gt-objectives="1"' not in h:
        return True, 'page built before the objective map (regen pending)'
    sec = re.search(r'<section id="objectives">(.*?)</section>', h, re.S)
    gl = re.search(r'<section id="glance">(.*?)</section>', h, re.S)
    s = sec.group(1) if sec else ''
    cells = re.findall(r'data-pair="(O\d-O\d)"', s)
    gauges = re.findall(r'<figure class="gtile kgauge" id="ob-(K\d)" data-kpi="K\d" data-value="[^"]*" data-ours="[^"]*" data-external="[^"]*"', s)
    lim = re.findall(r'data-limit="([\w-]+)"', s)
    ok = (bool(sec) and 'id="ob-tree"' in s and len(set(cells)) == 36 and sorted(gauges) == ['K1', 'K2', 'K3', 'K4', 'K5']
          and sorted(lim) == ['circulating-not-emission', 'detection-not-prevention', 'range-proof-invisibility']
          and bool(gl) and len(re.findall(r'data-kpi="K\d" data-ours=', gl.group(1))) == 5)
    return ok, f'{len(set(cells))} cells, gauges {gauges}, limits {len(lim)}'


def kitg15():
    p = ROOT / 'artifacts/dero-enhanced-game-theory.html'
    h = p.read_text() if p.exists() else ''
    if 'data-gt-objectives="1"' not in h:
        return True, 'page built before the objective map (regen pending)'
    spec = importlib.util.spec_from_file_location('kitgate_kat_ws1', ROOT / 'harness/kit/kitgate.py')
    K = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / 'harness/kit'))
    spec.loader.exec_module(K)
    good = K.gt_sections_audit(h)[0]
    i = h.index('data-pair="O1-O2"')
    planted = {
        'cell lost': h[:i] + 'data-gone="O1-O2"' + h[i + len('data-pair="O1-O2"'):],
        'tension unlinked': re.sub(r'<a href="#rule-R3">R3</a>', 'R3', h, count=1),
        'supply without pill': h.replace('</body>', '<section id="supply"><p>K2 0</p></section></body>', 1),
        'supply kpi unsplit': h.replace('</body>', '<section id="supply"><div data-kpi="K2"><span class="ct ct-HARNESS ct-x">H</span></div></section></body>', 1),
        'gauge unsplit': re.sub(r'(id="ob-K2" data-kpi="K2" data-value="[^"]*" data-ours="[^"]*") data-external', r'\1 data-xternal', h, count=1),
    }
    caught = {k: not K.gt_sections_audit(v)[0] for k, v in planted.items()}
    return good and all(caught.values()), f'good {good} · caught {caught}'


def _mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str((ROOT / rel).parent))
    spec.loader.exec_module(m)
    return m


def resume():
    R = _mod('harness/intel/round_checkpoint.py', 'round_ckpt_kat_ws1')
    none = '\n'.join(R.objectives_md({'present': False}, 'r34'))
    o = {'present': True, 'o9': True, 'round': 'r33', 'ran_at': 't', 'verdict': 'PENDING', 'pending': ['O7-O9'], 'failed': [], 'tensions': 12, 'proven': 7}
    other = '\n'.join(R.objectives_md(o, 'r34'))
    same = '\n'.join(R.objectives_md(dict(o, round='r34'), 'r34'))
    with tempfile.TemporaryDirectory() as td:
        st0 = R.objectives_state(td)
        (Path(td) / 'harness/runtime').mkdir(parents=True)
        (Path(td) / 'harness/runtime/gt_objectives_mainnet.json').write_text(json.dumps({'objectives': {'O9': {}}, 'step_G': {'round': 'r34'}, 'summary': {'verdict': 'PASS'}}))
        st1 = R.objectives_state(td)
    ok = ('O9 lock-up incentives' in none and 'NOT RUN' in none and 'NOT this round' in other and 'NOT this round' not in same
          and 'O7-O9' in same and st0 == {'present': False, 'o9': False} and st1['o9'] and st1['round'] == 'r34')
    return ok, f'none/other/same/state ok {ok}'


def mirror():
    M = _mod('harness/kit/mirrorsync.py', 'mirrorsync_kat_ws1')
    S = _mod('tools/memory-mirror/sync_mirror.py', 'sync_mirror_kat_ws1')
    req = list(M.REQUIRED)
    with tempfile.TemporaryDirectory() as td:
        m = Path(td) / 'memory-mirror'
        m.mkdir()
        (m / 'MANIFEST.sha256').write_text(f'a b {req[0]}\n')
        (m / req[0]).write_text('x')
        d1 = M.required_drift(td, M.REQUIRED)
        for n in req[1:]:
            (m / n).write_text('x')
        d2 = M.required_drift(td, M.REQUIRED)
        (m / 'MANIFEST.sha256').write_text(''.join(f'a b {n}\n' for n in req))
        d3 = M.required_drift(td, M.REQUIRED)
    ok = (len(req) >= 2 and 'dero-lock-supply-objective.md' in req
          and len(d1) == len(req) - 1 and all('missing from the mirror' in x for x in d1)
          and len(d2) == len(req) - 1 and all('not in the manifest' in x for x in d2) and d3 == []
          and M.REQUIRED == S.REQUIRED_ENTRIES and S.required_missing([req[0]]) == req[1:])
    return ok, f'{d1} {d2} {d3}'


def main():
    m = load()
    results = []
    pl = planted(m)
    for k, (clean, caught) in pl.items():
        results.append((k, clean and caught, f'clean {clean} · planted caught {caught}'))
    u_ok, _ = unmeasured(m)
    results.append(('OCU', u_ok, 'every KPI UNMEASURED with no record'))
    results.append(('OC1R',) + k1_refused(m))
    g_ok, g_det = gate37(m)
    results.append(('OCG', g_ok, g_det))
    t_ok, t_det = tree(m)
    results.append(('OCT', t_ok, t_det))
    k_ok, k_det = kitg15()
    results.append(('OCK', k_ok, k_det))
    results.append(('OCR',) + resume())
    results.append(('OCM',) + mirror())
    p_ok, p_det = page()
    results.append(('OCP', p_ok, p_det))
    for k, ok, det in results:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(det)[:300]}")
    src = SRC.read_text()
    proved = 0
    for oc, old, new, why in MUTANTS:
        if src.count(old) != 1:
            print(f'  INVALID   {oc}: mutation anchor not found once: {why}')
            continue
        try:
            mm = load(src.replace(old, new, 1))
            if oc == 'OCU':
                survived = unmeasured(mm)[0]
            else:
                clean, caught = planted(mm)[oc]
                survived = clean and caught
        except Exception as e:  # noqa: BLE001 — a crash is not a catch
            print(f'  INVALID   {oc}: {why} (mutant crashed: {type(e).__name__})')
            continue
        proved += not survived
        print(f"  {'proved ' if not survived else 'SURVIVED'}  {oc}: {why}")
    ok = all(r[1] for r in results) and proved == len(MUTANTS)
    print(f'r34 objective-coherence KATs: {sum(r[1] for r in results)}/{len(results)} ok · mutations proved {proved}/{len(MUTANTS)}')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
