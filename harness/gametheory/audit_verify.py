#!/usr/bin/env python3
"""audit_verify.py — r34 WS3 C1 (D-GT-51, GT-B71): ONE verifier re-derives every settled gt_audit round and says whether
the contract's outcome was right. Answers the user's concern (2026-11-20) "it doesn't stop auditor collusion": the
contract cannot tell a unanimous wrong answer from a right one (gt_audit.bas R5: every auditor repeating a wrong sponsor
answer settles with disp 0), but any single honest re-computation can. Collusion is DETECTED by one verifier; it is not
prevented, and the bounty already paid to colluders is not recovered (stated limit).

After every Settle (gt_cycle.audit_round calls verify_round; the main session runs this over all settled rounds):
  1. read the round from the contract (DERO.GetSC variables): a<n>_task/_from/_upto, the sponsor's revealed answer
     a<n>_sa, a<n>_win, nr/nd/nw/mode/disp and every revealer's answer a<n>_<j>_ans (string values are hex of the
     ASCII, cmd/derod/rpc/rpc_dero_getsc.go:138);
  2. recompute the truth with audit_tasks.compute(task, from, upto) on EVERY verifier node (R34 GT-B100: each --rpc,
     default on mainnet node 1 and node 2; each node read above its own floor, R34 GT-B88; the nodes are fingerprinted
     in verifier_nodes) (tasks 3 / 6: the SCID list given by file, accepted only when its sha256 equals the one the
     cycle record or the beacon published);
  3. verdict:
       VERIFIED         the sponsor's answer is the truth (junk dissenters, if any, are counted: R3 disp alone means
                        nothing, nd is read against nr)
       COLLUDED-WRONG   the sponsor's answer is wrong and no revealer holds the truth while some matched it (every
                        matching auditor repeated a wrong answer: the contract paid them; disp may be 0)
       DISPUTE-CORRECT  the sponsor's answer is wrong, k of n revealers matched it, and the dissent holds the truth
                        (contract disp 1; the dissent was right)
       SPONSOR-WRONG    the sponsor's answer is wrong and no revealer matched it (m 0, the bounty burned);
                        dissent_correct says whether the dissent holds the truth
       UNVERIFIABLE     not settled, nobody revealed, the sponsor withheld, the range or list cannot be recomputed
                        (pruned, unknown SCID list, RPC error) — never a pass
       NODES-DISAGREE   (R34 GT-B100) the truth was recomputed on EVERY distinct verifier node (each auditor node and
                        any --rpc / --verifier-daemon node) and the nodes compute DIFFERENT truths: one of them lies, is
                        forked, eclipsed or corrupt. An alarm (the per-node verdicts are in facts.node_verdicts); a
                        single truth is never picked. On mainnet a truth recomputed only on the sponsor's own node is
                        never accepted (classify_nodes exclude_sponsor): UNVERIFIABLE instead. R35 GT-B127: the CLI on
                        mainnet needs a truth from >= 2 verifier nodes (node 1 is the sponsor's own node; node 2 down ->
                        UNVERIFIABLE 'one verifier node'), reads the contract on EVERY node at one pinned topoheight
                        (a difference -> NODES-DISAGREE 'contract storage differs'; one-node storage -> UNVERIFIABLE),
                        and seals every verifier fingerprint in ONE seal() (R35 GT-B126: verifier_nodes_distinct counts
                        nodes) with the tree hash at upto (a registered key, never written; chain_agree None when a
                        node did not report it)
     plus contract_consistent: the m/nd the verifier counts from the revealed answers equal the contract's nw/nd.
  4. the per-round auditor-class net ledger from MEASURED fees (the cycle record's calls: median fee per entrypoint)
     and the round's own efee_r, bond and share: correct (a matching revealer: share - efee_r - Enter/Reveal/Withdraw
     fees), junk (a wrong revealer: bond back, - efee_r - the same fees), silent (never reveals: - efee_r - bond -
     Enter fee). These are what a fake identity earns per class, so the economics of Sybil entry are read, not assumed.
  5. bounty_floor per task: the least bounty b at which a correct auditor nets >= 0 at nr revealers (default the
     round's nr) with maxn and the measured fees (gt_audit v3.3: share floor(b/nr), entry fee max(efee, ceil(b/maxn)); v3.4, storage ver 34: floor(b/maxn) + efee).
     sizing (WS2) reads `bounty_floor` from the record.
Writes harness/runtime/gt_audit_verify_<network>.json (through the record outbox, harness/kit/recordfence, unless
--out) with 12-hex prefixes of digests only: no SCID, key, address or salt. The recipe is in the record (`recipe`).

  python3 -I harness/gametheory/audit_verify.py --network mainnet [--rounds 0,1,2,3] [--scids-file F] [--rpc URL ...]
          [--record harness/runtime/gt_cycle_mainnet_<ts>.json ...] [--out FILE]
  python3 -I harness/gametheory/audit_verify.py --check FILE      # KIT check: schema, verdict vocabulary, privacy
  6. drills are POSITIVE CONTROLS, not silenced rounds (r34 WS3 fix B3): a labelled drill round is not an alarm only
     when its verdict is the one its kind must produce (DRILL_EXPECT: planted-wrong / SPONSOR-WRONG / D-SYB ->
     SPONSOR-WRONG with the dissent holding the truth; D-ALL -> COLLUDED-WRONG; D-PART -> DISPUTE-CORRECT) and the
     cycle record's own drill.ok is not False. Any other outcome (e.g. every auditor repeating the planted wrong answer
     in a planted-wrong round) is listed in drill_failures, which alarms exactly like alarms_not_drill.
Exit 0 · 2 bad input · 3 RPC error · 4 a COLLUDED-WRONG / DISPUTE-CORRECT / SPONSOR-WRONG round that is NOT a labelled
drill, or a drill round whose control failed (drill_failures) (the sentinel_respond trigger) · 5 --check failed.
"""
import argparse, glob, json, os, re, statistics, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import audit_tasks as AT  # noqa: E402

VERDICTS = ('VERIFIED', 'COLLUDED-WRONG', 'DISPUTE-CORRECT', 'SPONSOR-WRONG', 'UNVERIFIABLE', 'NODES-DISAGREE')
ALARM = ('COLLUDED-WRONG', 'DISPUTE-CORRECT', 'SPONSOR-WRONG', 'NODES-DISAGREE')
NODE2_DEFAULT = '127.0.0.1:20102'      # R34 GT-B100: node 2's read-only RPC (node2_check --n2 default)
HEX64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
KEY66 = re.compile(r'(?<![0-9a-f])[0-9a-f]{66}(?![0-9a-f])')
SCHEMA = 'gt_audit_verify/1 (r34 WS3)'


def sc_str(v):
    """a GetSC String value back to text (hex of its bytes); None when absent or not hex. Pure."""
    if not isinstance(v, str):
        return None
    try:
        return bytes.fromhex(v).decode()
    except (ValueError, UnicodeDecodeError):
        return None


def read_round(v, a):
    """the round's fields from GetSC stringkeys (+ uint keys merged in one dict). Pure."""
    p = f'a{a}_'
    n = int(v.get(p + 'n', 0) or 0)
    ans = []
    for j in range(n):
        if int(v.get(f'{p}{j}_v', 0) or 0) == 1:
            ans.append(sc_str(v.get(f'{p}{j}_ans')))
    return {'round': a, 'exists': (p + 'task') in v, 'task': int(v.get(p + 'task', 0) or 0), 'from': int(v.get(p + 'from', 0) or 0),
            'upto': int(v.get(p + 'upto', 0) or 0), 'st': int(v.get(p + 'st', 0) or 0), 'mode': int(v.get(p + 'mode', 0) or 0),
            'sa': sc_str(v.get(p + 'sa')), 'win': sc_str(v.get(p + 'win')) or '', 'n': n, 'nr': int(v.get(p + 'nr', 0) or 0),
            'nd': int(v.get(p + 'nd', 0) or 0), 'nw': int(v.get(p + 'nw', 0) or 0), 'disp': int(v.get(p + 'disp', 0) or 0),
            'share': int(v.get(p + 'share', 0) or 0), 'efee': int(v.get(p + 'efee', 0) or 0),
            'bounty': int(v.get(p + 'bounty', 0) or 0), 'answers': ans}


def classify(r, truth):
    """(verdict, facts) for one round read by read_round against the recomputed truth (None: not recomputable). Pure."""
    facts = {'nr': r['nr'], 'nd': r['nd'], 'disp': r['disp'], 'mode': r['mode']}
    if not r.get('exists') or r['st'] != 1:
        return 'UNVERIFIABLE', dict(facts, why='not settled')
    if r['nr'] == 0:
        return 'UNVERIFIABLE', dict(facts, why='nobody revealed (path 0)')
    if truth is None:
        return 'UNVERIFIABLE', dict(facts, why='the truth could not be recomputed')
    right = sum(1 for x in r['answers'] if x == truth)
    facts['auditors_correct'] = right
    if r['sa'] is None:
        return 'UNVERIFIABLE', dict(facts, why='the sponsor withheld (path 2)')
    m = sum(1 for x in r['answers'] if x == r['sa'])
    facts.update(m=m, nd_counted=r['nr'] - m, contract_consistent=(m == r['nw'] and r['nr'] - m == r['nd']),
                 sponsor_correct=r['sa'] == truth, win_correct=(r['win'] == truth) if r['win'] else None)
    if r['sa'] == truth:
        facts['junk_dissent'] = r['nr'] - m
        return 'VERIFIED', facts
    facts['dissent_correct'] = right > 0
    if m == 0:
        return 'SPONSOR-WRONG', facts
    if right > 0:
        return 'DISPUTE-CORRECT', facts
    return 'COLLUDED-WRONG', facts


def classify_nodes(r, truths, exclude_sponsor=False, min_nodes=1):
    """R34 GT-B100: (verdict, facts) from the truth recomputed on EVERY distinct verifier node. truths: [{'node': label,
    'answer': bound digest or None, 'why': text or None, 'sponsor_node': bool}]. Different truths -> NODES-DISAGREE
    (never one picked); one truth -> classify(); none -> UNVERIFIABLE. exclude_sponsor (mainnet): a truth computed only on
    the sponsor's own node is not accepted (UNVERIFIABLE; what it would read is kept as single_node_verdict).
    R35 GT-B127 min_nodes (mainnet audit_verify CLI: 2): fewer verifier nodes that produced a truth -> UNVERIFIABLE
    ('one verifier node'), never a silent one-node verdict when node 2 fails. Pure."""
    got = [t for t in truths or [] if t.get('answer') is not None]
    per = {str(t['node']): (t['answer'] or '')[:12] for t in got}
    failed = {str(t['node']): t.get('why') or 'no answer' for t in truths or [] if t.get('answer') is None}
    if got and len(got) < int(min_nodes) and len({t['answer'] for t in got}) == 1:
        v1, _ = classify(r, got[0]['answer'])
        verdict, facts = classify(r, None)
        if facts.get('why') == 'the truth could not be recomputed':
            facts['why'] = (f'one verifier node: {len(got)} of {len(truths or [])} produced a truth (need {int(min_nodes)}; '
                            + '; '.join(f'{k}: {v}' for k, v in sorted(failed.items()))[:160] + ')')
        return verdict, dict(facts, single_node_verdict=v1, verifier_nodes=len(got), node_truths=per, nodes_failed=failed)
    if len({t['answer'] for t in got}) > 1:
        verdict, facts = classify(r, got[0]['answer'])
        if verdict == 'UNVERIFIABLE':          # not settled / nobody revealed / withheld: the node split is still reported
            return verdict, dict(facts, node_truths=per, nodes_failed=failed)
        facts = {k: facts[k] for k in ('nr', 'nd', 'disp', 'mode') if k in facts}
        facts.update(why='the verifier nodes compute different truths', node_truths=per, nodes_failed=failed,
                     node_verdicts={str(t['node']): classify(r, t['answer'])[0] for t in got},
                     sponsor_matches={str(t['node']): r.get('sa') == t['answer'] for t in got})
        return 'NODES-DISAGREE', facts
    if exclude_sponsor and got and all(t.get('sponsor_node') for t in got):
        v1, _ = classify(r, got[0]['answer'])
        verdict, facts = classify(r, None)
        if facts.get('why') == 'the truth could not be recomputed':
            facts['why'] = "the truth was recomputed on the sponsor's own node only (mainnet: never accepted)"
        return verdict, dict(facts, single_node_verdict=v1, node_truths=per, nodes_failed=failed)
    verdict, facts = classify(r, got[0]['answer'] if got else None)
    if not got and failed and facts.get('why') == 'the truth could not be recomputed':
        facts['why'] = '; '.join(f'{k}: {v}' for k, v in sorted(failed.items()))[:200]
    return verdict, dict(facts, verifier_nodes=len(got), node_truths=per, nodes_failed=failed)


ROUND_KEY = re.compile(r'^a(\d+)_')


def storage_split(svs):
    """R35 GT-B127: how the contract storage read on every verifier node (at ONE pinned topoheight) differs. svs:
    {node label: merged stringkeys + uint64keys dict, or None when that node did not serve it}. -> {'missing': [labels],
    'global': [keys outside any round that differ], 'rounds': {round: n keys that differ}}. A key one node lacks counts
    as a difference. Pure."""
    got = {k: v for k, v in (svs or {}).items() if v is not None}
    out = {'missing': sorted(k for k, v in (svs or {}).items() if v is None), 'read': len(got), 'global': [], 'rounds': {}}
    if len(got) < 2:
        return out
    vals = list(got.values())
    for key in sorted(set().union(*[set(v) for v in vals])):
        if len({json.dumps(v.get(key, '\0absent'), sort_keys=True) for v in vals}) > 1:
            m = ROUND_KEY.match(key)
            if m:
                out['rounds'][int(m.group(1))] = out['rounds'].get(int(m.group(1)), 0) + 1
            else:
                out['global'].append(key)
    return out


def storage_verdict(split, a, required=False):
    """(verdict, why) that overrides a round's verdict from its storage split, or None to keep it. Pure."""
    if not split:
        return None
    if required and (split['missing'] or int(split.get('read', 0)) < 2):
        return 'UNVERIFIABLE', (f"contract storage read on {int(split.get('read', 0))} node(s) only"
                                + (f" (not on {', '.join(split['missing'])})" if split['missing'] else '')
                                + ': one-node storage is never accepted')
    if split['global'] or split['rounds'].get(int(a)):
        return 'NODES-DISAGREE', 'contract storage differs'
    return None


# ───────────────────────────── the auditor-class ledger and the bounty floor ─────────────────────────────
def measured_fees(records):
    """{entrypoint: median fee} over the audit calls of cycle records (fee as the wallet resolved it). Pure."""
    by = {}
    for rec in records or []:
        for c in rec.get('calls') or []:
            if c.get('sc') == 'audit' and c.get('entry') in ('Enter', 'Reveal', 'Withdraw') and c.get('fee') is not None:
                by.setdefault(c['entry'], []).append(int(c['fee']))
    return {k: int(statistics.median(v)) for k, v in by.items()}


def class_ledger(efee_r, bond, share, fees):
    """net per auditor class in one round (atomic). Pure."""
    fe, fr, fw = int(fees.get('Enter', 0)), int(fees.get('Reveal', 0)), int(fees.get('Withdraw', 0))
    return {'correct': int(share) - int(efee_r) - fe - fr - fw, 'junk': -int(efee_r) - fe - fr - fw,
            'silent': -int(efee_r) - int(bond) - fe}


def bounty_floor(nr, maxn, efee, fees, cap=10 ** 9, ver=33):
    """the least bounty b at which a correct auditor nets >= 0 at nr revealers (gt_audit v3.3 shares and entry fees),
    or None when none exists up to cap (nr >= maxn: the full-fill share equals the entry fee, I2). Pure."""
    fx = int(fees.get('Enter', 0)) + int(fees.get('Reveal', 0)) + int(fees.get('Withdraw', 0))
    nr, maxn = int(nr), int(maxn)
    if nr < 1 or nr >= maxn:
        return None

    def net(b):
        if int(ver) >= 34:                  # gt_audit v3.4 (R34 closure GT-B41 / RA1-03): floor(b / maxn) + efee
            return b // nr - b // maxn - int(efee) - fx
        return b // nr - max(int(efee), (b + maxn - 1) // maxn) - fx
    lo, hi = 1, 1
    while net(hi) < 0:
        hi *= 2
        if hi > cap:
            return None
    while lo < hi:
        mid = (lo + hi) // 2
        if net(mid) >= 0:
            hi = mid
        else:
            lo = mid + 1
    return lo


# ───────────────────────────── the run ─────────────────────────────
def truth_for(r, rpc, floor, scids=None):
    """(truth answer or None, why) on ONE node. Tasks 3 / 6 need the SCID list. The floor is the node's own
    (audit_tasks.node_floor, R34 GT-B88)."""
    kw = {}
    if r['task'] in AT.TOPO_TASKS:
        if not scids:
            return None, f"task {r['task']} needs the SCID list (--scids-file)"
        kw = {'scids': scids, 'topo': r['from']}
    try:
        out, why = AT.compute(r['task'], r['from'], r['upto'], rpc=rpc, floor=floor, **kw)
    except (RuntimeError, OSError, ValueError) as e:
        return None, f'{type(e).__name__}'
    return (out or {}).get('answer'), why


def drill_rounds(records):
    """{round: kind} for rounds a cycle record labels as a drill (planted_wrong or drill). Pure."""
    out = {}
    for rec in records or []:
        for x in (rec.get('results') or {}).get('audits') or []:
            if x.get('planted_wrong') or x.get('drill_kind'):
                out[int(x['audit_round'])] = x.get('drill_kind') or 'planted-wrong'
    return out


def drill_cycle_ok(records):
    """{round: the cycle record's drill.ok (True/False)} for drill rounds that carry one. Pure."""
    out = {}
    for rec in records or []:
        for x in (rec.get('results') or {}).get('audits') or []:
            d = x.get('drill')
            if isinstance(d, dict) and 'ok' in d:
                out[int(x['audit_round'])] = bool(d['ok'])
    return out


# the C1 verdict each drill kind must produce (gt_cycle.drill_kind / drill_planted_set): the sponsor answer is planted
# wrong in every kind; D-ALL plants it on every auditor, D-PART on k of them, the others on none
DRILL_EXPECT = {'planted-wrong': 'SPONSOR-WRONG', 'SPONSOR-WRONG': 'SPONSOR-WRONG', 'D-SYB': 'SPONSOR-WRONG',
                'D-ALL': 'COLLUDED-WRONG', 'D-PART': 'DISPUTE-CORRECT',
                'D-NODE': 'NODES-DISAGREE'}     # R34 GT-B101: a lying node 1 against an honest node 2 (a verifier that reads
#                                                 the lying node); re-read on real nodes after an in-process lie: drill_failed


def drill_failed(kind, verdict, facts, cycle_ok=None):
    """None when a drill round passed as a positive control (or is not settled yet), else why it FAILED. A failed
    control is an alarm: detection must not be silent on a drill round. Pure."""
    if cycle_ok is False:
        return f'drill {kind}: the cycle record says drill.ok False'
    if verdict == 'UNVERIFIABLE':
        return None if (facts or {}).get('why') == 'not settled' else f'drill {kind}: UNVERIFIABLE, the control is not proven'
    want = DRILL_EXPECT.get(kind)
    if want is None:
        return f'drill {kind}: unknown drill kind'
    if kind == 'D-NODE' and verdict == 'DISPUTE-CORRECT':
        # R34 GT-B101 (mainnet round 7, 2026-11-22): on mainnet the lie lives in the cycle process (perturbed_rpc), never
        # on a real node, so a re-verification on the real nodes sees them AGREE, the sponsor's (node-1) answer wrong and
        # the node-2 dissent right. That is the control passing, provided the dissent holds the truth, every verifier node
        # computed the same truth, and the cycle's own C1 (which read the lying node) recorded drill.ok True
        truths = set(((facts or {}).get('node_truths') or {}).values())
        if (facts or {}).get('dissent_correct') and len(truths) == 1 and cycle_ok is True:
            return None
        return (f'drill {kind}: DISPUTE-CORRECT without the in-process conditions (dissent_correct '
                f"{(facts or {}).get('dissent_correct')}, node truths {len(truths)}, cycle drill.ok {cycle_ok})")
    if verdict != want:
        return f'drill {kind}: {verdict}, expected {want}'
    if want == 'SPONSOR-WRONG' and not (facts or {}).get('dissent_correct'):
        return f'drill {kind}: SPONSOR-WRONG but the dissent does not hold the truth'
    return None


def pick_list(want, scids=None, scid_lists=None):
    """R36 GT-B144: the task-3 SCID list for a round whose published list sha256 is `want`: the given list when it
    matches (or when nothing was published), else the content-addressed list with that hash (scid_lists: {sha256:
    ids}), else None (UNVERIFIABLE, 'differs from the published one'). Pure."""
    cand = dict(scid_lists or {})
    if scids:
        cand.setdefault(AT.scid_list_hash(scids), scids)
    if want is None:
        return scids or None
    return cand.get(want)


def content_lists(path):
    """R36 GT-B144: {sha256: ids} of the content-addressed siblings of an exported list (<stem>_<12 hex><suffix>,
    gt_cycle.content_path), each accepted only when its own hash starts with the 12 hex of its name. Pure apart from
    the reads."""
    p, out = Path(path), {}
    for f in sorted(p.parent.glob(f'{p.stem}_*{p.suffix}')):
        tag = f.stem[len(p.stem) + 1:]
        if not re.fullmatch(r'[0-9a-f]{12}', tag):
            continue
        try:
            ids = AT.read_scid_file(f)
        except OSError:
            continue
        h = AT.scid_list_hash(ids) if ids else ''
        if h.startswith(tag):
            out[h] = ids
    return out


def list_hashes(records):
    """{round: published task-3 list sha256}. Pure."""
    return {int(x['audit_round']): (x.get('turnstile') or {}).get('scids_sha256')
            for rec in records or [] for x in (rec.get('results') or {}).get('audits') or []
            if x.get('task') in AT.TOPO_TASKS and x.get('audit_round') is not None}


def contract_label(sv):
    """R36 GT-B162: the record's contract label from the stored "ver" (none: v3.3; 34: v3.4; 35: v3.5). Pure."""
    try:
        v = int((sv or {}).get('ver', 33) or 33)
    except (TypeError, ValueError):
        v = 33
    return f'gt_audit v{v // 10}.{v % 10}'


def bind_truth(truth, ver, scid, a):
    """(answer, why) the contract compares for round a: v3.3 the task digest itself; v3.4 (AUD1-04) the digest bound
    to the deployment and the round, gtlib.audit_answer_v34(digest, scid, a). v3.4 without the SCID: (None, why). Pure."""
    if truth is None or int(ver) < 34:
        return truth, None
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib  # noqa: E402
    try:
        return gtlib.audit_answer_v34(truth, scid, a), None
    except ValueError:
        return None, 'gt_audit v3.4 answers are bound to the SCID: the SCID is needed'


def node_list(rpc):
    """[(label, rpc)] from one rpc callable or a list of callables / (label, rpc) pairs. Pure."""
    if rpc is None or callable(rpc):          # None: audit_tasks.compute's default node
        return [('node1', rpc)]
    return [x if isinstance(x, tuple) else (f'node{i + 1}', x) for i, x in enumerate(rpc or [])]


def verify(v, rounds, rpc, records=(), scids=None, floor=None, maxn=None, efee=None, bond=None, target_nr=None, scid=None,
           min_nodes=1, sponsor=None, storage=None, scid_lists=None):
    """the whole record over contract storage v (pure apart from rpc). Returns the record dict. scid: the gt_audit
    SCID, needed on v3.4 (bind_truth). rpc: one node, or a list of nodes (R34 GT-B100: the truth is recomputed on every
    one; different truths read NODES-DISAGREE). floor: the base floor (0 = sim); each node raises it to its own.
    R35 GT-B127 (mainnet): min_nodes 2 (fewer truths -> UNVERIFIABLE), sponsor = the label of the operator's own node
    (exclude_sponsor), storage = storage_split() of the contract read on every node at one pinned topoheight (a
    difference -> NODES-DISAGREE 'contract storage differs'; a node that did not serve it -> UNVERIFIABLE)."""
    floor = AT._gtlib().PRUNED_FLOOR if floor is None else floor      # R34 GT-B88: the base; each node raises it
    nodes = node_list(rpc)
    fees = measured_fees(records)
    drills, lh, dok = drill_rounds(records), list_hashes(records), drill_cycle_ok(records)
    maxn = int(maxn or v.get('maxn', 8) or 8)
    efee = int(efee or v.get('efee', 1) or 1)
    bond = int(bond or v.get('bond', 0) or 0)
    ver = int(v.get('ver', 33) or 33)          # 34: gt_audit v3.4 (entry fee floor(b / maxn) + efee)
    out, floors = [], {}
    for a in rounds:
        r = read_round(v, a)
        sc = pick_list(lh.get(a), scids, scid_lists) if r['task'] in AT.TOPO_TASKS else None
        truths = []
        for label, nr_ in nodes:
            t_, w_ = (None, 'not settled') if r['st'] != 1 else truth_for(r, nr_, floor, sc)
            if not w_:
                t_, w_ = bind_truth(t_, ver, scid, a)
            truths.append({'node': label, 'answer': None if w_ else t_, 'why': w_, 'sponsor_node': label == sponsor})
        ok_t = [t for t in truths if t['answer'] is not None]
        truth = ok_t[0]['answer'] if ok_t else None
        why = None if ok_t else next((t['why'] for t in truths if t['why']), None)
        verdict, facts = (classify_nodes(r, truths, exclude_sponsor=sponsor is not None, min_nodes=min_nodes)
                          if len(nodes) > 1 or int(min_nodes) > 1 else classify(r, truth))
        if why and verdict == 'UNVERIFIABLE' and 'why' not in facts:
            facts['why'] = why
        sv_ = storage_verdict(storage, a, required=int(min_nodes) > 1)
        if sv_ and not (verdict == 'UNVERIFIABLE' and facts.get('why') == 'not settled' and sv_[0] == 'UNVERIFIABLE'):
            facts = dict(facts, why=sv_[1], verdict_before_storage=verdict,
                         storage_diff_keys=(storage or {}).get('rounds', {}).get(int(a), 0),
                         storage_global_diff=len((storage or {}).get('global') or []))
            verdict = sv_[0]
        if r['task'] == 3 and (scids or scid_lists) and sc is None:
            facts['why'] = 'the SCID list sha256 differs from the published one'
        led = class_ledger(r['efee'], bond, r['share'] or (r['bounty'] // max(1, r['nr'])), fees) if fees else None
        row = {'round': a, 'task': r['task'], 'name': AT.TASKS.get(r['task']), 'from': r['from'], 'upto': r['upto'],
               'verdict': verdict, 'drill': drills.get(a), 'truth_prefix': (truth or '')[:12],
               'drill_failed': drill_failed(drills[a], verdict, facts, dok.get(a)) if drills.get(a) else None,
               'sponsor_prefix': (r['sa'] or '')[:12], 'facts': facts, 'class_ledger': led,
               'efee_r': r['efee'], 'share': r['share'], 'bounty': r['bounty']}
        out.append(row)
        if r['nr'] and fees:
            f = floors.setdefault(r['task'], {'task': r['task'], 'name': AT.TASKS.get(r['task']), 'nr': int(target_nr or r['nr']),
                                              'maxn': maxn, 'efee': efee, 'fees': fees})
            f['floor'] = bounty_floor(f['nr'], maxn, efee, fees, ver=ver)
    alarms = [x['round'] for x in out if x['verdict'] in ALARM and not x['drill']]
    dfail = [x['round'] for x in out if x['drill'] and x['drill_failed']]
    beacon = [[f"audit_r{x['round']}_c1", (f"C1 {x['verdict']} | task {x['task']} {x['name']} | range {x['from']}-{x['upto']}"
               + (f" | drill {x['drill']}" if x['drill'] else '') + f" | nr {x['facts'].get('nr')} nd {x['facts'].get('nd')}")[:512],
               x['from'], x['upto']] for x in out if x['verdict'] != 'UNVERIFIABLE' or x['facts'].get('why') != 'not settled']
    return {'schema': SCHEMA, 'rounds': out, 'beacon': beacon, 'fees_measured': fees, 'bounty_floor': sorted(floors.values(), key=lambda f: f['task']),
            'summary': {k: sum(1 for x in out if x['verdict'] == k) for k in VERDICTS},
            'alarms_not_drill': alarms,
            'drill_failures': dfail,
            'limits': ['detection only: a COLLUDED-WRONG round already paid its colluders; nothing is recovered',
                       'one verifier is enough to detect, and the verifier must be trusted to publish (anyone can repeat it)',
                       'a lying node is detected only when another verifier node computes the truth (NODES-DISAGREE)',
                       'task 3 is verifiable only with the published SCID list (its sha256 is on the record/beacon)'],
            'recipe': 'python3 -I harness/gametheory/audit_verify.py --network <net> --rounds <list> [--scids-file F] '
                      '[--record <cycle records>]: recomputes audit_tasks.compute(task, from, upto) per settled round and '
                      'compares it with a<n>_sa / a<n>_win and every a<n>_<j>_ans (GetSC, read-only)'}


def check(doc):
    """KIT check over a written record: schema, verdict vocabulary, a verdict per round, no 64/66-hex value, no
    address. -> list of problems. Pure."""
    bad = []
    if not isinstance(doc, dict) or doc.get('schema') != SCHEMA:
        return ['schema']
    for x in doc.get('rounds') or []:
        if x.get('verdict') not in VERDICTS:
            bad.append(f"round {x.get('round')}: verdict {x.get('verdict')}")
        if x.get('verdict') in ALARM and not x.get('drill') and x.get('round') not in (doc.get('alarms_not_drill') or []):
            bad.append(f"round {x.get('round')}: alarm not listed")
        if x.get('drill') and x.get('drill_failed') and x.get('round') not in (doc.get('drill_failures') or []):
            bad.append(f"round {x.get('round')}: failed drill not listed")
        if x.get('drill') and 'drill_failed' not in x:
            bad.append(f"round {x.get('round')}: drill round without a control verdict")
    text = json.dumps(doc)
    if HEX64.search(text) or KEY66.search(text) or AT.RI.ADDR_RX.search(text):
        bad.append('a full digest, key or address is in the record')
    if not doc.get('rounds'):
        bad.append('no rounds')
    return bad


def _records(paths, network):
    if paths:
        fs = paths
    else:
        box = Path(os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist/record-outbox')
        # R35: was set(glob(..) | set(..)): list | set raised TypeError on every run without --record
        fs = sorted(set(glob.glob(str(ROOT / f'harness/runtime/gt_cycle_{network}_2*.json')))
                    | set(glob.glob(str(box / f'harness/runtime/gt_cycle_{network}_2*.json'))))
    out = []
    for f in fs:
        try:
            out.append(json.loads(Path(f).read_text()))
        except (OSError, ValueError):
            continue
    return out


def audit_scid(network, home=None):
    """the gt_audit SCID of the newest run state of `network` that installed one (private, in memory only)."""
    home = Path(home or os.environ.get('GT_HOME') or Path.home() / 'derohe-persist/gt-sim')
    best = None
    for f in sorted(home.glob('runs/*/state.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if d.get('network') == network and (d.get('scids') or {}).get('audit'):
            t = f.stat().st_mtime
            if best is None or t > best[0]:
                best = (t, d['scids']['audit'])
    return best[1] if best else None


def audit_runs(network, scid, home=None):
    """R35: the ids of the runs whose state names gt_audit `scid` (empty when none; a later run state may carry the
    SCID of the run that installed it). Round numbers restart per deployment, so the cycle records read by default
    must be those runs' only (r34-mainnet-v3 round 1 was a planted-wrong drill; r34e-mainnet-v4 round 1 is not)."""
    home = Path(home or os.environ.get('GT_HOME') or Path.home() / 'derohe-persist/gt-sim')
    out = set()
    for f in sorted(home.glob('runs/*/state.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if d.get('network') == network and (d.get('scids') or {}).get('audit') == scid:
            out.add(d.get('run_id') or f.parent.name)
    return out


def write(doc, network, out=None):
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if out:
        Path(out).write_text(text)
        return out
    sys.path.insert(0, str(ROOT / 'harness/kit'))
    import recordfence  # noqa: E402
    return recordfence.write_record(f'harness/runtime/gt_audit_verify_{network}.json', text)


def merged_vars(v):
    """GetSC stringkeys + uint64keys as one dict (the shape read_round reads). Pure."""
    sv = dict((v or {}).get('stringkeys') or {})
    sv.update({str(k): x for k, x in ((v or {}).get('uint64keys') or {}).items()})
    return sv


def pinned_storage(nodes, scid):
    """R35 GT-B127: the gt_audit storage read on EVERY verifier node at ONE pinned topoheight (the lowest tip of the
    nodes - SETTLE, so a call landing between two reads is not a difference). -> (pin, {'values': {label: merged vars or
    None}, 'errors': {label: why}}). Read-only RPC."""
    tops, errs = {}, {}
    for label, r_ in nodes:
        try:
            tops[label] = int(r_('DERO.GetInfo')['topoheight'])
        except Exception as e:  # noqa: BLE001 — a node that cannot be read serves no storage
            errs[label] = f'GetInfo {type(e).__name__}'
    pin = min(tops.values()) - AT.SETTLE if tops else None
    vals = {}
    for label, r_ in nodes:
        if label in errs or pin is None:
            vals[label] = None
            continue
        try:
            vals[label] = merged_vars(r_('DERO.GetSC', {'scid': scid, 'code': False, 'variables': True, 'topoheight': int(pin)}))
        except Exception as e:  # noqa: BLE001
            vals[label], errs[label] = None, f'GetSC {type(e).__name__}'
    return pin, {'values': vals, 'errors': errs}


def registered_key(rpc, height):
    """a key registered at `height`: the first resolved miner address of that block's header (a miner key must be
    registered to mine). In memory only, sent to the node's read-only GetEncryptedBalance for the tree hash; None when
    the header names none."""
    try:
        bh = (rpc('DERO.GetBlock', {'height': int(height)}) or {}).get('block_header') or {}
    except Exception:  # noqa: BLE001
        return None
    return next((m for m in bh.get('miners') or [] if m and m != 'unknown'), None)


def verifier_seal(nodes, up0, base_floor, key=None, require_tree=False):
    """R35 GT-B126: every verifier node fingerprinted at ONE height (on or above every node's floor, R34 GT-B88) and
    sealed in ONE AT.seal() call, so peer_set labels are comparable and verifier_nodes_distinct counts nodes (the
    per-node seal gave every node label 0: node 1 + node 2 counted as 1). The tree hash at upto is read with a
    registered key (R35 GT-B127; never written). -> the record fields."""
    tops, floors = [], []
    for _label, r_ in nodes:
        try:
            tops.append(int(r_('DERO.GetInfo')['height']))
            floors.append(AT.node_floor(r_, base_floor))
        except Exception:  # noqa: BLE001 — that node's fingerprint fails below and is recorded
            continue
    up = max([up0 or ((min(tops) if tops else 0) - AT.SETTLE - 1)] + floors)
    src = 'given' if key else None
    if not key:
        key = registered_key(nodes[0][1], up)
        src = 'block miner' if key else None
    raw, errs = {}, {}
    for label, r_ in nodes:
        try:
            raw[label] = AT.node_fingerprint(r_, up, key=key)
        except Exception as e:  # noqa: BLE001 — an unreadable verifier node is recorded as such
            errs[label] = type(e).__name__
    sealed, over = AT.seal(raw)
    vn = [dict({'node': label, 'fingerprint': sealed.get(label)}, **({'error': errs[label]} if label in errs else {}))
          for label, _ in nodes]
    fl = list(raw.values())
    # the written count is the one a reader re-derives from the SEALED fingerprints of this record (one seal: comparable labels)
    return {'verifier_nodes': vn, 'verifier_nodes_distinct': AT.nodes_distinct(list(sealed.values())), 'verifier_peer_overlap': over,
            'verifier_weak_distinct': AT.weak_distinct(fl), 'verifier_chain_agree': AT.chain_agree(fl, require_tree) if fl else None,
            'verifier_upto': up, 'treehash_key_source': src}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', default='mainnet', choices=['mainnet', 'sim', 'testnet'])   # R35 GT-B134: + testnet
    ap.add_argument('--rounds', default=None, help='comma list (default: every round 0..na-1)')
    ap.add_argument('--scids-file', default=None, help='the task-3 SCID list (accepted only if its sha256 matches)')
    ap.add_argument('--rpc', action='append', default=[], help='a verifier node\'s JSON-RPC URL (repeat: R34 GT-B100, the '
                    'truth is recomputed on every one; mainnet default node 1 and node 2, never one node alone)')
    ap.add_argument('--scid', default=None, help='the gt_audit SCID (default: the newest run state of the network)')
    ap.add_argument('--treehash-key', default=None, help='a registered address for the tree hash at upto (default env '
                    'GT_TREEHASH_KEY, else the miner of the block at upto; never written)')
    ap.add_argument('--record', action='append', default=[], help='cycle record(s) for fees, drills, list hashes')
    ap.add_argument('--target-nr', type=int, default=None, help='the revealer count the bounty floor is sized for')
    ap.add_argument('--out', default=None)
    ap.add_argument('--check', default=None, metavar='FILE')
    a = ap.parse_args(argv)
    if a.check:
        try:
            bad = check(json.loads(Path(a.check).read_text()))
        except (OSError, ValueError) as e:
            bad = [f'unreadable: {type(e).__name__}']
        print('audit_verify --check ' + ('PASS' if not bad else 'FAIL: ' + '; '.join(bad)))
        return 0 if not bad else 5
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib  # noqa: E402
    urls = a.rpc or ([f"http://{gtlib.NETWORKS[a.network]['daemon']}/json_rpc"]
                     + ([f'http://{NODE2_DEFAULT}/json_rpc'] if a.network == 'mainnet' else [])
                     + ([f'http://{gtlib.second_daemon(a.network)}/json_rpc'] if a.network == 'testnet' else []))   # R35: testnet node1
    nodes = [(f'node{i + 1}', AT.RI.Rpc(url=u)) for i, u in enumerate(urls)]
    main_net = a.network == 'mainnet'
    base_floor = gtlib.PRUNED_FLOOR if main_net else 0
    scid = a.scid or audit_scid(a.network)
    if not scid:
        print('audit_verify: no gt_audit SCID for this network')
        return 2
    pin, storage = pinned_storage(nodes, scid)          # R35 GT-B127: every node, ONE pinned topoheight
    sv = storage['values'].get(nodes[0][0])
    if sv is None:
        print(f"audit_verify: RPC error ({storage['errors'].get(nodes[0][0]) or 'node 1 did not serve the contract'})")
        return 3
    split = storage_split(storage['values']) if (len(nodes) > 1 or main_net) else None
    rounds = [int(x) for x in a.rounds.split(',')] if a.rounds else list(range(int(sv.get('na', 0) or 0)))
    sf = a.scids_file
    if sf is None and main_net:                 # R36 GT-B144: the cycle's export (gt_fresh's recipe passes none)
        d_ = Path(gtlib.GT_HOME).parent / 'private' / 'node2_scids.txt'
        sf = str(d_) if d_.exists() else None
    scids = AT.read_scid_file(sf) if sf else None
    lists = content_lists(sf) if sf else {}
    recs = _records(a.record, a.network)
    runs = set() if a.record else audit_runs(a.network, scid)
    if runs:                                            # R35: the default records are this deployment's only
        recs = [x for x in recs if x.get('run') in runs]
    doc = verify(sv, rounds, nodes, recs, scids=scids,
                 floor=base_floor, target_nr=a.target_nr, scid=scid,
                 min_nodes=2 if main_net else 1, sponsor=nodes[0][0] if main_net else None, storage=split,
                 scid_lists=lists)
    up0 = max([x['upto'] for x in doc['rounds'] if x['task'] not in AT.TOPO_TASKS] or [0])
    doc.update(verifier_seal(nodes, up0, base_floor, a.treehash_key or os.environ.get('GT_TREEHASH_KEY'), require_tree=main_net))
    doc['storage'] = {'pinned_topoheight': pin, 'nodes_read': sorted(k for k, v in storage['values'].items() if v is not None),
                      'missing': (split or {}).get('missing', []), 'global_diff': len((split or {}).get('global') or []),
                      'rounds_diff': sorted((split or {}).get('rounds', {}))}
    doc.update(network=a.network, measured_at=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
               contract=contract_label(sv))
    bad = check(doc)
    if bad:
        print('audit_verify: refused to write: ' + '; '.join(bad))
        return 5
    p = write(doc, a.network, a.out)
    for x in doc['rounds']:
        print(f"round {x['round']} task {x['task']} {x['name']}: {x['verdict']}" + (f" (drill: {x['drill']})" if x['drill'] else '')
              + f" {json.dumps(x['facts'], sort_keys=True)}")
    for x in doc['rounds']:
        if x.get('drill_failed'):
            print(f"round {x['round']}: DRILL CONTROL FAILED: {x['drill_failed']}")
    print(f'written {p}')
    return 4 if (doc['alarms_not_drill'] or doc['drill_failures']) else 0


if __name__ == '__main__':
    sys.exit(main())
