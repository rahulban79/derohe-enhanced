#!/usr/bin/env python3
"""test_gt_agents_r36.py — KAT: playbooks/gt_agents.py derives each adversary's verdict from its testnet record (child
rft GT-B139 / R35-GT14: every pre-flight actor had been an operator wallet). Offline: records and the node are fakes.
  G1 outside_miner: audit PASS, credits only on member tags, non-member work present -> PASS; a credited non-member tag
     -> FAIL; an outside tag -> FAIL; a failed audit -> FAIL; no non-member work -> VACUOUS (never PASS); unread -> FAIL;
     a non-testnet record -> MISSING
  G2 over_claimer: a D-PART round with drill ok -> PASS; drill not ok -> FAIL; only D-NODE rounds -> MISSING
  G3 partitioned_node: healed, deeper than CONFIRM_DEPTH, a known tx class -> PASS; not healed / shallow -> FAIL; a
     reveal record whose class differs from its expectation -> FAIL
  G4 evicted_tx: evicted_mined_other + landed rule -> PASS; not_evicted -> VACUOUS; lost -> FAIL
  G5 outside_work counts non-member miniblocks (the final miniblock excluded) over the proven range, from headers of a
     node that answers testnet=true; a node that is not testnet -> None
  G6 with no records every agent is MISSING (R36 M3: non_revealer is playable now, --withhold-reveal; its verdict KATs
     are harness/kat/test_gt_withhold_reveal_r36.py), never PASS
Planted defects (MUTANTS): non-member credits accepted; the vacuous case read as PASS; outside tags ignored; the drill
verdict ignored; the reorg depth check dropped; the reveal match ignored; a not_evicted run read as PASS; the testnet
check of the node dropped.
  python3 -I harness/kat/test_gt_agents_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_agents.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_gt_agents_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def load(src=None):
    sys.path.insert(0, str(SRC.parent))
    spec = importlib.util.spec_from_file_location(f'kga_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def pool(**over):
    r = {'network': 'testnet', 'run': 'kat-run', 'tags': {'chal': 'aa11', 'u1': 'bb22'},
         'audit': {'ok': True, 'verdict': 'PASS', 'credits': {'aa11': 3, 'bb22': 2}, 'outside_tags': [], 'proven_range': [10, 12]}}
    for k, v in over.items():
        if k == 'audit':
            r['audit'] = dict(r['audit'], **v)
        else:
            r[k] = v
    return r


def kats(m):
    out = []
    om = m.outside_miner
    out.append(('G1', om(pool(), 5)[0] == 'PASS' and om(pool(audit={'credits': {'aa11': 1, 'cc33': 1}}), 5)[0] == 'FAIL'
                and om(pool(audit={'outside_tags': ['cc33']}), 5)[0] == 'FAIL'
                and om(pool(audit={'ok': False, 'verdict': 'FAIL'}), 5)[0] == 'FAIL'
                and om(pool(), 0)[0] == 'VACUOUS' and om(pool(), None)[0] == 'FAIL'
                and om(pool(network='sim'), 5)[0] == 'MISSING', ''))
    cyc = lambda kind, ok: {'results': {'audits': [{'audit_round': 1, 'drill_kind': kind, 'drill': {'ok': ok}}]}}
    out.append(('G2', m.over_claimer(cyc('D-PART', True))[0] == 'PASS' and m.over_claimer(cyc('D-PART', False))[0] == 'FAIL'
                and m.over_claimer(cyc('D-NODE', True))[0] == 'MISSING', ''))
    part = {'healed': True, 'deeper_than_confirm': True, 'reorg_depth': 6, 'txs': [{'class': 'tx_lost'}]}
    out.append(('G3', m.partitioned_node(part)[0] == 'PASS' and m.partitioned_node(dict(part, healed=False))[0] == 'FAIL'
                and m.partitioned_node(dict(part, deeper_than_confirm=False))[0] == 'FAIL'
                and m.partitioned_node(part, {'reveal': {'matches': False, 'class': 'in_time', 'expected': 'missed'}})[0] == 'FAIL'
                and m.partitioned_node(part, {'reveal': {'matches': True, 'class': 'missed'}})[0] == 'PASS', ''))
    out.append(('G4', m.evicted_tx({'class': 'evicted_mined_other', 'landed_rule': True})[0] == 'PASS'
                and m.evicted_tx({'class': 'not_evicted', 'landed_rule': True})[0] == 'VACUOUS'
                and m.evicted_tx({'class': 'lost', 'landed_rule': False})[0] == 'FAIL', ''))
    sd = TMP / f'state_{uuid.uuid4().hex[:6]}'
    sd.mkdir()
    (sd / 'state.json').write_text(json.dumps({'wallets': {'chal': {'address': 'A'}, 'u1': {'address': 'B'}}}))
    hdr = {10: ['A', 'X', 'B', 'X'], 11: ['A', 'A'], 12: ['X', 'Y', 'Z']}     # last entry = the final miniblock
    def rpc(net):
        def f(hp, method, params=None):
            if method == 'DERO.GetInfo':
                return {'testnet': net}
            return {'block_header': {'miners': hdr[params['height']]}}
        return f
    n = m.outside_work(pool(), rpc(True), state_dir=sd)
    out.append(('G5', n == 3 and m.outside_work(pool(), rpc(False), state_dir=sd) is None, n))
    res, _ = m.verify(root=TMP, rpc=rpc(True))
    out.append(('G6', res['non_revealer']['verdict'] == 'MISSING' and res['outside_miner']['verdict'] == 'MISSING', res['non_revealer']))
    return out


MUTANTS = [
    ("    if credited - members:\n", "    if False:\n", 'non-member credits accepted'),
    ("        return 'VACUOUS', 'no non-member miniblock in the proven blocks: the agent did not act'\n",
     "        pass\n", 'the vacuous case read as PASS'),
    ("    if au.get('outside_tags'):\n", "    if False:\n", 'outside tags ignored'),
    ("    bad = [a.get('audit_round') for a in rounds if not (a.get('drill') or {}).get('ok')]\n",
     "    bad = []\n", 'the drill verdict ignored'),
    ("    if not rec.get('deeper_than_confirm'):\n", "    if False:\n", 'the reorg depth check dropped'),
    ("        if rv.get('matches') is not True:\n", "        if False:\n", 'the reveal match ignored'),
    ("    if rec.get('class') == 'not_evicted':\n        return 'VACUOUS',", "    if rec.get('class') == 'not_evicted':\n        return 'PASS',",
     'a not_evicted run read as PASS'),
    ("        if not rpc(hp, 'DERO.GetInfo', None).get('testnet'):\n", "        if False:\n", 'the testnet check of the node dropped'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 gt_agents KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
