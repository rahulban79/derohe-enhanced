#!/usr/bin/env python3
"""test_gt_testnet_scenarios_r36.py — KAT: the R36 testnet scenarios evict_mine_other and reveal_reorg classify what they
measure right (child rft GT-B139 / R35-GT14: eviction-and-mine via another node, the B12 shape of mainnet epoch 19,844;
a reveal deadline straddling a reorg). Offline: nodes and wallets are fakes; nothing is started.
  E1 evict_class: held before the restart, gone after it, mined in the main chain on every node -> evicted_mined_other;
     still pooled after the restart -> not_evicted; never mined -> lost; mined on some nodes only -> partial; NOT held
     before (it never reached the leaf's pool) -> not_evicted, never evicted_mined_other
  E2 reveal_expected: a margin above reorg depth + 1 -> in_time, at or below it -> missed; unknown depth -> None
  E3 reveal_class: landed below the deadline -> in_time; at the deadline, past it or never -> missed
  E4 reveal_post on a partition record: deadline = sent_h + margin, the class from the first tx's landed_h, the
     expectation from the record's reorg depth, matches; a light side that was kept is light_dropped False
  E5 evict_mine_other refuses without --tx-wallet and with a mainnet (dero1) wallet BEFORE any gt-testnet call
  E6 reveal_reorg refuses without --tx-wallet before anything runs
Planted defects (MUTANTS): eviction read without the restart state; a never-mined tx called partial; the margin rule
without the +1 block; a tx landing exactly at the deadline called in time; the deadline from the heal instead of the
send; the evict wallet refusal skipped.
  python3 -I harness/kat/test_gt_testnet_scenarios_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_testnet_scenarios.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_gt_tn36_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def load(src=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kgt36_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def nodes_dir():
    d = TMP / f'tn_{uuid.uuid4().hex[:6]}'
    d.mkdir()
    recs = [{'name': f'node{i}', 'rpc': f'127.0.0.1:{47502 + 10 * i}', 'peers': ['x'] if i == 0 else []} for i in range(3)]
    (d / 'nodes.json').write_text(json.dumps(recs))
    return str(d)


def kats(m):
    out = []
    main = {'in_main': True, 'block_height': 9}
    gone = {'in_pool': False, 'block_height': 0}
    out.append(('E1', m.evict_class(True, gone, {'n0': main, 'n1': main, 'n2': main}) == 'evicted_mined_other'
                and m.evict_class(True, {'in_pool': True, 'block_height': 0}, {'n0': main, 'n2': main}) == 'not_evicted'
                and m.evict_class(True, gone, {'n0': {'in_main': False}, 'n2': {'in_main': False}}) == 'lost'
                and m.evict_class(True, gone, {'n0': main, 'n2': {'in_main': False}}) == 'partial'
                and m.evict_class(False, gone, {'n0': main, 'n2': main}) == 'not_evicted', ''))
    out.append(('E2', m.reveal_expected(100, 108, 6) == 'in_time' and m.reveal_expected(100, 107, 6) == 'missed'
                and m.reveal_expected(100, 103, 6) == 'missed' and m.reveal_expected(100, 103, None) is None, ''))
    out.append(('E3', m.reveal_class(102, 103) == 'in_time' and m.reveal_class(103, 103) == 'missed'
                and m.reveal_class(110, 103) == 'missed' and m.reveal_class(None, 103) == 'missed', ''))
    rec = {'tx_sent_h': 500, 'reorg_depth': 6, 'loser': 'node2', 'txs': [{'landed_h': 509}]}
    m.reveal_post(3)(rec)
    r = rec['reveal']
    rec2 = {'tx_sent_h': 500, 'reorg_depth': 2, 'loser': 'node1', 'txs': [{'landed_h': 501}]}
    m.reveal_post(5)(rec2)
    r2 = rec2['reveal']
    out.append(('E4', r['deadline'] == 503 and r['class'] == 'missed' and r['expected'] == 'missed' and r['matches'] is True
                and r['light_dropped'] is True and r2['class'] == 'in_time' and r2['expected'] == 'in_time'
                and r2['light_dropped'] is False, (r, r2)))
    calls = []
    m.tb = lambda cmd, timeout=180: calls.append(cmd) or (0, '')
    m.gtlib.require_network = lambda hp, want, rpc=None: {'testnet': True}
    m.gtlib.rpc_call = lambda hp, method, params=None, **k: {'address': 'dero1qy' + 'x' * 50}
    with contextlib.redirect_stdout(io.StringIO()):
        rc1 = m.main(['evict_mine_other', '--dir', nodes_dir(), '--gt-testnet', '/bin/false'])
        rc2 = m.main(['evict_mine_other', '--dir', nodes_dir(), '--gt-testnet', '/bin/false', '--tx-wallet', '127.0.0.1:1'])
    out.append(('E5', rc1 == 2 and rc2 == 2 and not calls, (rc1, rc2, calls[:2])))
    with contextlib.redirect_stdout(io.StringIO()):
        rc3 = m.main(['reveal_reorg', '--dir', nodes_dir(), '--gt-testnet', '/bin/false'])
    out.append(('E6', rc3 == 2 and not calls, rc3))
    return out


MUTANTS = [
    ("    gone = not after_restart.get('in_pool') and not int(after_restart.get('block_height') or 0)\n",
     "    gone = True\n", 'eviction read without the restart state'),
    ("    if not any(mined):\n        return 'lost'\n", "", 'a never-mined tx is not lost'),
    ("    return 'in_time' if int(deadline) - int(sent_h) > int(reorg_depth) + 1 else 'missed'",
     "    return 'in_time' if int(deadline) - int(sent_h) > int(reorg_depth) else 'missed'", 'the margin rule without the +1 block'),
    ("    return 'in_time' if landed_h is not None and int(landed_h) < int(deadline) else 'missed'",
     "    return 'in_time' if landed_h is not None and int(landed_h) <= int(deadline) else 'missed'", 'landing at the deadline is in time'),
    ("        dl = int(sh) + int(margin) if sh is not None else None\n",
     "        dl = int(rec.get('reorg_depth') or 0) + int(margin) if sh is not None else None\n", 'the deadline is not taken from the send'),
    ("    bad = tx_wallet_refusal(src, a.tx_to or src)\n    if bad:\n", "    bad = tx_wallet_refusal(src, a.tx_to or src)\n    if False:\n",
     'the evict wallet refusal is skipped'),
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
            print(f'  INVALID  {why}: {type(e).__name__}: {str(e)[:80]}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 testnet-scenario KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
