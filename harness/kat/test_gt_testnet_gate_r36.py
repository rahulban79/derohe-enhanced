#!/usr/bin/env python3
"""test_gt_testnet_gate_r36.py — KAT: G-TESTNET (harness/gametheory/gt_gate.py gtestnet / testnet_ready; child rft GT-B134,
R35-GT9): a two-node feature used on mainnet needs a passing ISOLATED-testnet record of the same family, younger than
TESTNET_MAX_AGE_DAYS. Offline: the records are injected; the live gate reads harness/runtime + the record outbox.
  T1 a two-node mainnet pool record + a fresh passing testnet pool record -> PASS
  T2 the testnet record missing -> FAIL
  T3 the only testnet record is 8 days old -> FAIL; 6.9 days -> PASS
  T4 the testnet record's chain audit FAILED, or it proved nothing -> FAIL
  T5 the testnet record's second-node audit did not match (or is absent) -> FAIL
  T6 a testnet record whose network field is not testnet (a mainnet or sim record renamed) -> FAIL
  T7 no two-node mainnet record in the use window (none, a one-node record, or one 20 days old) -> PASS (idle)
  T8 the newest passing record counts: an old passing + a newer failing record -> the old one decides the age
  T9 the live tree: gtestnet() runs on the real records and returns (bool, text)
Planted defects (MUTANTS): the age limit off; a failed chain audit accepted; the second-node match ignored; the network
field ignored; a family with mainnet use treated as idle; a record without a claim accepted.
  python3 -I harness/kat/test_gt_testnet_gate_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import datetime, importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_gate.py'
NOW = datetime.datetime(2026, 11, 28, 12, 0, tzinfo=datetime.timezone.utc)


def load(src=None):
    sys.path.insert(0, str(SRC.parent))
    spec = importlib.util.spec_from_file_location(f'kgt_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def name(kind, net, days_ago):
    t = (NOW - datetime.timedelta(days=days_ago)).astimezone(datetime.timezone.utc)     # record names are UTC
    return f"gt_{kind}_{net}_{t.strftime('%Y%m%dT%H%M%S')}.json"


def tnet(**over):
    r = {'network': 'testnet', 'audit': {'ok': True, 'verdict': 'PASS', 'proven': 12}, 'claims': {'chal': 100},
         'audit_2node': {'verdict': 'PASS', 'match': True}, 'prove_error': None}
    for k, v in over.items():
        if isinstance(v, dict) and v and isinstance(r.get(k), dict):
            r[k] = dict(r[k], **v)
        else:
            r[k] = v
    return r


MAIN2 = {'network': 'mainnet', 'audit_2node': {'verdict': 'PASS', 'match': True}, 'audit': {'ok': True}}
MAIN1 = {'network': 'mainnet', 'audit_2node': None, 'audit': {'ok': True}}


def gate(m, main, test):
    return m.gtestnet(now=NOW, records={'gt_pool': {'mainnet': main, 'testnet': test}})[0]


def kats(m):
    out = []
    mu = [(name('pool', 'mainnet', 1), MAIN2)]
    out.append(('T1', gate(m, mu, [(name('pool', 'testnet', 0.5), tnet())]) is True, ''))
    out.append(('T2', gate(m, mu, []) is False, ''))
    out.append(('T3', gate(m, mu, [(name('pool', 'testnet', 8), tnet())]) is False
                and gate(m, mu, [(name('pool', 'testnet', 6.9), tnet())]) is True, ''))
    out.append(('T4', gate(m, mu, [(name('pool', 'testnet', 1), tnet(audit={'ok': False, 'verdict': 'FAIL'}))]) is False
                and gate(m, mu, [(name('pool', 'testnet', 1), tnet(audit={'proven': 0}))]) is False, ''))
    out.append(('T5', gate(m, mu, [(name('pool', 'testnet', 1), tnet(audit_2node={'match': False}))]) is False
                and gate(m, mu, [(name('pool', 'testnet', 1), tnet(audit_2node=None))]) is False, ''))
    out.append(('T6', gate(m, mu, [(name('pool', 'testnet', 1), tnet(network='mainnet'))]) is False
                and gate(m, mu, [(name('pool', 'testnet', 1), tnet(network='sim'))]) is False, ''))
    out.append(('T7', gate(m, [], []) is True and gate(m, [(name('pool', 'mainnet', 1), MAIN1)], []) is True
                and gate(m, [(name('pool', 'mainnet', 20), MAIN2)], []) is True, ''))
    out.append(('T8', gate(m, mu, [(name('pool', 'testnet', 8), tnet()), (name('pool', 'testnet', 1), tnet(claims={}))]) is False
                and gate(m, mu, [(name('pool', 'testnet', 2), tnet()), (name('pool', 'testnet', 1), tnet(claims={}))]) is True, ''))
    # T10 a file-name time is UTC: a record named 2 h ago in UTC is 2 h old (read as local time it was 8 h in the future)
    utc_name = f"gt_pool_testnet_{(NOW - datetime.timedelta(hours=2)).strftime('%Y%m%dT%H%M%S')}.json"
    out.append(('T10', abs((NOW - m._rec_time(utc_name, {})).total_seconds() - 7200) < 1, str(m._rec_time(utc_name, {}))))
    live = m.gtestnet()
    out.append(('T9', isinstance(live, tuple) and isinstance(live[0], bool) and 'gt_pool' in live[1], live[1][:160]))
    return out


MUTANTS = [
    ("    if age > TESTNET_MAX_AGE_DAYS:\n", "    if False:\n", 'the age limit is off'),
    ("    if not (au.get('ok') is True and au.get('verdict') == 'PASS'):\n", "    if False:\n", 'a failed chain audit is accepted'),
    ("    if not (a2.get('verdict') == 'PASS' and a2.get('match') is True):\n", "    if False:\n", 'the second-node match is ignored'),
    ("    if rec.get('network') != 'testnet':\n", "    if False:\n", 'the network field is ignored'),
    ("        if not used:\n            parts.append", "        if True:\n            parts.append", 'a family in mainnet use is idle'),
    (".replace(tzinfo=datetime.timezone.utc)\n", ".astimezone()\n", 'a file-name time read as local time'),
    ("    if not rec.get('claims'):\n", "    if False:\n", 'a record without a claim is accepted'),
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
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 G-TESTNET KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
