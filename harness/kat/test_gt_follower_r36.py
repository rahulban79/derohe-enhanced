#!/usr/bin/env python3
"""test_gt_follower_r36.py — KAT: GT-B141 the proofs-freshness gate (harness/gametheory/gt_status.py proofs_gate) and
the earn-coupled proof follower (harness/gametheory/follower.py).

  F1  gate: earn running and last_epoch_with_proofs >= current - 1 passes; current - 2, None, and a missing
      current_epoch FAIL; earn not running is not judged (ok); check(rec, proofs=True) carries the failure, check(rec)
      (the regen's call) does not
  F2  the committed mainnet status record (harness/runtime/gt_status_mainnet.json) is judged by the gate as written
      (pinned: earn running, last proofs 19,910 at epoch 19,914 -> FAIL)
  F3  earn_alive: the newest earn_tick younger than 600 s is alive; older, absent, or only other kinds are not; an
      unparsable line is skipped
  F4  decide: start / stop / keep / idle / held (a STOP marker is never restarted by the loop, but a follower without
      earn is still stopped)
  F5  follower_cmd: continuous epochs, follow mode, the safe payout rule (claim weight 0), --mainnet-confirm only on
      mainnet when confirmed
Planted defects: one per condition (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_gt_follower_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'status': ROOT / 'harness/gametheory/gt_status.py', 'follower': ROOT / 'harness/gametheory/follower.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_follower_'))


def load(key, text=None):
    f = SRC[key]
    if text is not None:
        f = SRC[key].parent / f'_kat_{key}_{uuid.uuid4().hex}.py'      # same dir: its relative imports keep working
        f.write_text(text)
    try:
        sp = importlib.util.spec_from_file_location(f'{key}_{uuid.uuid4().hex}', f)
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        return m
    finally:
        if text is not None:
            f.unlink()


def rec(running, cur, last):
    p = {'last_epoch_with_proofs': last}
    if cur is not None:
        p['current_epoch'] = cur
    return {'mining': {'earn_job_running': running}, 'contracts': {'pool': dict(p, decomposition_ok=True)}, 'wallets': []}


def tick(age, kind='earn_tick'):
    return json.dumps({'kind': kind, 'ts': time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - age))})


def kats(S, F):
    out = []
    out.append(('F1 current epoch passes', S.proofs_gate(rec(True, 100, 100))[0], ''))
    out.append(('F1 previous epoch passes', S.proofs_gate(rec(True, 100, 99))[0], ''))
    out.append(('F1 two back fails', not S.proofs_gate(rec(True, 100, 98))[0], S.proofs_gate(rec(True, 100, 98))[1]))
    out.append(('F1 never proven fails', not S.proofs_gate(rec(True, 100, None))[0], ''))
    out.append(('F1 no current_epoch fails', not S.proofs_gate(rec(True, None, 99))[0], ''))
    out.append(('F1 earn off not judged', S.proofs_gate(rec(False, 100, 10))[0], ''))
    out.append(('F1 check carries it', any('proofs gate' in b for b in S.check(rec(True, 100, 50), proofs=True)) and
                not any('proofs gate' in b for b in S.check(rec(True, 100, 50))), ''))
    live = json.loads((ROOT / 'harness/runtime/gt_status_mainnet.json').read_text())
    ok, why = S.proofs_gate(live)
    p = live['contracts']['pool']
    out.append(('F2 committed record judged', (not ok) == (bool(live['mining'].get('earn_job_running')) and
                (p.get('last_epoch_with_proofs') is None or p['last_epoch_with_proofs'] < p['current_epoch'] - 1)), why))
    now = time.time()
    out.append(('F3 fresh tick alive', F.earn_alive([tick(30)], now), ''))
    out.append(('F3 old tick dead', not F.earn_alive([tick(30), tick(900)], now) is False or not F.earn_alive([tick(900)], now), ''))
    out.append(('F3 newest wins', not F.earn_alive([tick(30), tick(900)], now), ''))
    out.append(('F3 no tick dead', not F.earn_alive([tick(5, 'earn_balances')], now), ''))
    out.append(('F3 junk skipped', F.earn_alive(['{not json', tick(10)], now), ''))
    d = F.decide
    out.append(('F4 start', d(True, False, False) == 'start', ''))
    out.append(('F4 stop', d(False, True, False) == 'stop', ''))
    out.append(('F4 keep', d(True, True, False) == 'keep', ''))
    out.append(('F4 idle', d(False, False, False) == 'idle', ''))
    out.append(('F4 held never restarts', d(True, False, True) == 'held', ''))
    out.append(('F4 held still stops orphan', d(False, True, True) == 'stop', ''))
    c = F.follower_cmd('mainnet', 'r', 'm1', 4, 3, confirm=True)
    c0 = F.follower_cmd('mainnet', 'r', 'm1', 4, 3, confirm=False)
    cs = F.follower_cmd('sim', 'r', 'm1', 4, 3, confirm=True)
    out.append(('F5 follow continuous safe', '--follow' in c and c[c.index('--epochs') + 1] == '0' and
                c[c.index('--payout-claim-weight') + 1] == '0', ''))
    out.append(('F5 confirm only when asked, mainnet only', '--mainnet-confirm' in c and '--mainnet-confirm' not in c0 and
                '--mainnet-confirm' not in cs, ''))
    return out


MUTANTS = [
    ('status', "    if last is None or int(last) < int(cur) - 1:\n", "    if last is None or int(last) < int(cur) - 2:\n", 'F1: two epochs back pass'),
    ('status', "    if last is None or int(last) < int(cur) - 1:\n", "    if last is not None and int(last) < int(cur) - 1:\n", 'F1: never proven passes'),
    ('status', "    if cur is None:\n        return False, 'proofs gate: no current_epoch in the pool status'\n",
     "    if cur is None:\n        return True, ''\n", 'F1: no current_epoch passes'),
    ('status', "    if not running:\n        return True, 'earn job not running: the gate is not judged'\n",
     "    if False:\n        return True, ''\n", 'F1: judged with earn off'),
    ('status', "    if proofs:                                          # R36 GT-B141: --proofs-gate (the follower's gate)\n",
     "    if False:\n", 'F1: --proofs-gate ignored'),
    ('follower', "    return 0 <= now - t < max_age\n", "    return 0 <= now - t\n", 'F3: any old tick alive'),
    ('follower', "        if e.get('kind') == 'earn_tick' and e.get('ts'):\n", "        if e.get('ts'):\n", 'F3: any event kind counts'),
    ('follower', "        return 'held' if not (follower and not earn) else 'stop'\n", "        return 'start'\n", 'F4: STOP restarted'),
    ('follower', "    if follower and not earn:\n        return 'stop'\n", "    if False:\n        return 'stop'\n", 'F4: orphan follower kept'),
    ('follower', "         '--payout-claim-weight', '0']\n", "         '--payout-claim-weight', '1']\n", 'F5: claim-weight rule'),
    ('follower', "    if network == 'mainnet' and confirm:\n", "    if confirm:\n", 'F5: confirm off mainnet'),
]


def main():
    res = kats(load('status'), load('follower'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        src = SRC[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            mods = {'status': load('status'), 'follower': load('follower')}
            mods[key] = load(key, src.replace(a, b))
            dead = not all(ok for _, ok, _ in kats(mods['status'], mods['follower']))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 follower / proofs-gate KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
