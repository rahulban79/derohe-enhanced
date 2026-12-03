#!/usr/bin/env python3
"""test_gt_registration_lag_r36.py — KAT: the playbook registration-lag rule (R36 child rft GT-B160).

A new miner wallet is valid on a node once that node's top is registration topo + 25 (IsAddressHashValid(false, ..)
reads the state at top - 25; TestR35RegistrationLagPin measured it). gtlib.miner_wallet_ready makes playbooks wait
>= 26 topoheights (one more for a peer whose top lags ours). Offline, pure.

  R1 REGISTRATION_LAG_TOPO == 25 and REGISTRATION_WAIT_TOPO == 26
  R2 miner_wallet_ready: +25 False, +26 True, +27 True, +0 False, a top below the registration False; ints from strings
  R3 the rule agrees with the Go pin's constant: blockchain/r35_storage_pins_test.go still asserts reg_topo+25
Planted defects: 25 accepted (>= REGISTRATION_LAG_TOPO); the margin dropped (WAIT = LAG); > instead of >=.
  python3 -I harness/kat/test_gt_registration_lag_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gtlib.py'
for _d in ('playbooks', 'harness/kit'):
    if str(ROOT / _d) not in sys.path:
        sys.path.insert(0, str(ROOT / _d))

MUTANTS = [
    ('return int(top_topo) - int(registration_topo) >= REGISTRATION_WAIT_TOPO',
     'return int(top_topo) - int(registration_topo) >= REGISTRATION_LAG_TOPO', '25 topoheights accepted'),
    ('REGISTRATION_WAIT_TOPO = REGISTRATION_LAG_TOPO + 1', 'REGISTRATION_WAIT_TOPO = REGISTRATION_LAG_TOPO',
     'the one-block peer margin dropped'),
    ('return int(top_topo) - int(registration_topo) >= REGISTRATION_WAIT_TOPO',
     'return int(top_topo) - int(registration_topo) > REGISTRATION_WAIT_TOPO', '26 refused (> instead of >=)'),
]


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kgtl_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(g):
    r = []
    r.append(('R1', g.REGISTRATION_LAG_TOPO == 25 and g.REGISTRATION_WAIT_TOPO == 26,
              (g.REGISTRATION_LAG_TOPO, g.REGISTRATION_WAIT_TOPO)))
    reg = 7_900_000
    cases = {reg + 25: False, reg + 26: True, reg + 27: True, reg: False, reg - 3: False}
    got = {k: g.miner_wallet_ready(reg, k) for k in cases}
    r.append(('R2', got == cases and g.miner_wallet_ready(str(reg), str(reg + 26)) is True, got))
    pin = (ROOT / 'blockchain/r35_storage_pins_test.go').read_text()
    r.append(('R3', 'if first_valid != reg_topo+25 {' in pin, 'TestR35RegistrationLagPin asserts +25'))
    return r


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 registration-lag KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
