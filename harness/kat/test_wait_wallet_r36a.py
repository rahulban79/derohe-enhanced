#!/usr/bin/env python3
"""test_wait_wallet_r36a.py — R36 GT-B161: gt_cycle.Cycle.serve waits for each served wallet through wait_wallet, which
fails at once when the wallet process has exited and raises when no answer comes (measured 2026-11-27 11:47: the O9 sim
pre-flight started 3 cycle wallets with no sim chain running; each died on 'connection refused' and serve() polled each
for the full 240 s, then fell through to a bare KeyError).

  W1 an answer on the 3rd try with a live process: returned, 2 sleeps
  W2 a dead process that never answers: RuntimeError naming 'exited' after at most grace + 1 asks
  W3 a live process that never answers: RuntimeError 'did not answer' after exactly `tries` asks
  W4 Cycle.serve calls wait_wallet with the process's pid_alive check (the wiring)
Planted defects: the liveness check dropped; the final raise dropped; serve() back to a bare loop.
  python3 -I harness/kat/test_wait_wallet_r36a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_cycle.py'
sys.path.insert(0, str(ROOT / 'playbooks'))


def load(text):
    spec = importlib.util.spec_from_file_location(f'gc{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(text, str(SRC), 'exec'), m.__dict__)
    return m


class Ask:
    def __init__(self, answer_on=None):
        self.n, self.answer_on = 0, answer_on

    def __call__(self):
        self.n += 1
        if self.answer_on is not None and self.n >= self.answer_on:
            return 'addr-x'
        raise RuntimeError('connection refused')


def kats(m, src):
    out = []
    sl = []
    a = Ask(3)
    try:
        r = m.wait_wallet('m1', a, lambda: True, tries=10, sleep=sl.append)
    except Exception as e:      # noqa: BLE001
        r = repr(e)
    out.append(('W1', r == 'addr-x' and a.n == 3 and len(sl) == 2, (r, a.n, len(sl))))
    a = Ask()
    try:
        m.wait_wallet('m1', a, lambda: False, tries=240, sleep=lambda s: None, grace=3)
        r = 'returned'
    except RuntimeError as e:
        r = str(e)
    except Exception as e:      # noqa: BLE001
        r = repr(e)
    out.append(('W2', 'exited' in r and a.n <= 4, (r[:60], a.n)))
    a = Ask()
    try:
        m.wait_wallet('m1', a, lambda: True, tries=5, sleep=lambda s: None)
        r = 'returned'
    except RuntimeError as e:
        r = str(e)
    except Exception as e:      # noqa: BLE001
        r = repr(e)
    out.append(('W3', 'did not answer' in r and a.n == 5, (r[:60], a.n)))
    blk = src[src.find('    def serve(self):'):][:1400]
    out.append(('W4', "self.addr[n] = wait_wallet(n, lambda n=n: self.wallet(n, 'GetAddress')['address']," in blk
                and 'gtlib.pid_alive(p[\'pid\'], p[\'exe\'])' in blk and 'for _ in range(240):' not in blk, blk[:40]))
    return out


MUTANTS = [
    ("            if i >= grace and not alive():\n", "            if False:\n", 'the liveness check dropped'),
    ("    raise RuntimeError(f'cycle-wallet-{n} did not answer GetAddress within {tries} s')\n", "    return None\n",
     'the final raise dropped'),
    ("            self.addr[n] = wait_wallet(n, lambda n=n: self.wallet(n, 'GetAddress')['address'],\n"
     "                                       lambda: bool(p) and gtlib.pid_alive(p['pid'], p['exe']))\n",
     "            for _ in range(240):\n                time.sleep(0)\n", "serve() back to a bare loop"),
]


def main():
    src = SRC.read_text()
    res = kats(load(src), src)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        ms = src.replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in kats(load(ms), ms))
        except Exception:      # noqa: BLE001
            dead = True
        caught += dead
        print(f"  {'caught  ' if dead else 'MISSED  '} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f"r36a wait-wallet KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}")
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
