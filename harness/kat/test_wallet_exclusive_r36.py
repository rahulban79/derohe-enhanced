#!/usr/bin/env python3
"""KAT + planted mutations for playbooks/gtlib.py wallet_holders / start_proc (R36 GT-B112, 2026-11-29): a gt-wallet
serve must never start on a wallet file or RPC port that another live gt-wallet serve holds. The B112 cycle started
m1..m5 while the GT-B141 follower served the same files on the same ports; the cycle's calls reached the follower's
wallet (login refused) for 45 min. What must hold:

  W1  a serve with the same --file (any port) is a holder
  W2  a serve on the same --rpc-bind (another file) is a holder
  W3  other files and ports, non-serve gt-wallet commands, other programs and junk lines are not holders
  W4  a non-wallet argv (gt-dero-miner) or a non-serve wallet argv never has holders
  W5  start_proc refuses (SystemExit) a held wallet before any Popen, and records wallet_in_use

No process is started: start_proc runs with subprocess.run / Popen replaced.
"""
import importlib.util, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gtlib.py'
W = '/w/gt/mainnet'
ARGV = ['/b/gt-wallet', 'serve', '--file', f'{W}/m1.db', '--mainnet-confirm', '--daemon', 'D', '--rpc-bind', '127.0.0.1:47850']
PS = '\n'.join([
    f' 101 /b/gt-wallet serve --file {W}/m1.db --mainnet-confirm --daemon D --rpc-bind 127.0.0.1:47850',   # W1+W2
    f' 102 nice -n 15 /b/gt-wallet serve --file {W}/m1.db --rpc-bind 127.0.0.1:49999',                    # W1 (other port)
    f' 103 /b/gt-wallet serve --file {W}/m9.db --rpc-bind 127.0.0.1:47850',                                # W2 (other file)
    f' 104 /b/gt-wallet serve --file {W}/m2.db --rpc-bind 127.0.0.1:47851',                                # other
    f' 105 /b/gt-wallet balance --file {W}/m1.db',                                                         # not serve
    f' 106 /usr/bin/vim {W}/m1.db --rpc-bind 127.0.0.1:47850',                                             # other program
    'garbage line', ''])


def load(src=None):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    spec = importlib.util.spec_from_file_location(f'gtlib_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


class FakeRun:
    def __init__(self):
        self.state, self.events, self.dir = {'procs': {}}, [], Path(tempfile.mkdtemp(prefix='kat_wx_'))

    def event(self, kind, **k):
        self.events.append((kind, k))

    def save(self):
        pass


def kats(m):
    out = []
    h = m.wallet_holders(ARGV, PS)
    out.append(('W1 same --file on another port is a holder', 102 in h and 101 in h, h))
    out.append(('W2 same --rpc-bind with another file is a holder', 103 in h, h))
    out.append(('W3 other file+port, non-serve, other program, junk: not holders', not ({104, 105, 106} & set(h)) and len(h) == 3, h))
    w4 = (m.wallet_holders(['/b/gt-dero-miner', '--rpc-bind', '127.0.0.1:47850'], PS),
          m.wallet_holders(['/b/gt-wallet', 'balance', '--file', f'{W}/m1.db'], PS))
    out.append(('W4 a miner argv or a non-serve wallet argv has no holders', w4 == ([], []), w4))

    class R:
        stdout = PS
    popened, run, real_run, real_popen = [], FakeRun(), m.subprocess.run, m.subprocess.Popen
    try:
        m.subprocess.run = lambda *a, **k: R()
        def fake_popen(*a, **k):
            popened.append(a)
            raise AssertionError('Popen reached')
        m.subprocess.Popen = fake_popen
        try:
            m.start_proc(run, 'cycle-wallet-m1', ARGV)
            refused = False
        except SystemExit:
            refused = True
        except AssertionError:
            refused = False
    finally:
        m.subprocess.run, m.subprocess.Popen = real_run, real_popen
    ok5 = refused and not popened and any(k == 'wallet_in_use' for k, _ in run.events)
    out.append(('W5 start_proc refuses a held wallet before Popen and records wallet_in_use', ok5, (refused, len(popened), run.events)))
    return out


MUTANTS = [
    ("    want = {('--file', _argval(argv, '--file')), ('--rpc-bind', _argval(argv, '--rpc-bind'))}",
     "    want = {('--rpc-bind', _argval(argv, '--rpc-bind'))}", 'W1: the same wallet file on another port is missed'),
    ("    want = {('--file', _argval(argv, '--file')), ('--rpc-bind', _argval(argv, '--rpc-bind'))}",
     "    want = {('--file', _argval(argv, '--file'))}", 'W2: the same port with another file is missed'),
    ("        if i is None or 'serve' not in cmd[i:]:", "        if i is None:", 'W3: a non-serve wallet command counts as a holder'),
    ("    if Path(argv[0]).name != 'gt-wallet' or 'serve' not in argv:", "    if False:", 'W4: any argv is checked'),
    ("    if held:\n        run.event('wallet_in_use'", "    if False:\n        run.event('wallet_in_use'", 'W5: start_proc ignores the holders'),
]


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
    print(f'wallet exclusivity KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
