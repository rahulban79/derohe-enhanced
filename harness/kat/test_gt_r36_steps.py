#!/usr/bin/env python3
"""KAT + planted mutations for playbooks/gt_r36_steps.py (R36 lane L8, child D-GT-95, parent D-58): the runner of the
five approved mainnet steps. It sends nothing itself; it strings the playbooks' own commands together. What must hold:

  S1  ORDER names every step exactly once; GT-B86:lock first and GT-B86:close right after it; on GT-B141 the keeper and
      the v4 retirement run before the v5 install (gt_pool_close reads the newest mainnet pool record); the
      long-running GT-B141:follow (it holds m1..m5 while earn runs) is LAST
  S2  every --dry-run command is read-only: it never carries --mainnet-confirm, and each playbook call carries its own
      read-only flag (--dry-run / --lock-plan) or is an offline tool (lock_sizing, follower plan)
  S3  every 'run' command of a playbook carries --mainnet-confirm when confirmed; the offline lock_sizing never does;
      unconfirmed 'run' commands carry it nowhere
  S5  (R36 D-GT-98) GT-B83's dry and run commands verify on node 2 and node 3 (--verifier-daemon 20102,50102)
  S4  the command line takes exactly one of --dry-run / --mainnet-confirm (both, neither or another flag: exit 2)
  S6  (R36 GT-B86:close refusal) a stale gt-wallet or gt-dero-miner stops BOTH modes with exit 3 before any playbook runs, so the
      dry-run predicts the confirmed run's refusal; a fresh one lets the commands run

No network, no wallet, no subprocess of a playbook: main() is only called with refused argument sets.
"""
import contextlib, importlib.util, io, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_r36_steps.py'
READ_ONLY = ('--dry-run', '--lock-plan')
OFFLINE = ('harness/gametheory/lock_sizing.py', 'harness/gametheory/follower.py')


def load(src=None):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    spec = importlib.util.spec_from_file_location(f'r36steps_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def tool(c):
    return next((x for x in c if x.endswith('.py')), '')


def kats(m):
    out = []
    o = m.ORDER
    s1 = (sorted(o) == sorted(m.STEPS) and len(set(o)) == len(o) and o[0] == 'GT-B86:lock' and o[1] == 'GT-B86:close'
          and o.index('GT-B141:keeper') < o.index('GT-B141:v5') and o.index('GT-B141:retire-v4') < o.index('GT-B141:v5') and o[-1] == 'GT-B141:follow')
    out.append(('S1 order: every step once, B86 lock then close, keeper / retire before the v5 install', s1, o))
    bad2 = []
    for k in o:
        for c in m.commands(k, True, False):
            if '--mainnet-confirm' in c or not (any(f in c for f in READ_ONLY) or tool(c) in OFFLINE):
                bad2.append((k, tool(c)))
    out.append(('S2 every dry-run command is read-only', not bad2, bad2))
    bad3 = []
    for k in o:
        for c in m.commands(k, False, True):
            want = tool(c) != 'harness/gametheory/lock_sizing.py'
            if ('--mainnet-confirm' in c) != want:
                bad3.append((k, tool(c), 'confirmed'))
        for c in m.commands(k, False, False):
            if '--mainnet-confirm' in c:
                bad3.append((k, tool(c), 'unconfirmed'))
    out.append(('S3 confirmed run commands carry --mainnet-confirm (offline tools never)', not bad3, bad3))
    rcs = []
    for argv in (['B361', '--dry-run', '--mainnet-confirm'], ['B361'], ['B361', '--force'], ['nope', '--dry-run']):
        with contextlib.redirect_stdout(io.StringIO()):
            rcs.append(m.main(argv))
    out.append(('S4 exactly one of --dry-run / --mainnet-confirm, a known step', rcs == [2, 2, 2, 2], rcs))
    # S5 (R36 D-GT-98): GT-B83's audit verifies on node 2 AND node 3 (the stock build; read-only, same answers measured)
    vd = [c[c.index('--verifier-daemon') + 1] for dry in (True, False) for c in m.commands('GT-B83', dry, True) if '--verifier-daemon' in c]
    out.append(('S5 GT-B83 verifier daemons: node 2 and node 3, dry and run', len(vd) == 2 and all(set(v.split(',')) == {'127.0.0.1:20102', '127.0.0.1:50102'} for v in vd), vd))
    # S6: stale gt-wallet -> rc 3 and no subprocess in both modes; fresh -> the commands run
    calls, rc6 = [], []
    class P:
        returncode = 0
    real_stale, real_run = m.gtlib.stale_bins, m.subprocess.run
    try:
        m.subprocess.run = lambda c, **k: (calls.append(c), P())[1]
        for stale in ([('gt-wallet', 'config/version.go')], []):
            m.gtlib.stale_bins = lambda names=None, _s=stale: list(_s)
            for fl in ('--dry-run', '--mainnet-confirm'):
                n0 = len(calls)
                with contextlib.redirect_stdout(io.StringIO()):
                    rc6.append((bool(stale), fl, m.main(['GT-B83', fl]), len(calls) > n0))
    finally:
        m.gtlib.stale_bins, m.subprocess.run = real_stale, real_run
    want6 = [(True, '--dry-run', 3, False), (True, '--mainnet-confirm', 3, False),
             (False, '--dry-run', 0, True), (False, '--mainnet-confirm', 0, True)]
    out.append(('S6 a stale gt-wallet stops dry and run (exit 3, nothing run); fresh runs', rc6 == want6, rc6))
    out.append(('S6b the check covers every mainnet binary (gt-wallet, gt-dero-miner)', set(m.MAINNET_BINS) == {'gt-wallet', 'gt-dero-miner'}, m.MAINNET_BINS))
    return out


MUTANTS = [
    ("    return [list(c) + (['--mainnet-confirm'] if confirm and not any(x.endswith(CONFIRM_FREE) for x in c) else []) for c in s['run']]",
     "    return [list(c) + (['--mainnet-confirm'] if confirm else []) for c in s['run']]", 'S3: the offline tool gets --mainnet-confirm'),
    ("        return [list(c) for c in s['dry']]", "        return [list(c) + ['--mainnet-confirm'] for c in s['dry']]", 'S2: dry-run commands confirmed'),
    ("    if step not in STEPS or not flags <= {'--dry-run', '--mainnet-confirm'} or len(flags) != 1:",
     "    if step not in STEPS or not flags <= {'--dry-run', '--mainnet-confirm'}:", 'S4: both or neither flag accepted'),
    ("ORDER = ['GT-B86:lock', 'GT-B86:close', 'GT-B83', 'GT-B141:keeper', 'GT-B141:retire-v4', 'GT-B141:v5',\n",
     "ORDER = ['GT-B86:lock', 'GT-B86:close', 'GT-B83', 'GT-B141:v5', 'GT-B141:retire-v4', 'GT-B141:keeper',\n", 'S1: the v5 install before the keeper'),
    ("         'GT-B112', 'B361', 'GT-B141:follow']", "         'GT-B141:follow', 'GT-B112', 'B361']", 'S1: the follower starts before GT-B112 (the shared-wallet run)'),
    ("    if dry:\n        return", "    if False:\n        return", 'S2: --dry-run runs the run commands'),
    ("'--verifier-daemon', '127.0.0.1:20102,127.0.0.1:50102']],\n        'cost'", "'--verifier-daemon', '127.0.0.1:20102']],\n        'cost'", 'S5: node 3 dropped from the GT-B83 run verifiers'),
    ("    if st:\n        print(f'{step}: stale", "    if st and '--mainnet-confirm' in flags:\n        print(f'{step}: stale", 'S6: the dry-run skips the stale check'),
    ("        return 3\n", "        pass\n", 'S6: a stale binary does not stop the step'),
    ("MAINNET_BINS = ['gt-wallet', 'gt-dero-miner']", "MAINNET_BINS = ['gt-wallet']", 'S6b: the miner binary left unchecked (the GT-B141:v5 refusal)'),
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
    print(f'r36 mainnet step runner KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
