#!/usr/bin/env python3
"""test_gt_sponsor_stop_r34f.py — KAT: gt_sponsor run stops the wallets it started, on every exit path (R34f,
2026-11-22, GT-B69 mainnet sponsor run r34f-sponsor-mainnet: rc 0 at 07:30 with cycle-wallet-m1/m2 still serving, no
proc_stopped event; the main session stopped them with gtlib.stop_proc at 07:31).

  S1 a refusal after serve() (the prize's mat is not the attest SCID): stop_proc for every wallet, rc 3
  S2 an exception after serve() (a call raises): stop_proc for every wallet, the exception still propagates
  S3 no serve() (refused before it): no stop_proc
Planted defect: the finally block that stops the wallets is gone.
  python3 -I harness/kat/test_gt_sponsor_stop_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import argparse, importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SP = ROOT / 'playbooks/gt_sponsor.py'


def load(src=None):
    sys.path.insert(0, str(SP.parent))
    spec = importlib.util.spec_from_file_location('sp_stop_kat', SP)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SP)
    exec(compile(src if src is not None else SP.read_text(), str(SP), 'exec'), m.__dict__)
    return m


def scenario(m, mode):
    import gtlib, gt_cycle
    stopped, served = [], []

    class FakeRun:
        id, state = 'k', {'scids': {k: 'ab' * 32 for k in ('beacon', 'pool', 'prize', 'attest')}, 'procs': {}}

        def save(self):
            pass

        def user_action_gate(self, *a):
            return mode != 'pre'

        def event(self, *a, **k):
            pass

    class FakeCycle:
        def __init__(self, ns):
            self.run, self.names = FakeRun(), ['m1', 'm2']

        def serve(self):
            served.append(1)

        def vars(self, key):
            if mode == 'raise':
                raise RuntimeError('daemon down')
            return {'mat': 'not-the-attest'}, 0
    saved = (gt_cycle.Cycle, gtlib.stop_proc, m.load_plan, m.budget_problems, m.preflight_check, m.plan_sha, m.checks, m.mat_ok, gtlib.preflight_equivalent)
    gt_cycle.Cycle = FakeCycle
    gtlib.preflight_equivalent = lambda *x, **k: {'checked': True, 'match': 'stub'}   # R36 GT-B136: the gate has its own KAT
    gtlib.stop_proc = lambda run, name, wait_s=15: stopped.append(name) or True
    m.load_plan = lambda p: ({}, 'text', {})
    m.budget_problems = lambda plan: []
    m.preflight_check = lambda pf: None
    m.plan_sha = lambda t: 'sha'
    m.checks = lambda plan, r8: ({'ok': True}, 0, 0, 0)
    m.mat_ok = lambda pv, a: False
    pf = ROOT / 'harness/runtime/gt_sponsor_preflight_sim.json'
    a = argparse.Namespace(budget=None, preflight=str(pf), network='mainnet', run_id='k', wallets='m1,m2', mainnet_confirm=True)
    m.json = types.SimpleNamespace(loads=lambda t: {'plan_sha': 'sha'}, dumps=__import__('json').dumps)
    try:
        try:
            rc = m.cmd_run(a)
            err = None
        except RuntimeError as e:
            rc, err = None, str(e)
    finally:
        gt_cycle.Cycle, gtlib.stop_proc, m.load_plan, m.budget_problems, m.preflight_check, m.plan_sha, m.checks, m.mat_ok, gtlib.preflight_equivalent = saved
    return rc, err, served, stopped


def kats(m):
    out = []
    rc, err, served, stopped = scenario(m, 'refuse')
    out.append(('S1', rc == 3 and served and sorted(stopped) == ['cycle-wallet-m1', 'cycle-wallet-m2'], (rc, stopped)))
    rc, err, served, stopped = scenario(m, 'raise')
    out.append(('S2', err == 'daemon down' and sorted(stopped) == ['cycle-wallet-m1', 'cycle-wallet-m2'], (err, stopped)))
    rc, err, served, stopped = scenario(m, 'pre')
    out.append(('S3', rc == 5 and not served and not stopped, (rc, stopped)))
    return out


MUTANTS = [("            gtlib.stop_proc(run, f'cycle-wallet-{n}')\n", "            pass\n", 'the wallets are not stopped')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    src = SP.read_text()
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
    print(f'r34f sponsor wallet-stop KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
