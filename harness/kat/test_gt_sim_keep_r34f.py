#!/usr/bin/env python3
"""test_gt_sim_keep_r34f.py — KAT: a kept sim chain keeps mining, and a cycle on a chain that does not grow fails fast
(R34f, 2026-11-21, GT-B16 v3.4 sim drill r34f-drill34: `gt_playbook.py all --keep` stopped the miners before its
report and never restarted them, although --keep's help says it leaves "the chain, wallets and miners running"; the
--noautomine sim then made no block and gt_cycle.wait_tx waited its full 1,800 s for a tx that could never be final).

  K1 gt_playbook main `all --keep` on the sim: the miners are started again after the report, and nothing is stopped
  K2 gt_playbook main `all` without --keep: the miners stay stopped and stop_all runs (unchanged)
  K3 gt_cycle.Cycle.wait_tx on a sim chain whose topoheight never moves raises within STILL_S (+ one poll), naming the
     missing miner, long before the 1,800 s timeout
  K4 the same on a growing sim chain returns the tx once it is final (no false stall)
  K5 on mainnet the stall rule never fires (a quiet mainnet minute is not a missing miner): the plain timeout
  K6 drill_rounds_error: --wrong-audit N with fewer than N + 1 planned audit rounds is refused (try 2 played no round
     and exited 0); N within the plan, or no drill, passes
Planted defects: --keep does not restart the miners; the stall check is gone; the stall check also fires on mainnet;
a drill with too few rounds passes.
  python3 -I harness/kat/test_gt_sim_keep_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PB = ROOT / 'playbooks/gt_playbook.py'
CY = ROOT / 'playbooks/gt_cycle.py'


def load(path, name, src=None):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def time(self):
        return self.t

    def sleep(self, s):
        self.t += s


def playbook_calls(m, argv):
    calls = []

    class Fake:
        def __init__(self, a):
            self.run = types.SimpleNamespace(event=lambda *x, **k: None)

        def __getattr__(self, name):
            return lambda *x, **k: calls.append((name,) + x) or {}
    m.Playbook = Fake
    m.time = FakeClock()
    m.main(argv)
    return calls


def kats(pb, cy):
    out = []
    c1 = playbook_calls(pb, ['all', '--network', 'sim', '--run-id', 'k', '--keep', '--mine-seconds', '0'])
    i_rep = [i for i, c in enumerate(c1) if c[0] == 'report']
    k1 = (bool(i_rep) and ('miners', 'start') in c1[i_rep[0]:] and 'stop_all' not in [c[0] for c in c1])
    out.append(('K1', k1, [c[0] + (':' + c[1] if len(c) > 1 else '') for c in c1]))
    c2 = playbook_calls(pb, ['all', '--network', 'sim', '--run-id', 'k', '--mine-seconds', '0'])
    i_rep = [i for i, c in enumerate(c2) if c[0] == 'report']
    k2 = bool(i_rep) and ('miners', 'start') not in c2[i_rep[0]:] and 'stop_all' in [c[0] for c in c2]
    out.append(('K2', k2, [c[0] for c in c2]))

    def cycle(network, topo_fn, tx_fn):
        c = object.__new__(cy.Cycle)
        c.a = types.SimpleNamespace(network=network)
        c.topoheight = topo_fn
        c.daemon = lambda meth, p=None: {'txs': [tx_fn()]}
        return c
    clk = FakeClock()
    cy.time = clk
    c = cycle('sim', lambda: 50, lambda: {'in_pool': True})
    t0 = clk.t
    try:
        c.wait_tx('ab' * 32)
        k3, msg = False, 'returned'
    except RuntimeError as e:
        msg = str(e)
        k3 = 'has not grown' in msg and clk.t - t0 <= cy.STILL_S + 4
    out.append(('K3', k3, (msg, clk.t - t0)))
    clk = FakeClock()
    cy.time = clk
    h = {'v': 100}

    def topo():
        h['v'] += 1
        return h['v']
    c = cycle('sim', topo, lambda: {'valid_block': True, 'block_height': 101} if h['v'] > 101 + cy.CONFIRM_DEPTH else {'in_pool': True})
    try:
        tx = c.wait_tx('cd' * 32)
        k4 = tx.get('valid_block') is True
    except RuntimeError as e:
        k4, tx = False, str(e)
    out.append(('K4', k4, tx))
    clk = FakeClock()
    cy.time = clk
    c = cycle('mainnet', lambda: 50, lambda: {'in_pool': True})
    try:
        c.wait_tx('ef' * 32, timeout=300)
        k5 = False
    except RuntimeError as e:
        k5 = 'has not grown' not in str(e) and 'not final' in str(e)    # mainnet: the plain timeout, never the stall rule
    out.append(('K5', k5, None))
    f = cy.drill_rounds_error
    k6 = (f(1, {}) is not None and f(1, {'audits': 1}) is not None and f(1, {'audits': 2}) is None
          and f(-1, {}) is None and f(0, {'audits': 1}) is None)
    out.append(('K6', k6, f(1, {})))
    return out


MUTANTS = [
    ('pb', "            pb.miners('start')             # R34f: --keep leaves the miners running (its help); the report needed them stopped\n",
     "            pass\n", '--keep does not restart the miners'),
    ('cy', "            elif self.a.network != 'mainnet' and time.time() - moved_at > still_s(self.a.network):",
     "            elif False:", 'the stall check is gone'),
    ('cy', "            elif self.a.network != 'mainnet' and time.time() - moved_at > still_s(self.a.network):",
     "            elif time.time() - moved_at > still_s(self.a.network):", 'the stall check also fires on mainnet'),
    ('cy', "    if int(wrong_audit) >= n:", "    if int(wrong_audit) > n:", 'a drill with too few rounds passes'),
]


def main():
    res = kats(load(PB, 'pb_kat'), load(CY, 'cy_kat'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d else ''}")
    srcs = {'pb': PB.read_text(), 'cy': CY.read_text()}
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            mp = load(PB, 'pb_mut', srcs['pb'].replace(a, b) if which == 'pb' else None)
            mc = load(CY, 'cy_mut', srcs['cy'].replace(a, b) if which == 'cy' else None)
            dead = not all(ok for _, ok, _ in kats(mp, mc))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f sim keep / stall KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
