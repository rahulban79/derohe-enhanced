#!/usr/bin/env python3
"""test_budget_census_work_r36.py — KAT: budget-census work-per-message column (R36 rft §7 B351) in
harness/intel/detectors.py. Each P2P handler's census row carries 'work' (the full-table scan sites one message can
reach: the handler body and the package functions it calls, P2P_WORK_DEPTH levels) and 'work_per_message' ('O(1)' or
'O(table) x n'). Offline: planted Go trees in a temp dir (the r35p fixture builder), plus a read-only pass over p2p/.

  W1 a handler whose body ranges over peer_map: O(table) x 1 at that line
  W2 a handler that reaches clean_up() through two helper calls: found (depth), at the helper's line
  W3 a handler with no scan (and one that only calls a scan-free helper): O(1), empty work
  W4 this repository: all 8 handlers carry the column; NotifyINV reaches the gossip clean_up (diversity.go) through
     update -> gossip_list -> peer_add_gossip_batch; the input p2p_table_scan_handlers equals the rows with work
Planted defects: the scan regex dead; the depth cut to the body only; work_per_message pinned to O(1); the call regex dead.
  python3 -I harness/kat/test_budget_census_work_r36.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, shutil, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/detectors.py'
_spec = importlib.util.spec_from_file_location('kbc2_fixture', ROOT / 'harness/kat/test_budget_census_v2_r35p.py')
FX = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(FX)


def load(src=None):
    return FX.load(src)


def kats(m):
    out = []
    plain = lambda n: f'\t\treturn getc(client).{n}(args, reply)'
    root = FX.fixture([(n, f'{n}Req', plain(n)) for n in ('A', 'B', 'C', 'D')],
                      [('A', 'AReq', '\tfor _, v := range peer_map {\n\t\t_ = v\n\t}'),
                       ('B', 'BReq', '\tc.helper1()'),
                       ('C', 'CReq', '\t_ = request'),
                       ('D', 'DReq', '\tc.quiet()')])
    FX.W(root, 'p2p/helpers.go', 'package p2p\n\nfunc (c *Connection) helper1() {\n\thelper2()\n}\n\n'
                                 'func helper2() {\n\tclean_up()\n}\n\nfunc (c *Connection) quiet() {\n\t_ = 1\n}\n')
    try:
        rows, finds, inputs = FX.census(m, root)
    except Exception as e:
        return [('W1', False, f'raised {type(e).__name__}: {e}')]
    a, b, c, d = (rows.get(f'Peer.{n}', {}) for n in 'ABCD')
    out.append(('W1', a.get('work_per_message') == 'O(table) x 1' and len(a.get('work') or []) == 1 and
                (a.get('work') or [''])[0].startswith('p2p/h.go:'), {'A': (a.get('work_per_message'), a.get('work'))}))
    out.append(('W2', b.get('work_per_message') == 'O(table) x 1' and (b.get('work') or [''])[0].startswith('p2p/helpers.go:'),
                {'B': (b.get('work_per_message'), b.get('work'))}))
    out.append(('W3', c.get('work_per_message') == 'O(1)' and c.get('work') == [] and d.get('work_per_message') == 'O(1)'
                and inputs.get('p2p_table_scan_handlers') == 2, {'C': c.get('work_per_message'), 'D': d.get('work_per_message'),
                                                                 'scan_handlers': inputs.get('p2p_table_scan_handlers')}))
    shutil.rmtree(root, ignore_errors=True)
    try:
        rows, finds, inputs = FX.census(m, ROOT)
        inv = rows.get('Peer.NotifyINV', {})
        out.append(('W4', len(rows) == 8 and all('work' in r and 'work_per_message' in r for r in rows.values()) and
                    any(w.startswith('p2p/diversity.go:') for w in inv.get('work') or []) and
                    inputs.get('p2p_table_scan_handlers') == sum(1 for r in rows.values() if r.get('work')),
                    {k: v.get('work_per_message') for k, v in rows.items()}))
    except Exception as e:
        out.append(('W4', False, f'raised {type(e).__name__}: {e}'))
    return out


MUTANTS = [("        cols['work'] = [at for at, _ in work][:6]\n", "        cols['work'] = []\n        work = []\n",
            'the work column dead'),
           ("def _p2p_work(tree, pfiles, mf, mfn, depth=P2P_WORK_DEPTH):", "def _p2p_work(tree, pfiles, mf, mfn, depth=0):",
            'the call depth cut to the handler body'),
           ("""'work_per_message': f"O(table) x {len(work)}" if work else 'O(1)'""", "'work_per_message': 'O(1)'",
            'work_per_message pinned to O(1)'),
           ("                for name in P2P_CALL_RX.findall(cl):\n", "                for name in []:\n",
            'the call regex dead (no helper followed)')]


def main():
    try:
        res = kats(load())
        for k, ok, d in res:
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
        src = SRC.read_text()
        caught = 0
        for a, b, why in MUTANTS:
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
                continue
            try:
                dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
            except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
                dead = True
                print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
        good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
        print(f'r36 budget-census work KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
        return 0 if good else 1
    finally:
        shutil.rmtree(FX.TMP, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
