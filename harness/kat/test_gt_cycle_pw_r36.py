#!/usr/bin/env python3
"""test_gt_cycle_pw_r36.py — KAT: the GT-B83 --audit-pw > 0 path of playbooks/gt_cycle.py (R36 lane L8).

A pw > 0 gt_audit round is posted only after the planned auditors' proven-work credits exist (--audit-work-follow):
pw_follow_pick chooses the block to prove, pw_gate_ready decides that a Post now can be entered, pw_post_margin sizes
the room a proof needs before its gate window closes. Offline: storage and scans are dicts.

  W1  the pick is the HIGHEST scanned block carrying a short auditor's tag; a block of an auditor already at pw, of a
      foreign tag, or with no tag is never picked
  W2  a block deeper than max_depth below the tip is never picked (the walk would exceed --audit-work-depth)
  W3  a block whose epoch would leave the gate window (a<n>_start // pwin and the one before) before the Post is never
      picked; a block in the previous epoch with room is
  W4  pw_gate_ready sums w<e> + w<e-1> at e = start // pwin (the contract's wcred), not older epochs; needs >= need
      auditors at >= pw
  W5  pw_post_margin grows with the walk depth
  W7  term_as_exit: SIGTERM raises SystemExit(143) so a stopped playbook stops its wallets and miners
  W6  argument gate: --audit-work-follow without --audit-pw, and --sim-tag-miners on mainnet, are refused (rc 2)
Planted defects: one per condition (each anchor occurs exactly once in gt_cycle.py).
  python3 -I harness/kat/test_gt_cycle_pw_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, importlib.util, io, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_cycle.py'
sys.path.insert(0, str(ROOT / 'playbooks'))


def load(text=None):
    text = SRC.read_text() if text is None else text
    spec = importlib.util.spec_from_file_location(f'gt_cycle_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(text, str(SRC), 'exec'), m.__dict__)
    return m


TAGS = {'m2': 'aa' * 8, 'm3': 'bb' * 8}


def kats(m):
    out = []
    pick = m.pw_follow_pick
    sc = {1000: {'bb' * 8: 1}, 1003: {'aa' * 8: 2}, 1005: {'cc' * 8: 3}, 1006: {}}
    out.append(('W1 highest short tag', pick(sc, TAGS, {}, 1, 1006, 400, 50) == 1003, pick(sc, TAGS, {}, 1, 1006, 400, 50)))
    out.append(('W1 auditor at pw skipped', pick(sc, TAGS, {'m2': 1}, 1, 1006, 400, 50) == 1000, ''))
    out.append(('W1 foreign / empty never', pick({1005: {'cc' * 8: 3}, 1006: {}}, TAGS, {}, 1, 1006, 400, 50) is None, ''))
    out.append(('W1 all at pw -> None', pick(sc, TAGS, {'m2': 5, 'm3': 5}, 1, 1006, 400, 50) is None, ''))
    out.append(('W2 depth bound', pick({1000: {'aa' * 8: 1}}, TAGS, {}, 1, 1006, 400, 7) == 1000 and
                pick({1000: {'aa' * 8: 1}}, TAGS, {}, 1, 1006, 400, 6) is None, ''))
    # tip 1199, epoch 2 (800..1199); a block in epoch 1 (400..799) is in the window while the Post stays in epoch 2
    out.append(('W3 previous epoch with room', pick({790: {'aa' * 8: 1}}, TAGS, {}, 1, 805, 400, 800) == 790, ''))
    out.append(('W3 previous epoch, Post crosses', pick({19: {'aa' * 8: 1}}, TAGS, {}, 1, 25, 20, 800) is None and
                pick({19: {'aa' * 8: 1}}, TAGS, {}, 1, 25, 400, 800) == 19, ''))
    out.append(('W3 two epochs back never', pick({399: {'aa' * 8: 1}}, TAGS, {}, 1, 900, 400, 800) is None, ''))
    sv = {'pwin': 400, 'w2_' + 'aa' * 8: 1, 'w1_' + 'aa' * 8: 1, 'w0_' + 'bb' * 8: 5, 'w2_' + 'bb' * 8: 0}
    ok, c = m.pw_gate_ready(sv, TAGS, 2, 900)
    out.append(('W4 wcred e + e-1', ok and c == {'m2': 2, 'm3': 0}, c))
    ok, c = m.pw_gate_ready(sv, TAGS, 3, 900)
    out.append(('W4 below pw not ready', not ok, c))
    ok, c = m.pw_gate_ready(sv, TAGS, 2, 900, need=2)
    out.append(('W4 need 2 auditors', not ok, c))
    ok, c = m.pw_gate_ready({'pwin': 400, 'w0_' + 'bb' * 8: 5}, TAGS, 1, 900)
    out.append(('W4 older epoch ignored', not ok and c['m3'] == 0, c))
    out.append(('W5 margin grows', m.pw_post_margin(0) < m.pw_post_margin(5) and m.pw_post_margin(0) >= 10, ''))
    # the run id r32-mainnet-cycle belongs to mainnet: a sim Cycle on it stops in gtlib.Run (SystemExit) before any
    # wallet or process is touched, so a mutant that passes the gate can never act
    rs = []
    for argv in (['--network', 'sim', '--run-id', 'r32-mainnet-cycle', '--audit-version', '3.5', '--audit-work-follow'],
                 ['--network', 'mainnet', '--audit-version', '3.5', '--audit-pw', '1', '--sim-tag-miners', 'm2']):
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rs.append(m.main(argv))
        except SystemExit as e:
            rs.append(f'exit {e}')
    r1, r2 = rs
    out.append(('W6 follow needs pw', r1 == 2, r1))
    out.append(('W6 tag miners refused on mainnet', r2 == 2, r2))
    import signal
    old = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)      # main() above may have installed it already
        m.term_as_exit()
        h = signal.getsignal(signal.SIGTERM)
        try:
            h(signal.SIGTERM, None) if callable(h) else None
            got = None
        except SystemExit as e:
            got = e.code
    finally:
        signal.signal(signal.SIGTERM, old)
    out.append(('W7 SIGTERM becomes SystemExit(143) (the finally runs)', got == 143, got))
    return out


MUTANTS = [
    ("    for h in sorted(scanned, reverse=True):\n", "    for h in sorted(scanned):\n", 'W1: lowest block picked (longest walk)'),
    ("    short = {w: t for w, t in tags.items() if int(have.get(w, 0)) < int(pw)}\n",
     "    short = dict(tags)\n", 'W1: an auditor already at pw proven again'),
    ("        if any(int(scanned[h].get(t, 0)) > 0 for t in short.values()):\n",
     "        if True:\n", 'W1: any block picked'),
    ("        if d > int(max_depth):\n", "        if False:\n", 'W2: depth bound dropped'),
    ("        if int(h) // int(pwin) < (int(tip) + pw_post_margin(d)) // int(pwin) - 1:\n",
     "        if int(h) // int(pwin) < int(tip) // int(pwin) - 1:\n", 'W3: no room for the Post'),
    ("    c = {w: int(v.get(f'w{e}_{t}', 0) or 0) + (int(v.get(f'w{e - 1}_{t}', 0) or 0) if e > 0 else 0) for w, t in tags.items()}\n",
     "    c = {w: int(v.get(f'w{e}_{t}', 0) or 0) for w, t in tags.items()}\n", 'W4: previous epoch not counted'),
    ("    return sum(1 for x in c.values() if x >= int(pw)) >= int(need), c\n",
     "    return sum(1 for x in c.values() if x >= int(pw)) >= 1, c\n", 'W4: need ignored'),
    ("    return 3 * (int(depth) + 2) + 10\n", "    return 10\n", 'W5: margin ignores the walk'),
    ("    if a.audit_work_follow and not a.audit_pw:\n", "    if False:\n", 'W6: follow without pw'),
    ("    signal.signal(signal.SIGTERM, _exit)\n", "    pass\n", 'W7: SIGTERM still kills without the finally'),
    ("    if a.sim_tag_miners and a.network == 'mainnet':\n", "    if False:\n", 'W6: tag miners on mainnet'),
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
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 gt_cycle pw > 0 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
