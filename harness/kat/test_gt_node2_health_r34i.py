#!/usr/bin/env python3
"""test_gt_node2_health_r34i.py — KAT: node2_check A7, node 2's health by the rules of tools/nodehealth (R34 GT-B94,
D-GT-75, 2026-11-22: tools/nodehealth takes --rpc, but no round check judged node 2; node 2 has outbound peers only).
Offline: fake node answers; nothing is read from a node, nothing is written to the tree.

  H1 judge (tools/nodehealth judge()): synced, tip 10 s, 0 in + 6 out peers -> healthy; status syncing, a 181 s tip,
     0 peers, a v2 fingerprint each give exactly one problem; a fallback read is not judged on status
  H2 health(): GetSyncInfo when served; on -32601 the GetInfo + GetLastBlockHeader fallback with the tip age from the
     tip block's own timestamp; another RPC error raises (never a pass)
  H3 verdict: a record with a healthy block passes A7; an unhealthy one fails A7 only; a record without a health block
     is judged on A1..A6 (no A7 key)
  H4 main: A7 is read from --n2 through rpc_checked with --min-peers / --max-tip-age; an unhealthy node 2 -> exit 4,
     a healthy one -> exit 0
Planted defects: the status rule dropped; the tip-age rule dropped; peers counted as incoming only; the -32601
fallback refused; verdict without A7; main without the health read; any unknown fingerprint excused; the block
agreement not required; a node not pruned above HF3 excused.
  python3 -I harness/kat/test_gt_node2_health_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, copy, importlib.util, io, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/node2_check.py'
NOW = 2_000_000


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kn2h_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


SYNCED = {'status': 'synced', 'reason': '', 'height': 7931000, 'tip_age_seconds': 10.0, 'peers_incoming': 0,
          'peers_outgoing': 6, 'chain_fingerprint': 'v3:abc'}
GOOD = {'tip': {'main_height': 100, 'n2_height': 100, 'n2_tip_age_s': 10},
        'headers': {'checked': 120, 'match': 120, 'mismatch': 0, 'absent': 0},
        'supply': {'supply_same': True, 'treehash_same': True}, 'sc': {'n': 16, 'same': 16, 'diff': 0},
        'independence': {'n2_peers': 6, 'main_peers': 31, 'overlap': 0, 'n2_local_peers': 0, 'n2_bans': 4},
        'fingerprints': {'main': {'x': 1}, 'n2': {'x': 2}}}


def caller(m, sync=None, code=None, info=None, last_ts=None):
    def call(method):
        if method == 'DERO.GetSyncInfo':
            if code is not None:
                raise m.RpcError(code, 'Method not found' if code == -32601 else 'boom')
            return dict(sync or SYNCED)
        if method == 'DERO.GetInfo':
            return dict(info or {'height': 7931000, 'topoheight': 7931000, 'incoming_connections_count': 0,
                                 'outgoing_connections_count': 6})
        if method == 'DERO.GetLastBlockHeader':
            return {'block_header': {'timestamp': last_ts if last_ts is not None else (NOW - 12) * 1000}}
        raise KeyError(method)
    return call


def kats(m):
    out = []
    j = m.judge
    cases = [j(SYNCED, 'GetSyncInfo'), j(dict(SYNCED, status='syncing'), 'GetSyncInfo'),
             j(dict(SYNCED, tip_age_seconds=181), 'GetSyncInfo'), j(dict(SYNCED, peers_outgoing=0), 'GetSyncInfo'),
             j(dict(SYNCED, chain_fingerprint='v2:old'), 'GetSyncInfo'), j(dict(SYNCED, status='unknown'), 'GetInfo+GetLastBlockHeader')]
    out.append(('H1', [len(c) for c in cases] == [0, 1, 1, 1, 1, 0], [len(c) for c in cases]))
    h_ok = m.health(caller(m), NOW)
    try:
        h_fb = m.health(caller(m, code=-32601), NOW)
        h_fb_old = m.health(caller(m, code=-32601, last_ts=(NOW - 400) * 1000), NOW)
    except m.RpcError as e:              # the fallback refused: a failed case, not a crash
        h_fb = h_fb_old = {'healthy': None, 'source': None, 'tip_age_s': None, 'problems': [f'raised {e}']}
    try:
        m.health(caller(m, code=-32000), NOW)
        h_err = 'passed'
    except m.RpcError:
        h_err = 'raised'
    out.append(('H2', h_ok['healthy'] and h_ok['source'] == 'GetSyncInfo' and h_fb['healthy'] and h_fb['tip_age_s'] == 12.0
                and h_fb['source'] == 'GetInfo+GetLastBlockHeader' and not h_fb_old['healthy'] and h_err == 'raised',
                (h_ok['healthy'], h_fb, h_fb_old['problems'], h_err)))
    same = lambda a, b: False   # noqa: E731
    ok1, c1 = m.verdict(dict(copy.deepcopy(GOOD), health=h_ok), same)
    ok2, c2 = m.verdict(dict(copy.deepcopy(GOOD), health=m.health(caller(m, sync=dict(SYNCED, status='stalled')), NOW)), same)
    ok3, c3 = m.verdict(copy.deepcopy(GOOD), same)
    out.append(('H3', ok1 and c1.get('A7_health') is True and not ok2 and [k for k, v in c2.items() if not v] == ['A7_health']
                and ok3 and 'A7_health' not in c3, (c1.get('A7_health'), [k for k, v in c2.items() if not v], sorted(c3))))
    rcs = []
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / 'scids.txt'
        f.write_text('ab' * 32 + '\n')
        for sync in (SYNCED, dict(SYNCED, peers_outgoing=0)):
            seen = []

            def rpc_checked(hp, method, params=None, timeout=30, sync=sync):
                seen.append(hp)
                return caller(m, sync=sync)(method)
            m.rpc_checked = rpc_checked

            def live(main, n2, scids, sample=300, now=None, health_of=None):
                rec = copy.deepcopy(GOOD)
                if health_of is not None:
                    rec['health'] = health_of(NOW)
                rec['ok'], rec['checks'] = m.verdict(rec, same)
                return rec
            m.live = live
            m.fork_ref_of = lambda main, n2: None          # H4 tests main's wiring; H5 the fork-side rule
            with contextlib.redirect_stdout(io.StringIO()):
                rc = m.main(['--scids', str(f), '--n2', 'node2:1', '--min-peers', '1'])
            rcs.append((rc, sorted(set(seen))))
    out.append(('H4', rcs == [(0, ['node2:1']), (4, ['node2:1'])], rcs))
    # H5 (R34 first A7 run): a node pruned above HF3 reports UNKNOWN_PRUNED; it passes only by agreement with a v3
    # reference at a pinned height; anything else stays a problem
    U = m.UNKNOWN_PRUNED
    good = {'prunedheight': 7930057, 'ref_fingerprint': 'v3 (upgraded chain, fork block e454090e)', 'height': 7930065, 'same_block': True}
    si = {'status': 'synced', 'tip_age_seconds': 10, 'peers_incoming': 0, 'peers_outgoing': 6, 'chain_fingerprint': U}
    j = lambda fr, s=si: m.judge(s, 'GetSyncInfo', 180, 1, fr)
    h5 = (j(good) == [] and len(j(None)) == 1 and len(j(dict(good, same_block=False))) == 1
          and len(j(dict(good, ref_fingerprint='v2-remnant (NOT ...)'))) == 1 and len(j(dict(good, prunedheight=7500000))) == 1
          and len(j(good, dict(si, chain_fingerprint='v2-remnant (NOT the upgraded chain, fork block 54219c50)'))) == 1
          and len(j(good, dict(si, chain_fingerprint='unknown (fork block abcdef12 matches neither side)'))) == 1)
    out.append(('H5', h5, (j(good), j(None))))
    return out


MUTANTS = [
    ("    if fpr != UNKNOWN_PRUNED or not fork_ref:\n", "    if not fork_ref:\n", 'any unknown fingerprint is excused'),
    ("          and fork_ref.get('same_block') is True)\n", "          )\n", 'the block agreement is not required'),
    ("    ok = (int(fork_ref.get('prunedheight') or 0) > HF3_HEIGHT and", "    ok = (True and", 'a node not pruned above HF3 is excused'),
    ("    if source == 'GetSyncInfo' and si.get('status') != 'synced':\n", "    if False:\n", 'the status rule dropped'),
    ("    if age > float(max_tip_age):\n", "    if False:\n", 'the tip-age rule dropped'),
    ("    peers = int(si.get('peers_incoming') or 0) + int(si.get('peers_outgoing') or 0)\n",
     "    peers = int(si.get('peers_incoming') or 0)\n", 'peers counted as incoming only'),
    ("        if e.code != -32601:\n", "        if True:\n", 'the -32601 fallback refused'),
    ("    if 'health' in rec:                       # R34 GT-B94: the CLI always reads it\n", "    if False:\n",
     'verdict without A7'),
    ("        rec = live(a.main, a.n2, scids, health_of=lambda now: health(lambda m: rpc_checked(a.n2, m), now,\n"
     "                                                                     a.max_tip_age, a.min_peers, fork_ref_of(a.main, a.n2)))\n",
     "        rec = live(a.main, a.n2, scids)\n", 'main without the health read'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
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
    print(f'r34i node2_check A7 health KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
