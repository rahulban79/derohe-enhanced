#!/usr/bin/env python3
"""test_gt_audit_reread_r34i.py — KAT: the audit-security tools take --rpc and refuse a node-2 read under its own floor
before reading (R34 GT-B92 / GT-B88, D-GT-75, 2026-11-22: auditor_identity read headers, audit_cluster read blocks
from a round's start, and sentinel_tasks refused against the static 7,498,540, so on node 2 (pruned to 7,930,057) a
committed round's range was asked for state the node no longer holds). Offline: fake nodes (reward_intel.Rpc and
audit_verify.audit_scid replaced in-process); nothing is written to the tree.

  A1 sentinel_tasks main --rpc node 2, --from 7,929,000: refused (exit 2) naming 7930057, no GetBlock; from
     7,930,100 the range is read; on node 1 (prunedheight 7,498,540) 7,929,000 is read
  A2 audit_cluster.rounds_from_chain: a round starting at 7,929,000 under floor 7,930,057 raises gtlib.BelowFloor with
     no GetBlock; a round at 7,930,100 is read; floor 0 (sim) reads anything
  A3 audit_cluster main --chain --rpc node 2: refused (exit 2) before any GetBlock; node 1 reads the same round
  A4 auditor_identity main --rpc node 2: a header range from 7,929,000 is refused (exit 2) before any
     GetBlockHeadersRange; one from 7,930,100 is read
Planted defects: sentinel_tasks with the static floor; audit_cluster's round floor check dropped; audit_cluster main
with floor 0 on mainnet; auditor_identity's header floor check dropped; auditor_identity with floor 0 on mainnet.
  python3 -I harness/kat/test_gt_audit_reread_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_reread_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
import gtlib  # noqa: E402
import reward_intel as RI_REAL  # noqa: E402

F = {'st': ROOT / 'harness/gametheory/sentinel_tasks.py', 'ac': ROOT / 'harness/gametheory/audit_cluster.py',
     'ai': ROOT / 'harness/gametheory/auditor_identity.py'}
N2_FLOOR, TIP = 7930057, 7931000
ASKED = []


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'krr_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


class FakeRpc:
    """reward_intel.Rpc stand-in: the url names the node (n1 / n2)"""

    def __init__(self, url=None, **kw):
        self.url = url
        self.node = 'n2' if 'n2' in str(url) else 'n1'

    def __call__(self, m, p=None):
        ASKED.append((self.node, m, dict(p or {})))
        if m == 'DERO.GetInfo':
            return {'height': TIP, 'topoheight': TIP, 'prunedheight': N2_FLOOR if self.node == 'n2' else 7498540}
        if m == 'DERO.GetSC':
            return {'stringkeys': {'na': '1', 'a0_start': str(ROUND_START[0]), 'commitw': '2', 'revealw': '2'}}
        if m == 'DERO.GetBlock':
            return {'json': '{}', 'block_header': {'height': p.get('height'), 'hash': 'ab' * 32, 'miners': [], 'reward': 1,
                                                   'topoheight': p.get('height')}}
        if m == 'DERO.GetBlockHeadersRange':
            return {'headers': []}
        raise RuntimeError(f'{m}: not served by the fake')


ROUND_START = [7929000]
FAKE_RI = types.SimpleNamespace(**{k: getattr(RI_REAL, k) for k in dir(RI_REAL) if not k.startswith('__')})
FAKE_RI.Rpc = FakeRpc
FAKE_AV = types.SimpleNamespace(audit_scid=lambda network: 'ab' * 32)


@contextlib.contextmanager
def fakes():
    saved = {k: sys.modules.get(k) for k in ('reward_intel', 'audit_verify')}
    sys.modules['reward_intel'], sys.modules['audit_verify'] = FAKE_RI, FAKE_AV
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is not None:
                sys.modules[k] = v
            else:
                sys.modules.pop(k, None)


def run_main(m, argv):
    ASKED.clear()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = m.main(argv)
        except Exception as e:  # noqa: BLE001
            rc = f'{type(e).__name__}'
    return rc, buf.getvalue(), [x for x in ASKED]


def blocks(asked, method='DERO.GetBlock'):
    return [x for x in asked if x[1] == method]


def kats(src):
    out = []
    with fakes():
        st = load('st', src['st'])
        st.RI = FAKE_RI
        a = run_main(st, ['--task', '4', '--from', '7929000', '--upto', '7929003', '--rpc', 'http://n2/json_rpc'])
        b = run_main(st, ['--task', '4', '--from', '7930100', '--upto', '7930103', '--rpc', 'http://n2/json_rpc'])
        c = run_main(st, ['--task', '4', '--from', '7929000', '--upto', '7929003', '--rpc', 'http://n1/json_rpc'])
        out.append(('A1', a[0] == 2 and '7930057' in a[1] and not blocks(a[2]) and blocks(b[2]) and blocks(c[2]),
                    (a[0], a[1][-90:], len(blocks(b[2])), len(blocks(c[2])))))
        ac = load('ac', src['ac'])
        res = []
        for start, floor in ((7929000, N2_FLOOR), (7930100, N2_FLOOR), (7929000, 0)):
            ASKED.clear()
            try:
                ac.rounds_from_chain(FakeRpc('http://n2'), 'ab' * 32, {'a0_start': start, 'commitw': 2, 'revealw': 2}, [0],
                                     lambda x: b'\x02' * 33, floor=floor, below=gtlib.BelowFloor)
                res.append(('read', len(blocks(ASKED))))
            except gtlib.BelowFloor:
                res.append(('refused', len(blocks(ASKED))))
        out.append(('A2', res[0] == ('refused', 0) and res[1][0] == 'read' and res[1][1] > 0 and res[2][0] == 'read', res))
        ROUND_START[0] = 7929000
        a = run_main(ac, ['--chain', '--network', 'mainnet', '--rpc', 'http://n2/json_rpc'])
        b = run_main(ac, ['--chain', '--network', 'mainnet', '--rpc', 'http://n1/json_rpc'])
        out.append(('A3', a[0] == 2 and 'floor' in a[1] and not blocks(a[2]) and blocks(b[2]), (a[0], a[1][-90:], len(blocks(b[2])))))
        ai = load('ai', src['ai'])
        ai.RI = FAKE_RI
        ai._newest_pool_record = lambda network: {'scids': {'pool': 'cd' * 32}, 'tags': {}}

        class Stop(Exception):
            pass
        res = []
        for lo in (7929000, 7930100):
            def ident(av, pv, rounds, tags, headers_fn=None, lo=lo, **kw):
                headers_fn(lo, lo + 99)
                raise Stop()
            ai.identity = ident
            r = run_main(ai, ['--network', 'mainnet', '--rpc', 'http://n2/json_rpc'])
            res.append(r)
        a, b = res[-2], res[-1]
        out.append(('A4', a[0] == 2 and 'floor' in a[1] and not blocks(a[2], 'DERO.GetBlockHeadersRange')
                    and b[0] == 'Stop' and blocks(b[2], 'DERO.GetBlockHeadersRange'), (a[0], a[1][-90:], b[0])))
    return out


MUTANTS = [
    ('st', "        why = AT.refuse(a.lo, a.hi, int(rpc('DERO.GetInfo')['height']), floor=AT.node_floor(rpc))\n",
     "        why = AT.refuse(a.lo, a.hi, int(rpc('DERO.GetInfo')['height']))\n", 'sentinel_tasks with the static floor'),
    ('ac', "    if floor:\n        low = [", "    if False:\n        low = [", "audit_cluster's round floor check dropped"),
    ('ac', "            floor = 0 if a.network in ('sim', 'testnet') else gtlib.node_floor(", "            floor = 0 if True else gtlib.node_floor(",
     'audit_cluster main with floor 0 on mainnet'),
    ('ai', "        gtlib.floor_check(rpc.url if hasattr(rpc, 'url') else 'node', lo, floor=floor)   # R34 GT-B92: before any header\n",
     "", "auditor_identity's header floor check dropped"),
    ('ai', "        floor = 0 if a.network in ('sim', 'testnet') else read_floor(rpc, gtlib)   # R35: no pruned floor off mainnet\n", "        floor = 0\n",
     'auditor_identity with floor 0 on mainnet'),
]


def main():
    srcs = {k: p.read_text() for k, p in F.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(dict(srcs, **{which: srcs[which].replace(a, b)})))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i audit-tool node-2 re-read floor KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
