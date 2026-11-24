#!/usr/bin/env python3
"""test_gt_tip_2node_r34i.py — KAT: retired_audit --live and gt_sponsor dryrun take --second-rpc and read both nodes
at ONE pinned topoheight (pool_audit.shared_read_at, the GT-B87 helper), refusing on a mismatch (R34 GT-B90, D-GT-75,
2026-11-22: pool_census / supply_lock / gt_status had it, retired_audit and the sponsor dry run read node 1's tip
only). Offline: two fake nodes, a temp GT_HOME and runtime dir; nothing is written to the tree.

  R1 retired_audit.live_two on agreeing nodes: match, read_at = min(tips) - 8, every GetSC names that topoheight
  R2 node 2 holds another balance for one contract: match False, the differing field named; main exits 4
  R3 node 2's floor (7,930,057) above the pinned point: refused (exit 2) with no GetSC sent
  R4 --second-rpc with the committed record as --out is refused (exit 2) before any read
  G1 gt_sponsor.live_two on agreeing nodes: match, R read from the header AT the pinned topoheight, every GetSC pinned
  G2 node 2's pool variable differs: match False, diff_fields ['pool']; no value in the block
  G3 cmd_dryrun --second-rpc: agreeing nodes -> exit 0 with two_nodes_match True; a difference -> exit 3, the record's
     ok False; --out = the committed dry-run record -> refused (exit 1)
Planted defects: retired GetSC not pinned; retired main ignores a mismatch; retired diff of node 1 with itself;
sponsor GetSC not pinned; sponsor R from the tip header; sponsor dry run without the two_nodes_match check.
  python3 -I harness/kat/test_gt_tip_2node_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import argparse, contextlib, importlib.util, io, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_tip2r34i_'))
HOME = TMP / 'home'
os.environ.update(GT_HOME=str(HOME), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
import gtlib  # noqa: E402

F = {'ra': ROOT / 'harness/gametheory/retired_audit.py', 'sp': ROOT / 'playbooks/gt_sponsor.py'}
TIP = 7930500
SC = {'pool': 'a1' * 32, 'beacon': 'b2' * 32, 'prize': 'c3' * 32, 'attest': 'd4' * 32}


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'kt2_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def setup_home():
    rid = 'r34-kat-run'
    for d in {'r34-pool-mainnet-1', 'r34-mainnet-v3', rid}:
        (HOME / 'runs' / d).mkdir(parents=True, exist_ok=True)
        (HOME / 'runs' / d / 'state.json').write_text(json.dumps({'network': 'mainnet', 'scids': SC}))


class Nodes:
    """n1 / n2 fakes: GetInfo, GetBlockHeaderByTopoHeight (same block on both), GetSC (records the topoheight asked)"""

    def __init__(self, tip2=TIP, pruned2=7930057, sc2=None):
        self.tip = {'n1': TIP, 'n2': tip2}
        self.pruned = {'n1': 7498540, 'n2': pruned2}
        self.sc2 = sc2 or {}
        self.asked = []

    def __call__(self, node, m, p=None):
        node = str(node).replace('http://', '').replace('/json_rpc', '')
        self.asked.append((node, m, dict(p or {})))
        if m == 'DERO.GetInfo':
            return {'height': self.tip[node], 'topoheight': self.tip[node], 'prunedheight': self.pruned[node], 'version': 'k'}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            t = int(p['topoheight'])
            return {'block_header': {'hash': f'{t:064x}', 'height': t, 'reward': 30750 if t != TIP else 1}}
        if m == 'DERO.GetLastBlockHeader':
            return {'block_header': {'hash': 'ff' * 32, 'height': TIP, 'reward': 1}}
        if m == 'DERO.GetSC':
            sk = {'owner': '02' + 'ab' * 32, 'epochlen': '400', 'K': '8', 'mat': SC['attest'],
                  'tag_': '02' + 'ab' * 32}     # no pool record in the temp runtime: the sponsor's tag resolves to ''
            r = {'code': '', 'balance': 0, 'balances': {}, 'stringkeys': dict(sk)}
            if node == 'n2':
                r = json.loads(json.dumps(r))
                for k, v in self.sc2.get(p['scid'], {}).items():
                    (r['stringkeys'] if k in sk or k.startswith('v_') else r)[k] = v
            return r
        raise KeyError(m)


def ra_main(ra, nodes, args):
    ra.rpc = nodes
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        rc = ra.main(['--live', '--home', str(HOME), '--rpc', 'n1', '--second-rpc', 'n2'] + args)
    return rc, buf.getvalue()


def kats(src):
    setup_home()
    out = []
    ra = load('ra', src['ra'])
    ra.history_files = lambda root=None: {}
    inv = ra.run_inventory('mainnet', HOME)
    T = TIP - 8
    n = Nodes()
    try:
        r1 = ra.live_two('n1', 'n2', inv, call=n)
        sc_t = {p.get('topoheight') for _, m, p in n.asked if m == 'DERO.GetSC'}
        ok1 = r1['two_node']['match'] and r1['two_node']['read_at']['topoheight'] == T and sc_t == {T} and r1['topoheight'] == T
    except Exception as e:  # noqa: BLE001
        ok1, r1, sc_t = False, f'{type(e).__name__}: {e}', None
    out.append(('R1', ok1, (sc_t, (r1 or {}).get('two_node') if isinstance(r1, dict) else r1)))
    n = Nodes(sc2={SC['pool']: {'balance': 5}})
    with tempfile.TemporaryDirectory() as td:
        rc2, o2 = ra_main(ra, n, ['--out', str(Path(td) / 'r.json')])
        r2 = json.loads((Path(td) / 'r.json').read_text()) if (Path(td) / 'r.json').exists() else {}
    t2 = r2.get('two_node') or {}
    out.append(('R2', rc2 == 4 and t2.get('match') is False and any('balance_atomic' in f for f in t2.get('diff_fields') or []),
                (rc2, t2.get('diff_fields'), o2[-120:])))
    n = Nodes(tip2=7930060)            # T = 7930052 < node 2's floor 7930057
    with tempfile.TemporaryDirectory() as td:
        rc3, o3 = ra_main(ra, n, ['--out', str(Path(td) / 'r.json')])
    out.append(('R3', rc3 == 2 and not [1 for _, m, _ in n.asked if m == 'DERO.GetSC'] and 'floor' in o3, (rc3, o3[-120:])))
    n = Nodes()
    rc4, o4 = ra_main(ra, n, ['--out', str(ra.OUT)])
    out.append(('R4', rc4 == 2 and not n.asked, (rc4, o4[-100:])))
    # gt_sponsor
    sp = load('sp', src['sp'])
    rt = TMP / 'rt'
    rt.mkdir(exist_ok=True)
    (rt / 'gt_status_mainnet.json').write_text(json.dumps({'height': TIP - 50, 'wallets': [{'wallet': 'm1', 'balance': 10 ** 9}]}))
    sp.RT = rt
    a = argparse.Namespace(rpc='n1', second_rpc='n2', wallets='m1,m2')
    n = Nodes()
    try:
        live, two = sp.live_two(a, HOME, call=n)
        sc_t = {p.get('topoheight') for _, m, p in n.asked if m == 'DERO.GetSC'}
        ok_g1 = two['match'] and live['R'] == 30750 and sc_t == {T} and live['height'] == T
    except Exception as e:  # noqa: BLE001
        ok_g1, two, sc_t = False, f'{type(e).__name__}: {e}', None
    out.append(('G1', ok_g1, (sc_t, two)))
    n = Nodes(sc2={SC['pool']: {'K': '4'}})
    try:
        _, two2 = sp.live_two(a, HOME, call=n)
        ok_g2 = two2['match'] is False and two2['diff_fields'] == ['pool'] and '4' not in json.dumps(two2['diff_fields'])
    except Exception as e:  # noqa: BLE001
        ok_g2, two2 = False, f'{type(e).__name__}: {e}'
    out.append(('G2', ok_g2, two2))
    plan = {'sponsor': {'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 2}, 'split': {'pool_fund': 1000, 'prize_fund': 0},
            'budget_atomic': 1, 'planned_calls': 20}
    sp.load_plan = lambda p: (plan, 'text', {'ok': True})
    res = []
    for nodes, outp in ((Nodes(), TMP / 'd1.json'), (Nodes(sc2={SC['pool']: {'K': '4'}}), TMP / 'd2.json'), (Nodes(), sp.DRYRUN)):
        sp._rpc = nodes
        with contextlib.redirect_stdout(io.StringIO()):
            rc = sp.cmd_dryrun(argparse.Namespace(rpc='n1', second_rpc='n2', wallets='m1,m2', budget='b', out=str(outp)))
        rec = json.loads(outp.read_text()) if outp != sp.DRYRUN and outp.exists() else {}
        res.append((rc, rec.get('checks', {}).get('two_nodes_match'), rec.get('ok'), len(nodes.asked)))
    ok_g3 = res[0][:3] == (0, True, True) and res[1][:3] == (3, False, False) and res[2] == (1, None, None, 0)
    out.append(('G3', ok_g3, res))
    return out


MUTANTS = [
    ('ra', "    pin = {'topoheight': int(read_at['topoheight'])} if read_at is not None else {}\n", "    pin = {}\n",
     'retired_audit GetSC not pinned'),
    ('ra', "            if not rec['two_node']['match']:\n", "            if False:\n", 'retired_audit main ignores a mismatch'),
    ('ra', "    d = PA.field_diff(recs[0], recs[1])\n", "    d = PA.field_diff(recs[0], recs[0])\n",
     'retired_audit compares node 1 with itself'),
    ('sp', "    pin = {'topoheight': int(read_at['topoheight'])} if read_at else {}\n", "    pin = {}\n",
     'gt_sponsor GetSC not pinned'),
    ('sp', "    if read_at:\n        R = int(", "    if False:\n        R = int(", 'gt_sponsor R from the tip header'),
    ('sp', "        c['two_nodes_match'] = bool(two['match'])          # a difference refuses the dry run\n", "        pass\n",
     'gt_sponsor dry run without the two-node check'),
]


def main():
    srcs = {k: p.read_text() for k, p in F.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220] if d is not None else ''}")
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
    print(f'r34i two-node tip cross-check KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
