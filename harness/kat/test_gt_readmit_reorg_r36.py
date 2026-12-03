#!/usr/bin/env python3
"""test_gt_readmit_reorg_r36.py — KAT: the R36 M3 testnet scenario readmit_reorg (child rft GT-B139) classifies the light
leaf's answer to a resent tx right, and hooks into the partition at the heal. Offline: nodes are fakes; nothing starts.
  R1 readmit_class: stored + not pooled + accepted + tx_landed_late -> readmitted_landed; accepted but not landed ->
     readmitted_pending; refused with 'Already mined' -> refused_mined; refused otherwise -> refused_other; not stored,
     or still pooled after the restart, or no entry -> not_applicable (never a readmitted class)
  R2 readmit_post joins each resend entry with its tx's final class by txid
  R3 readmit_reorg refuses without --tx-wallet before anything runs; cmd_partition calls heal_hook after the heal and
     before the follow (the hook's step appears between 'post' and the record), observed with a fake node set that
     refuses the partition early (no heal: the hook must NOT run)
Planted defects (MUTANTS): a still-pooled tx counted as readmitted; an accepted tx called landed whatever its class;
every refusal read as 'Already mined'; the post hook joins the wrong class; the refusal without --tx-wallet skipped.
  python3 -I harness/kat/test_gt_readmit_reorg_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_testnet_scenarios.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_gt_readmit_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def load(src=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kgrr_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def nodes_dir():
    d = TMP / f'tn_{uuid.uuid4().hex[:6]}'
    d.mkdir()
    recs = [{'name': f'node{i}', 'rpc': f'127.0.0.1:{9 + i}', 'peers': ['x'] if i == 0 else []} for i in range(3)]
    (d / 'nodes.json').write_text(json.dumps(recs))
    return str(d)


def kats(m):
    out = []
    rc = m.readmit_class
    e = {'stored': True, 'pool_after_restart': False, 'accepted': True, 'answer': 'OK'}
    out.append(('R1 classes', rc(e, 'tx_landed_late') == 'readmitted_landed' and rc(e, 'tx_lost') == 'readmitted_pending'
                and rc(dict(e, accepted=False, answer='TX ab rejected Already mined in some block'), 'tx_lost') == 'refused_mined'
                and rc(dict(e, accepted=False, answer='low fees'), 'tx_lost') == 'refused_other'
                and rc(dict(e, stored=False), 'tx_landed_late') == 'not_applicable'
                and rc(dict(e, pool_after_restart=True), 'tx_landed_late') == 'not_applicable'
                and rc(None, 'tx_landed_late') == 'not_applicable', ''))
    rec = {'txs': [{'txid': 'aa', 'class': 'tx_landed_late'}, {'txid': 'bb', 'class': 'tx_lost'}],
           'resend': [dict(e, txid='bb'), dict(e, txid='aa')]}
    m.readmit_post(rec)
    out.append(('R2 post join', rec['readmit'] == [{'txid': 'bb', 'cls': 'readmitted_pending'}, {'txid': 'aa', 'cls': 'readmitted_landed'}],
                rec.get('readmit')))
    calls = []
    m.gtlib = types.SimpleNamespace(require_network=lambda *a, **k: None, testnet_genesis_address=lambda hp: 'deto1g',
                                    now=lambda: 't', write_record=lambda rel, txt: Path(rel),
                                    rpc_call=lambda *a, **k: (_ for _ in ()).throw(RuntimeError('no wallet')))
    m.tb = lambda cmd, timeout=180: (calls.append(cmd), (0, ''))[1]
    m.rpc = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('offline KAT: no node'))   # hermetic: never a real node
    m.wait_until = lambda pred, timeout, step=3.0: pred()
    m.view = lambda hp, rpcf=None: {'ok': True, 'top': 'same', 'height': 5, 'topoheight': 5}
    a = m.argparse.Namespace(dir=nodes_dir(), tx_wallet=None, gt_testnet='gt-testnet', miner='m', blocks=2, cpu_heavy=1,
                             cpu_light=1, timeout=1, heal_timeout=1, follow=0, tx_to=None, deadline_margin=3, quiet_s=0)
    with contextlib.redirect_stdout(io.StringIO()):
        r_nowallet = m.cmd_readmit_reorg(a)
    ran = []
    with contextlib.redirect_stdout(io.StringIO()):     # the wallet's GetAddress fails: refused before any partition
        r_refused = m.cmd_partition(m.argparse.Namespace(**dict(vars(a), tx_wallet='127.0.0.1:1')), kind='k',
                                    heal_hook=lambda *x: ran.append(1))
    out.append(('R3 refusals, hook placement', r_nowallet == 2 and not calls and r_refused == 2 and not ran and not calls
                and 'heal_hook(rec, txids, by, step)' in SRC.read_text().split('lost, late = [], []')[0].split("light_dropped = loser == 'node2'")[1],
                (r_nowallet, r_refused, calls, ran)))
    return out


MUTANTS = [
    ("    if not resend or not resend.get('stored') or resend.get('pool_after_restart'):\n",
     "    if not resend or not resend.get('stored'):\n", 'a still-pooled tx counted as readmitted'),
    ("        return 'readmitted_landed' if tx_cls == 'tx_landed_late' else 'readmitted_pending'\n",
     "        return 'readmitted_landed'\n", 'an accepted tx called landed whatever its class'),
    ("    return 'refused_mined' if 'Already mined' in str(resend.get('answer') or '') else 'refused_other'\n",
     "    return 'refused_mined'\n", "every refusal read as 'Already mined'"),
    ("cls=readmit_class(r, cls.get(r.get('txid')))", "cls=readmit_class(r, list(cls.values())[0])", 'the post hook joins the wrong class'),
    ("    if not a.tx_wallet:\n        print('readmit_reorg needs --tx-wallet", "    if False:\n        print('readmit_reorg needs --tx-wallet",
     'the refusal without --tx-wallet skipped'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {'' if ok else str(d)[:300]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 readmit_reorg KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
