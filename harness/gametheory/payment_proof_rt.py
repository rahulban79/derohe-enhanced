#!/usr/bin/env python3
"""payment_proof_rt.py — R36 B361: the payment-proof round trip between two dedicated ladder wallets.

The sender (default m1) pays the receiver (default m2) a minimal amount (default 1 atomic unit + the normal fee); the
sender's wallet gives the transfer's payment proof (GetTransferbyTXID -> entry.proof); the RECEIVER's wallet, served
against the verify node (mainnet: node 2), authenticates it (wallet RPC VerifyPaymentProof, walletapi/
payment_proof_verify.go, R23 C4): the answer must be authenticated with exactly the sent amount. The same proof with
its amount changed (wrong_amount_proof: same blinder, amount +-1, re-encoded) must be REFUSED by the receiver: a payee
never accepts an amount the transaction did not carry. The record holds counts, the txid prefix and the verdicts;
never an address, the proof string or a key.

  python3 -I harness/gametheory/payment_proof_rt.py --network sim --run-id r36-b361-sim
  python3 -I harness/gametheory/payment_proof_rt.py --network mainnet --run-id r36-b361-mainnet --dry-run
  python3 -I harness/gametheory/payment_proof_rt.py --network mainnet --run-id r36-b361-mainnet --mainnet-confirm \\
          --verify-daemon 127.0.0.1:20102 --preflight harness/runtime/payment_proof_rt_sim_<ts>.json

Exit 0 round trip PASS · 3 a check failed · 2 refused before anything was sent · 5 mainnet without --mainnet-confirm.
"""
import argparse, datetime, json, os, sys, time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / 'playbooks'))

MAINNET_MAX_AMOUNT = 10          # atomic: the mainnet step moves a fee-sized amount only (B361: 1 atomic + the fee)
RING = 8                         # one ring size on every network (preflight equivalence: the sim has >= 8 accounts)
PORT_OFFSET = 80                 # wallet RPC ports base+80/81: apart from gt_cycle / gt_pool_cycle (base+50+i)
PROOF_WAIT_S = 120               # the sender's wallet indexes its own transfer within a few blocks
_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
REFUSALS = ('no_match', 'not_bound')   # the verifier's refusals of a proof (payment_proof_verify.go ErrProofNoMatch / NotBound)
VALUE_KEY = b'\x62VU'            # CBOR text(2) "VU": rpc.RPC_VALUE_TRANSFER "V" + rpc.DataUint64 "U" (rpc/rpc.go:56,380)


# ---------------------------------------------------------------- pure helpers (KAT test_payment_proof_rt_r36)
def _polymod(values):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= g[i] if (b >> i) & 1 else 0
    return chk


def _hrp_exp(h):
    return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]


def _convert(data, frm, to, pad):
    acc, bits, out, maxv = 0, 0, [], (1 << to) - 1
    for v in data:
        acc, bits = (acc << frm) | v, bits + frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & maxv)
    if pad and bits:
        out.append((acc << (to - bits)) & maxv)
    elif not pad and (bits >= frm or (acc << (to - bits)) & maxv):
        raise ValueError('non-zero bech32 padding')
    return out


def b32_decode(s):
    """(hrp, payload bytes) of a bech32 string (rpc/bech32.go: BIP-173, no length limit). Raises on a bad checksum."""
    s = s.strip().lower()
    hrp, _, rest = s.rpartition('1')
    data = [_B32.index(c) for c in rest]
    if not hrp or len(data) < 6 or _polymod(_hrp_exp(hrp) + data) != 1:
        raise ValueError('bad bech32 checksum')
    return hrp, bytes(_convert(data[:-6], 5, 8, False))


def b32_encode(hrp, payload):
    data = _convert(list(payload), 8, 5, True)
    pm = _polymod(_hrp_exp(hrp) + data + [0] * 6) ^ 1
    return hrp + '1' + ''.join(_B32[c] for c in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def _cbor_uint(b, i):
    """(value, end) of the CBOR major-type-0 integer at b[i]. Raises when it is not one."""
    ib = b[i]
    if ib >> 5 != 0:
        raise ValueError('not a CBOR unsigned integer')
    ai = ib & 31
    if ai < 24:
        return ai, i + 1
    n = {24: 1, 25: 2, 26: 4, 27: 8}.get(ai)
    if n is None:
        raise ValueError('bad CBOR integer width')
    return int.from_bytes(b[i + 1:i + 1 + n], 'big'), i + 1 + n


def proof_amount(proof):
    """the amount a deroproof string states (its "VU" argument). Raises when it is not a deroproof with one."""
    hrp, p = b32_decode(proof)
    if hrp != 'deroproof' or len(p) < 35 or p[0] != 1:
        raise ValueError('not a deroproof')
    j = p.find(VALUE_KEY, 34)
    if j < 0:
        raise ValueError('deroproof without an amount')
    return _cbor_uint(p, j + len(VALUE_KEY))[0]


def wrong_amount_proof(proof):
    """(proof', amount') : the same proof (blinder, key, every other argument) with its amount moved by one atomic unit
    at the same CBOR width (+1, or -1 when +1 would change the width or the amount is the largest of its width). A
    tampered amount, not a restatement: the proof equation no longer holds for any commitment, so the receiver must
    refuse it. Pure."""
    hrp, p = b32_decode(proof)
    if hrp != 'deroproof':
        raise ValueError('not a deroproof')
    j = p.find(VALUE_KEY, 34)
    if j < 0:
        raise ValueError('deroproof without an amount')
    k = j + len(VALUE_KEY)
    v, end = _cbor_uint(p, k)
    w = end - k
    hi = 23 if w == 1 else (1 << (8 * (w - 1))) - 1
    nv = v + 1 if v + 1 <= hi else v - 1
    if w == 1:
        enc = bytes([nv])
    else:
        enc = bytes([p[k]]) + nv.to_bytes(w - 1, 'big')
    return b32_encode(hrp, p[:k] + enc + p[end:]), nv


def verdict(sent, proof_amt, good, bad):
    """the round-trip verdict. sent = atomic sent; proof_amt = the amount the proof states; good / bad = the receiver's
    answers {'ok', 'amount', 'authenticated', 'error'} for the true proof and the wrong-amount proof. Pure."""
    checks = [
        ('the sender\'s proof states the sent amount', proof_amt == sent),
        ('the receiver authenticates the true proof', bool(good.get('ok')) and good.get('authenticated') is True),
        ('the authenticated amount is the sent amount', bool(good.get('ok')) and good.get('amount') == sent),
        ('the receiver refuses the wrong-amount proof', not bad.get('ok') and bad.get('error') in REFUSALS),
    ]
    return {'ok': all(ok for _, ok in checks), 'checks': [{'check': c, 'ok': ok} for c, ok in checks]}


def preflight_ok(rec):
    """the sim/testnet record a mainnet round trip relies on: a PASS of this tool off mainnet. Pure."""
    return isinstance(rec, dict) and rec.get('tool') == 'payment_proof_rt' and rec.get('network') in ('sim', 'testnet') \
        and rec.get('verdict', {}).get('ok') is True


def mainnet_refusal(a, pre):
    """why a mainnet round trip is refused before anything is opened, or ''. Pure."""
    if a.amount < 1 or a.amount > MAINNET_MAX_AMOUNT:
        return f'--amount {a.amount} outside 1..{MAINNET_MAX_AMOUNT} atomic on mainnet (B361: a fee-only step)'
    if not preflight_ok(pre):
        return 'no passing sim/testnet record of this tool (--preflight harness/runtime/payment_proof_rt_sim_<ts>.json)'
    if a.sender == a.receiver:
        return 'sender and receiver are the same wallet'
    return ''


def classify(err):
    """the short refusal class of a wallet error text (no key or amount material). Pure."""
    t = str(err)
    for k, name in (('not bound', 'not_bound'), ('does not match', 'no_match'), ('not a ring member', 'not_ring_member'),
                    ('not a deroproof', 'not_a_proof')):
        if k in t:
            return name
    return 'other'


# ---------------------------------------------------------------- the live round trip
def answer(fn):
    try:
        r = fn()
        return {'ok': True, 'amount': int(r.get('amount', -1)), 'authenticated': r.get('authenticated')}
    except RuntimeError as e:
        return {'ok': False, 'error': classify(e)}


def run(a):
    import gtlib
    import gt_cycle
    from gtlib import banguard
    net = gtlib.NETWORKS[a.network]
    ns = SimpleNamespace(run_id=a.run_id, network=a.network, mainnet_confirm=a.mainnet_confirm,
                         wallets=f'{a.sender},{a.receiver}', plan=None, fast=False)
    c = gt_cycle.Cycle(ns)
    c.port = {n: net['wallet_base'] + PORT_OFFSET + i for i, n in enumerate((a.sender, a.receiver))}
    vd = a.verify_daemon or net['daemon']
    c.login = {}
    flag = ['--testnet'] if net['testnet'] else ['--mainnet-confirm']
    for n, d in ((a.sender, net['daemon']), (a.receiver, vd)):
        c.login[n] = gt_cycle.serve_login()
        env = dict(os.environ, GT_WALLET_PASSWORD=(c.wdir / f'{n}.pass').read_text().strip(), GT_WALLET_RPC_LOGIN=c.login[n])
        gtlib.start_proc(c.run, f'cycle-wallet-{n}', [str(gtlib.BIN / 'gt-wallet'), 'serve', '--file', str(c.wdir / f'{n}.db'),
                                                      *flag, '--daemon', d, '--rpc-bind', f'127.0.0.1:{c.port[n]}'], env=env)
    try:
        for n in (a.sender, a.receiver):
            p = c.run.state['procs'].get(f'cycle-wallet-{n}') or {}
            c.addr[n] = gt_cycle.wait_wallet(n, lambda n=n: c.wallet(n, 'GetAddress')['address'],
                                             lambda p=p: bool(p) and gtlib.pid_alive(p['pid'], p['exe']))
            banguard.assert_allowed(c.addr[n], f'wallet {n}')
        h0 = c.height()
        txid = c.send(a.sender, {'transfers': [{'destination': c.addr[a.receiver], 'amount': int(a.amount)}],
                                 'ringsize': int(a.ringsize)}, 'payment_proof_rt.transfer')
        c.ev('pp_sent', txid_prefix=txid[:12], amount=int(a.amount), ringsize=int(a.ringsize))
        proof, t0 = '', time.time()
        while not proof and time.time() - t0 < PROOF_WAIT_S:
            try:
                e = c.wallet(a.sender, 'GetTransferbyTXID', {'txid': txid}).get('entry') or {}
                proof = e.get('proof') or ''
            except RuntimeError:
                proof = ''
            if not proof:
                time.sleep(3)
        if not proof:
            raise RuntimeError(f'the sender wallet gave no payment proof for {txid[:12]} in {PROOF_WAIT_S} s')
        pamt = proof_amount(proof)
        bad_proof, bad_amt = wrong_amount_proof(proof)
        t0 = time.time()
        good = answer(lambda: c.wallet(a.receiver, 'VerifyPaymentProof', {'proof': proof, 'txid': txid}))
        while not good['ok'] and time.time() - t0 < PROOF_WAIT_S:       # the verify node may still lack the block
            time.sleep(3)
            good = answer(lambda: c.wallet(a.receiver, 'VerifyPaymentProof', {'proof': proof, 'txid': txid}))
        bad = answer(lambda: c.wallet(a.receiver, 'VerifyPaymentProof', {'proof': bad_proof, 'txid': txid}))
        v = verdict(int(a.amount), pamt, good, bad)
        fee = None
        try:
            e = c.wallet(a.sender, 'GetTransferbyTXID', {'txid': txid}).get('entry') or {}
            fee = int(e.get('fees', 0) or 0) or None
        except RuntimeError:
            pass
        rec = {'tool': 'payment_proof_rt', 'row': 'B361', 'run': a.run_id, 'network': a.network,
               'generated': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
               'start_height': h0, 'txid_prefix': txid[:12], 'amount_atomic': int(a.amount), 'ringsize': int(a.ringsize),
               'fee_atomic': fee, 'sender': a.sender, 'receiver': a.receiver,
               'verify_node': 'node 2' if (a.network == 'mainnet' and vd != net['daemon']) else
                              ('the run network node' if vd == net['daemon'] else 'a second node'),
               'proof_states_amount': pamt, 'true_proof': good,
               'wrong_amount': {'amount_claimed': bad_amt, **bad}, 'verdict': v,
               'note': 'the receiver alone authenticates the amount (R23 C4); the explorer\'s proof.Prove check cannot'}
        ts = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')
        out = gtlib.write_record(f'harness/runtime/payment_proof_rt_{a.network}_{ts}.json', json.dumps(rec, indent=1) + '\n')
        c.ev('pp_record', file=out.name, ok=v['ok'])
        print(json.dumps({'file': out.name, 'verdict': v, 'fee_atomic': fee}, indent=1))
        return 0 if v['ok'] else 3
    finally:
        for n in (a.sender, a.receiver):
            gtlib.stop_proc(c.run, f'cycle-wallet-{n}')


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', choices=['sim', 'testnet', 'mainnet'], default='sim')
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--sender', default='m1')
    ap.add_argument('--receiver', default='m2')
    ap.add_argument('--amount', type=int, default=1, help='atomic units sent (mainnet 1..10)')
    ap.add_argument('--ringsize', type=int, default=RING)
    ap.add_argument('--verify-daemon', default=None, help='host:port the receiver wallet verifies through (mainnet: node 2)')
    ap.add_argument('--preflight', default=None, help='mainnet: the passing sim/testnet record of this tool')
    ap.add_argument('--dry-run', action='store_true', help='print the plan; open no wallet, send nothing')
    ap.add_argument('--mainnet-confirm', action='store_true')
    a = ap.parse_args(argv)
    a.run_id = a.run_id or f'r36-b361-{a.network}'
    pre = None
    if a.preflight:
        try:
            pre = json.loads(Path(a.preflight).read_text())
        except (OSError, ValueError):
            pre = None
    why = mainnet_refusal(a, pre) if a.network == 'mainnet' else ''
    plan = {'row': 'B361', 'network': a.network, 'run': a.run_id, 'sender': a.sender, 'receiver': a.receiver,
            'amount_atomic': a.amount, 'ringsize': a.ringsize, 'verify_daemon': a.verify_daemon or 'the run network node',
            'expected_cost_atomic': f'{a.amount} sent (stays with our receiver) + one transfer fee (~300)',
            'preflight': a.preflight, 'preflight_ok': preflight_ok(pre), 'refused': why or None}
    if a.dry_run:
        print(json.dumps(dict(plan, dry_run=True), indent=1))
        return 2 if why else 0
    if why:
        print(f'refused: {why}; nothing done')
        return 2
    if a.network == 'mainnet' and not a.mainnet_confirm:
        print('mainnet needs --mainnet-confirm (D-GT-4); nothing done. Use --dry-run for the plan.')
        return 5
    return run(a)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
