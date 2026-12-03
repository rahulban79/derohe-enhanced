#!/usr/bin/env python3
"""test_payment_proof_rt_r36.py — KAT: the B361 payment-proof round-trip tool (harness/gametheory/payment_proof_rt.py).

Offline: a synthetic deroproof (version 1, a 33-byte key field, the CBOR map {"VU": v}) stands in for a wallet's proof;
the receiver's answers are dicts as the tool builds them.

  P1  proof_amount reads the stated amount; b32 decode/encode round-trips a proof byte for byte
  P2  wrong_amount_proof changes ONLY the amount, by one unit, at the same CBOR width (+1; -1 at 23 and at the largest
      value of a width), and the result still decodes as a deroproof
  P3  verdict: the honest round trip passes; a proof stating another amount, an unauthenticated answer, a wrong
      authenticated amount, an ACCEPTED wrong-amount proof, and a wrong-amount answer that failed for another reason
      (a transport error, not a refusal) each FAIL
  P4  mainnet gate: a sim PASS record is required, the amount is 1..10 atomic, sender != receiver
  P5  a bad checksum and a non-proof hrp are refused
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_payment_proof_rt_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, tempfile, uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/payment_proof_rt.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_pprt_'))


def load(text=None):
    f = SRC if text is None else TMP / f'pprt_{uuid.uuid4().hex}.py'
    if text is not None:
        f.write_text(text)
    sp = importlib.util.spec_from_file_location(f'pprt_{uuid.uuid4().hex}', f)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def cbor_u(v):
    if v < 24:
        return bytes([v])
    for ai, n in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if v < 1 << (8 * n):
            return bytes([ai]) + v.to_bytes(n, 'big')
    raise ValueError


def synth(m, v, extra=b''):
    key = bytes([2]) + bytes(range(1, 33))
    body = (b'\xa2' + b'\x62VU' + cbor_u(v) + b'\x62xS' + b'\x61z') if extra else (b'\xa1' + b'\x62VU' + cbor_u(v))
    return m.b32_encode('deroproof', bytes([1]) + key + body)


GOOD = {'ok': True, 'amount': 1, 'authenticated': True}
BAD = {'ok': False, 'error': 'no_match'}


def kats(m):
    out = []
    p = synth(m, 1)
    out.append(('P1 amount 1', m.proof_amount(p) == 1, m.proof_amount(p)))
    out.append(('P1 amount 300000', m.proof_amount(synth(m, 300000)) == 300000, ''))
    h, b = m.b32_decode(p)
    out.append(('P1 round trip', m.b32_encode(h, b) == p, ''))
    for v, want in ((1, 2), (23, 22), (24, 25), (255, 254), (256, 257), (65535, 65534), (10 ** 9, 10 ** 9 + 1)):
        q, nv = m.wrong_amount_proof(synth(m, v, extra=True))
        _, b0 = m.b32_decode(synth(m, v, extra=True))
        _, b1 = m.b32_decode(q)
        diff = sum(1 for x, y in zip(b0, b1) if x != y)
        ok = nv == want and m.proof_amount(q) == want and len(b0) == len(b1) and diff >= 1 and b0[:34] == b1[:34] \
            and b0[-4:] == b1[-4:]
        out.append((f'P2 wrong amount {v} -> {want}', ok, (nv, len(b0), len(b1), diff)))
    out.append(('P3 honest passes', m.verdict(1, 1, GOOD, BAD)['ok'] is True, ''))
    out.append(('P3 proof states another amount', m.verdict(1, 2, GOOD, BAD)['ok'] is False, ''))
    out.append(('P3 unauthenticated', m.verdict(1, 1, dict(GOOD, authenticated=False), BAD)['ok'] is False, ''))
    out.append(('P3 wrong authenticated amount', m.verdict(1, 1, dict(GOOD, amount=2), BAD)['ok'] is False, ''))
    out.append(('P3 wrong-amount proof accepted', m.verdict(1, 1, GOOD, {'ok': True, 'amount': 2, 'authenticated': True})['ok'] is False, ''))
    out.append(('P3 transport error is no refusal', m.verdict(1, 1, GOOD, {'ok': False, 'error': 'other'})['ok'] is False, ''))
    out.append(('P3 not_bound is a refusal', m.verdict(1, 1, GOOD, {'ok': False, 'error': 'not_bound'})['ok'] is True, ''))
    out.append(('P3 true proof failed', m.verdict(1, 1, {'ok': False, 'error': 'other'}, BAD)['ok'] is False, ''))
    pre = {'tool': 'payment_proof_rt', 'network': 'sim', 'verdict': {'ok': True}}
    a = SimpleNamespace(amount=1, sender='m1', receiver='m2')
    out.append(('P4 sim PASS + 1 atomic allowed', m.mainnet_refusal(a, pre) == '', m.mainnet_refusal(a, pre)))
    out.append(('P4 no preflight refused', m.mainnet_refusal(a, None) != '', ''))
    out.append(('P4 failed preflight refused', m.mainnet_refusal(a, dict(pre, verdict={'ok': False})) != '', ''))
    out.append(('P4 mainnet record is no preflight', m.mainnet_refusal(a, dict(pre, network='mainnet')) != '', ''))
    out.append(('P4 amount 11 refused', m.mainnet_refusal(SimpleNamespace(amount=11, sender='m1', receiver='m2'), pre) != '', ''))
    out.append(('P4 amount 0 refused', m.mainnet_refusal(SimpleNamespace(amount=0, sender='m1', receiver='m2'), pre) != '', ''))
    out.append(('P4 self-transfer refused', m.mainnet_refusal(SimpleNamespace(amount=1, sender='m1', receiver='m1'), pre) != '', ''))
    bad = p[:-1] + ('q' if p[-1] != 'q' else 'p')
    try:
        m.b32_decode(bad)
        r = False
    except ValueError:
        r = True
    out.append(('P5 bad checksum refused', r, ''))
    try:
        m.proof_amount(m.b32_encode('detoi', m.b32_decode(synth(m, 5))[1]))
        r = False
    except ValueError:
        r = True
    out.append(('P5 non-proof refused', r, ''))
    out.append(('P5 classify', m.classify('payment proof: does not match any commitment to this wallet') == 'no_match'
                and m.classify('payment proof: blinder is not bound to the transaction') == 'not_bound'
                and m.classify('connection refused') == 'other', ''))
    return out


MUTANTS = [
    ("    return _cbor_uint(p, j + len(VALUE_KEY))[0]\n", "    return 1\n", 'P1: amount read as 1'),
    ("    nv = v + 1 if v + 1 <= hi else v - 1\n", "    nv = v + 1\n", 'P2: width overflow at the boundary'),
    ("    hi = 23 if w == 1 else (1 << (8 * (w - 1))) - 1\n", "    hi = 24 if w == 1 else (1 << (8 * (w - 1))) - 1\n", 'P2: 23 -> 24 breaks the width'),
    ("        ('the sender\\'s proof states the sent amount', proof_amt == sent),\n",
     "        ('the sender\\'s proof states the sent amount', True),\n", 'P3: stated amount not compared'),
    ("        ('the receiver authenticates the true proof', bool(good.get('ok')) and good.get('authenticated') is True),\n",
     "        ('the receiver authenticates the true proof', bool(good.get('ok'))),\n", 'P3: authenticated flag ignored'),
    ("        ('the authenticated amount is the sent amount', bool(good.get('ok')) and good.get('amount') == sent),\n",
     "        ('the authenticated amount is the sent amount', bool(good.get('ok'))),\n", 'P3: authenticated amount ignored'),
    ("not bad.get('ok') and bad.get('error') in REFUSALS),", "not bad.get('ok')),", 'P3: any error counts as a refusal'),
    ("and rec.get('verdict', {}).get('ok') is True\n", "and True\n", 'P4: a failed preflight accepted'),
    ("    return isinstance(rec, dict) and rec.get('tool') == 'payment_proof_rt' and rec.get('network') in ('sim', 'testnet') \\\n",
     "    return isinstance(rec, dict) and rec.get('tool') == 'payment_proof_rt' \\\n", 'P4: a mainnet record is its own preflight'),
    ("    if a.amount < 1 or a.amount > MAINNET_MAX_AMOUNT:\n", "    if a.amount < 1:\n", 'P4: no mainnet amount cap'),
    ("    if a.sender == a.receiver:\n", "    if False:\n", 'P4: self-transfer allowed'),
    ("    if not hrp or len(data) < 6 or _polymod(_hrp_exp(hrp) + data) != 1:\n", "    if not hrp or len(data) < 6:\n",
     'P5: checksum not checked'),
    ("    if hrp != 'deroproof' or len(p) < 35 or p[0] != 1:\n", "    if len(p) < 35 or p[0] != 1:\n", 'P5: any hrp read as a proof'),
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
    print(f'r36 payment-proof round-trip KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
