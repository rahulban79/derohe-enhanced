#!/usr/bin/env python3
"""test_rpc_methods_doc_r35d.py — KAT: RPC_METHODS.md is checked against the Go cost tables, constants and privacy
wiring (R35 B357 / R35-P9, finding RPC35-08; harness/intel/rpc_methods_doccheck.py). Offline: the real tree's texts are
read, the defects are applied to in-memory copies; nothing is written.

  K1 the tree as committed is consistent (0 problems)
  K2 the r34 false sentence ("remote non-browser sockets ... no call-rate limit") back in the doc -> D2
  K3 a doc weight that is not the code's (GetGasEstimate 16 -> 1) -> D1
  K4 a code weight the doc does not follow (GetSupplyAudit 8 -> 12 in rpc_abuse.go) -> D1
  K5 a Go table method missing from the doc table -> D1
  K6 a budget constant changed in the source (RESPONSE_BYTES_PER_TOKEN 1<<10 -> 1<<11) -> D3
  K7 SendRawTransaction no longer cuts the verifier stack -> D4
  K8 GetSyncInfo's caller-class filter dropped -> D4; the GetSyncInfo row no longer names external_ip -> D5
  K9 the doc table names a method neither Go table has -> D1
Planted defects (in the checker): reverse table check dropped; weight compare dropped; stale-sentence check dropped;
  source pins dropped; constant phrases dropped; GetSyncInfo row check dropped; table parser keeps one name per row.
  python3 -I harness/kat/test_rpc_methods_doc_r35d.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/rpc_methods_doccheck.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'krmd_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def edit(texts, f, a, b):
    t = dict(texts)
    if t[f].count(a) != 1:
        raise AssertionError(f'KAT anchor {a[:50]!r} occurs {t[f].count(a)}x in {f}')
    t[f] = t[f].replace(a, b)
    return t


def kats(m):
    base = m.load(ROOT)
    out = []

    def has(probs, tag, needle=''):
        return any(p.startswith(tag) and needle in p for p in probs)

    p = m.check(base)
    out.append(('K1 committed tree consistent', p == [], p[:3]))
    t = edit(base, 'RPC_METHODS.md', 'Same-machine non-browser\nsockets (no foreign Origin) have no call-rate limit',
             'Same-machine and remote\nnon-browser sockets (no foreign Origin) have no call-rate limit')
    p = m.check(t)
    out.append(('K2 false r34 sentence -> D2', has(p, 'D2'), p[:3]))
    t = edit(base, 'RPC_METHODS.md', '| DERO.GetGasEstimate, getgasestimate | 16 |', '| DERO.GetGasEstimate, getgasestimate | 1 |')
    p = m.check(t)
    out.append(('K3 doc weight wrong -> D1', has(p, 'D1', 'DERO.GetGasEstimate weight 1'), p[:3]))
    t = edit(base, 'rpc_abuse.go', '"DERO.GetSupplyAudit":     8,', '"DERO.GetSupplyAudit":     12,')
    p = m.check(t)
    out.append(('K4 code weight changed -> D1', has(p, 'D1', 'DERO.GetSupplyAudit weight 8 in the doc, 12'), p[:3]))
    t = edit(base, 'RPC_METHODS.md', '| DERO.GetRandomAddress, getrandomaddress | 8 |', '| getrandomaddress | 8 |')
    p = m.check(t)
    out.append(('K5 method missing from doc -> D1', has(p, 'D1', 'DERO.GetRandomAddress (weight 8) is not in'), p[:3]))
    t = edit(base, 'r34c_response_cost.go', 'RESPONSE_BYTES_PER_TOKEN = 1 << 10', 'RESPONSE_BYTES_PER_TOKEN = 1 << 11')
    p = m.check(t)
    out.append(('K6 constant changed -> D3', has(p, 'D3', 'bytes past 64 KiB'), p[:3]))
    t = edit(base, 'rpc_dero_sendrawtransaction.go', 'txid, reply_without_stack(err.Error()))', 'txid, err)')
    p = m.check(t)
    out.append(('K7 stack cut dropped -> D4', has(p, 'D4', 'SendRawTransaction'), p[:3]))
    t = edit(base, 'rpc_dero_getsyncinfo.go', '\tsyncinfo_for_caller(ctx, &result)', '\t_ = syncinfo_for_caller')
    p = m.check(t)
    t2 = edit(base, 'RPC_METHODS.md', '`external_ip`, `external_port` and `probe` are answered', '`external_port` and `probe` are answered')
    p2 = m.check(t2)
    out.append(('K8 GetSyncInfo filter dropped -> D4, row field -> D5', has(p, 'D4', 'GetSyncInfo') and has(p2, 'D5', 'external_ip'),
                (p[:2], p2[:2])))
    t = edit(base, 'RPC_METHODS.md', '| DERO.SubmitBlock, submitblock | 4 |', '| DERO.SubmitBlock, submitblock, DERO.NoSuchMethod | 4 |')
    p = m.check(t)
    out.append(('K9 doc-only method -> D1', has(p, 'D1', 'DERO.NoSuchMethod'), p[:3]))
    return out


MUTANTS = [("        for m in sorted(set(table) - set(want)):\n", "        for m in []:\n", 'reverse table check dropped'),
           ("            elif table[m] != w:\n", "            elif False:\n", 'weight compare dropped'),
           ("    for pat in STALE:\n", "    for pat in []:\n", 'stale-sentence check dropped'),
           ("        if not re.search(pat, texts[f]):\n", "        if False:\n", 'source pins dropped'),
           ("            if p not in flat:\n", "            if False:\n", 'constant phrases dropped'),
           ("        if fld not in row:\n", "        if False:\n", 'GetSyncInfo row check dropped'),
           ("        for name in cells[0].split(','):\n", "        for name in cells[0].split(',')[:1]:\n",
            'table parser keeps one name per row')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if not ok else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35d RPC_METHODS doc-vs-code KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
