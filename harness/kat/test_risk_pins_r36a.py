#!/usr/bin/env python3
"""test_risk_pins_r36a.py — KAT: blockchain risk coverage >= 20/35, gated (R36 rft §7 B385).

  RP1 covratchet.g16 FAILS a snapshot whose blockchain package covers 19 of 35 risk functions and passes one at 20
  RP2 every mine_findings RISK_PINS row resolves: the declaration, the test declaration and the exercising line are
      each a line of their file, the exercising line lies inside that test function's body (or a helper it calls), and
      the test function exists exactly once
  RP3 the rows reach the target: with the RISK_PINS anchors added to the lines the committed raw rows already cite,
      mine_coverage's own span rule covers >= BLOCKCHAIN_TARGET blockchain risk functions
Planted defects: the threshold read as 10; RP2's in-body check off; a RISK_PINS row citing a wrong declaration.
  python3 -I harness/kat/test_risk_pins_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import collections, importlib.util, json, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FILES = {'cr': ROOT / 'harness/kit/covratchet.py', 'mf': ROOT / 'harness/miners/mine_findings.py'}


def load(key, src=None):
    p = FILES[key]
    sys.path.insert(0, str(ROOT / 'harness/miners'))
    spec = importlib.util.spec_from_file_location(f'krp_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


def snap(cov):
    facts = [f'coverage risk-function blockchain/x.go::F{i} covered={int(i < cov)}' for i in range(35)]
    return {'method': 'm', 'facts': facts, 'packages': {'blockchain': {'risk': 35, 'risk_covered': cov}},
            'total': {'risk': 35, 'risk_covered': cov}}


def rp1(M, _strict=True):
    CR = M['cr']
    a = CR.g16([('c1', snap(19))])[0]
    b = CR.g16([('c1', snap(20))])[0]
    return (a, b) == (False, True) and CR.BLOCKCHAIN_TARGET == 20, f'19/35 -> {a}, 20/35 -> {b}'


def body_lines(path, test_decl):
    """the line span of the test function and of every same-file helper it names (one level). Reads one file."""
    L = (ROOT / path).read_text().splitlines()
    starts = {re.match(r'func (?:\([^)]*\) )?(\w+)\(', l).group(1): i for i, l in enumerate(L, 1) if re.match(r'func (?:\([^)]*\) )?\w+\(', l)}

    def span(i):
        j = i
        while j < len(L) and L[j - 1].rstrip() != '}':
            j += 1
        return i, j
    name = re.match(r'func (\w+)\(', test_decl).group(1)
    a, b = span(starts[name])
    out = [(a, b)]
    body = '\n'.join(L[a - 1:b])
    for h, i in starts.items():
        if h != name and re.search(r'\b' + re.escape(h) + r'\(', body):
            out.append(span(i))
    return out, sum(1 for l in L if l.strip() == test_decl)


def rp2(M, inbody=True):
    MF = M['mf']
    import minelib as ML
    bad = []
    for fn, src, decl, test, tdecl, call, _ in MF.RISK_PINS:
        d, t, c = (ML.anchor(src, decl, full_line=True), ML.anchor(test, tdecl, full_line=True), ML.anchor(test, call, full_line=True))
        if not (d and t and c):
            bad.append(f'{fn}: an anchor does not resolve')
            continue
        if not re.match(r'func (?:\([^)]*\) )?' + re.escape(fn) + r'\(', d['quote']):
            bad.append(f'{fn}: the declaration anchor is not its func line')
        spans, n = body_lines(test, tdecl)
        if n != 1:
            bad.append(f'{fn}: {tdecl} occurs {n} times')
        if inbody and not any(a <= c['line'] <= b for a, b in spans):
            bad.append(f'{fn}: the exercising line {c["line"]} is outside {tdecl.split("(")[0]} and its helpers')
    return not bad, bad or f'{len(MF.RISK_PINS)} rows resolve'


def rp3(M, _x=None):
    MF, CR = M['mf'], M['cr']
    import minelib as ML
    spec = importlib.util.spec_from_file_location('mc_for_rp3', ROOT / 'harness/miners/mine_coverage.py')
    MC = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(MC)
    S, C = MC.spans(), MC.cited()
    C = collections.defaultdict(set, {k: set(v) for k, v in C.items()})
    for fn, src, decl, test, tdecl, call, _ in MF.RISK_PINS:
        a = ML.anchor(src, decl, full_line=True)
        if a:
            C[src].add(a['line'])
    cov = set()
    for f, decls in S.items():
        if f.rsplit('/', 1)[0] != 'blockchain':
            continue
        raw, _ = ML.lines(f)
        nxt = [d[0] for d in decls[1:]] + [10 ** 9]
        for (ln, name), n2 in zip(decls, nxt):
            end = MC.func_end(raw or [], ln, n2)
            if MC.RISK.search(name) and any(ln <= x < end for x in C.get(f, ())):
                cov.add(f'{f}::{name}')
    return len(cov) >= CR.BLOCKCHAIN_TARGET, f'{len(cov)} blockchain risk functions covered (target {CR.BLOCKCHAIN_TARGET})'


KATS = [('RP1', rp1), ('RP2', rp2), ('RP3', rp3)]


def kats(M, only=None):
    out = []
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, d = fn(M)
        except Exception as e:                                       # noqa: BLE001
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((k, ok, d))
    return out


MUTANTS = [
    ('cr', "    below = bool(pk) and int(pk.get('risk_covered') or 0) < BLOCKCHAIN_TARGET\n",
     "    below = bool(pk) and int(pk.get('risk_covered') or 0) < 10\n", 'RP1: the threshold read as 10', 'RP1'),
    ('mf', "    ('CheckPowHash', 'blockchain/difficulty.go', 'func CheckPowHash(pow_hash crypto.Hash, difficulty uint64) bool {',",
     "    ('CheckPowHash', 'blockchain/difficulty.go', 'func HashToBig(buf crypto.Hash) *big.Int {',",
     'RP2: a row cites another function as the declaration', 'RP2'),
]


def main():
    M = {k: load(k) for k in FILES}
    res = kats(M)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a risk-pin KATs: a KAT failed · mutants not run')
        return 1
    caught = 0
    srcs = {k: p.read_text() for k, p in FILES.items()}
    for f, a, b, why, owner in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats({**M, f: load(f, srcs[f].replace(a, b))}, only={owner}))
        except Exception:                                            # noqa: BLE001
            dead = True
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    # the in-body check: a row whose exercising line lies outside its test must fail RP2
    MF = M['mf']
    orig = list(MF.RISK_PINS)
    MF.RISK_PINS[:] = [(x[0], x[1], x[2], x[3], 'func TestR35RegistrationLagPin(t *testing.T) {', x[5], x[6])
                       if x[0] == 'Rewind_Chain' else x for x in orig]
    dead = not rp2(M)[0]
    MF.RISK_PINS[:] = orig
    caught += dead
    print(f"  {'caught  ' if dead else 'SURVIVED'} RP2: an exercising line outside the named test")
    n = len(MUTANTS) + 1
    print(f'\nr36a risk-pin KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{n}')
    return 0 if caught == n else 1


if __name__ == '__main__':
    sys.exit(main())
