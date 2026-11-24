#!/usr/bin/env python3
"""test_gofmt_owned_r34f.py — KAT: regen runs the pipeline's S2 gofmt rule (R34 close, 2026-11-22: the full pipeline
stopped at S2 on 3 unformatted R34 dvm test files that every regen had let through).

  F1 gofmt_owned.check: clean output -> 0; listed files -> 1 with the list; the S2 exception is not counted; a gofmt
     error (rc != 0 or stderr) -> 2
  F2 gofmt_owned.owned() equals fix_build_verify.OWNED (the same list S2 checks)
  F3 regen_round.gate_plan has a gate running harness/kit/gofmt_owned.py
  F4 the tree is clean under the rule now (main() rc 0)
Planted defects: listed files pass; the regen gate is gone.
  python3 -I harness/kat/test_gofmt_owned_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
G = ROOT / 'harness/kit/gofmt_owned.py'
RR = ROOT / 'harness/pipeline/regen_round.py'


def load(path, name, src=None):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def R(out='', err='', rc=0):
    return lambda f: types.SimpleNamespace(stdout=out, stderr=err, returncode=rc)


def kats(g, rr):
    out = []
    f1 = (g.check(['a.go'], R(''))[0] == 0 and g.check(['a.go'], R('dvm/x_test.go\n'))[:2] == (1, ['dvm/x_test.go'])
          and g.check(['a.go'], R('blockchain/transaction_execute.go\n'))[0] == 0
          and g.check(['a.go'], R('', 'x.go: no such file', 2))[0] == 2)
    out.append(('F1', f1, None))
    fbv = load(ROOT / 'harness/pipeline/fix_build_verify.py', 'fbv_kat')
    out.append(('F2', g.owned() == list(fbv.OWNED), len(fbv.OWNED)))
    plan = rr.gate_plan(ROOT)
    out.append(('F3', any(x[1] and 'harness/kit/gofmt_owned.py' in x[1] for x in plan), [x[0] for x in plan]))
    out.append(('F4', g.main([]) == 0, None))
    def nogo(f):
        raise FileNotFoundError(2, "No such file or directory: 'gofmt'")
    try:                                                # R34 close (TK1): no gofmt on PATH -> rc 2 with the reason
        r5 = g.check(['a.go'], nogo)
    except FileNotFoundError as e:
        r5 = ('raised', [], str(e))
    out.append(('F5', r5[0] == 2 and 'gofmt' in r5[2], r5))
    return out


MUTANTS = [('g', "    return (1 if bad else 0), bad, ''\n", "    return 0, bad, ''\n", 'listed files pass'),
           ('g', "    except FileNotFoundError as e:      # R34 close: no gofmt on PATH is rc 2 with the reason, never a traceback\n        return 2, [], f'gofmt not runnable: {e}'\n",
            "    except ZeroDivisionError as e:\n        return 2, [], ''\n", 'a missing gofmt crashes'),
           ('rr', "    g.append(('gofmt (S2 rule)', [PY, '-I', 'harness/kit/gofmt_owned.py'], None, {}))\n", '', 'the regen gate is gone')]


def main():
    res = kats(load(G, 'g_kat'), load(RR, 'rr_kat'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160] if d else ''}")
    srcs = {'g': G.read_text(), 'rr': RR.read_text()}
    caught = 0
    for w, a, b, why in MUTANTS:
        if srcs[w].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            g = load(G, 'g_mut', srcs['g'].replace(a, b) if w == 'g' else None)
            rr = load(RR, 'rr_mut', srcs['rr'].replace(a, b) if w == 'rr' else None)
            dead = not all(ok for _, ok, _ in kats(g, rr))
        except Exception as e:
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f gofmt-owned KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
