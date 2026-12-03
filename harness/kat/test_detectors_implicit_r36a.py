#!/usr/bin/env python3
"""test_detectors_implicit_r36a.py — KAT: detector error-paths books implicit panics of decoders (R36 rft §7 B380,
R35-B45). harness/intel/detectors.py detect_error_paths, slice_checked, read_from_input.

  I1  on a planted decoder (transaction/, the network scope): a constant-bound slice of the []byte input with no len
      check since its last reassignment is 'implicit-panic'; one after `if len(buf) < 32`, one after `32 != copy(..,
      buf[:32])` (the v[N:] that follows), a `[:0]` reset and a slice of a fixed array field are not
  I2  a shift by a count read with ReadByte and not compared first is 'shift-wrap'; a count compared before the shift
      is not
  I3  every explicit panic( site of a decoder is booked in the census (decoder_panic_sites), while the finding stays
      one 'panic-in-decoder' per function
  I4  on this tree: transaction.go's two 32-byte copies of the registration C / S (Deserialize) are implicit-panic
      sites, Statement.Deserialize's ring shift is shift-wrap, and both explicit panics of Transaction.Deserialize
      (the payload header and proof decodes) are booked
Class only (no input that reaches a site is written). Planted defects: the slice check always passes, the reassignment
rule dropped, the shift kind dropped, the compare-before-shift rule dropped, only the first panic site booked.
  python3 -I harness/kat/test_detectors_implicit_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, shutil, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/detectors.py'


def _r31():
    spec = importlib.util.spec_from_file_location(f'r31_{uuid.uuid4().hex[:6]}', ROOT / 'harness/kat/test_detectors_r31.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


R31 = _r31()

GO = '''package transaction

type T struct {
	A    [32]byte
	B    [32]byte
	K    [16]byte
	List []int
	Ring uint64
}

func (t *T) Deserialize(buf []byte) (err error) {
	buf = buf[1:]
	copy(t.A[:], buf[:32])
	if len(buf) < 64 {
		return nil
	}
	copy(t.B[:], buf[:32])
	buf = buf[32:]
	if 32 != copy(t.A[:], buf[:]) {
		return nil
	}
	buf = buf[32:]
	t.List = t.List[:0]
	copy(t.K[:16], t.A[:16])
	if len(buf) == 0 {
		panic("empty")
	}
	if buf[0] == 9 {
		panic("nine")
	}
	return nil
}

func (t *T) DecodeRing(r *bytes.Reader) (err error) {
	length, err := r.ReadByte()
	if err != nil {
		return err
	}
	t.Ring = 1 << length
	other, err := r.ReadByte()
	if other > 7 {
		return nil
	}
	t.Ring = 1 << other
	return nil
}
'''


GL = GO.splitlines()
LN = lambda q, k=0: [i + 1 for i, l in enumerate(GL) if q in l][k]   # noqa: E731 — 1-based line of the k-th hit


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kdi_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(D):
    out = []
    r = R31.fixture({})
    R31.W(r, 'transaction/t.go', GO)
    doc = D.run(r, 'error-paths', rev='fixture', allow=None)
    shutil.rmtree(r, ignore_errors=True)
    imp = sorted(f['line'] for f in doc['findings'] if f['kind'] == 'implicit-panic')
    sh = sorted(f['line'] for f in doc['findings'] if f['kind'] == 'shift-wrap')
    pan = [f['line'] for f in doc['findings'] if f['kind'] == 'panic-in-decoder']
    sites = next((c['decoder_panic_sites'] for c in doc['census'] if 'decoder_panic_sites' in c), None)
    # buf[1:] and the buf[:32] right after it; nothing after the len / copy checks
    out.append(('I1', imp == [LN('buf = buf[1:]'), LN('copy(t.A[:], buf[:32])')], imp))
    out.append(('I2', sh == [LN('t.Ring = 1 << length')], sh))
    out.append(('I3', sites == [f"transaction/t.go:{LN('panic(\"empty\")')}", f"transaction/t.go:{LN('panic(\"nine\")')}"]
                and len(pan) == 1, (sites, pan)))

    doc = D.run(ROOT, 'error-paths', rev='tree', allow=None)
    got = {(f['kind'], f['file'], f['line']) for f in doc['findings'] if f['kind'] in ('implicit-panic', 'shift-wrap')}
    tl = (ROOT / 'transaction/transaction.go').read_text().splitlines()
    want_imp = {i + 1 for i, l in enumerate(tl) if 'copy(tx.C[:], buf[:32])' in l or 'copy(tx.S[:], buf[:32])' in l}
    pl = (ROOT / 'cryptography/crypto/protocol_structures.go').read_text().splitlines()
    want_sh = {i + 1 for i, l in enumerate(pl) if 's.RingSize = 1 << length' in l}
    sites = next((c['decoder_panic_sites'] for c in doc['census'] if 'decoder_panic_sites' in c), [])
    lo, hi = next((i + 1 for i, l in enumerate(tl) if l.startswith('func (tx *Transaction) Deserialize(')), 0), len(tl)
    tx_p = [s for s in sites if s.startswith('transaction/transaction.go:') and int(s.rsplit(':', 1)[1]) > lo]
    ok = (len(want_imp) == 2 and all(('implicit-panic', 'transaction/transaction.go', n) in got for n in want_imp)
          and len(want_sh) == 1 and ('shift-wrap', 'cryptography/crypto/protocol_structures.go', min(want_sh)) in got
          and sum(1 for s in tx_p if 'panic(err)' in tl[int(s.rsplit(':', 1)[1]) - 1]) == 2)
    out.append(('I4', ok, {'implicit': sorted(x for x in got if x[1].startswith('transaction/')), 'shift': want_sh, 'tx_panics': tx_p}))
    return out


MUTANTS = [
    ("        if j < i and re.match(r'^\\s*' + re.escape(v) + r'\\s*=[^=]', t):\n            return False\n",
     "        if False:\n            return False\n", 'the reassignment rule dropped (an old len check covers a new slice)'),
    ("                        if v in ins and n != '0' and not slice_checked(code, lo, i, v, n):\n",
     "                        if v in ins and n != '0' and not True:\n", 'the slice check always passes'),
    ("                    if mw and read_from_input(code, lo, i, mw.group(1)):\n", "                    if False:\n", 'the shift kind dropped'),
    ("        if re.search(r'\\b' + re.escape(x) + r'\\s*[<>]=?|[<>]=?\\s*' + re.escape(x) + r'\\b', t) and '<<' not in t:\n            return False\n",
     "        if False:\n            return False\n", 'the compare-before-shift rule dropped'),
    ("                    if re.search(r'\\bpanic\\(', s):\n                        panic_sites.append(f'{f}:{i + 1}')\n",
     "                    if re.search(r'\\bpanic\\(', s) and not panic_sites:\n                        panic_sites.append(f'{f}:{i + 1}')\n",
     'only the first panic site booked'),
]


def main():
    src = SRC.read_text()
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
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
    print(f'r36a detector implicit-panic KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
