#!/usr/bin/env python3
"""test_dvm_amplify_r36a.py — KAT: the dvm-builtins detector classes output amplification (R36 rft §7 B346).
harness/intel/detectors.py detect_dvm_builtins, DVM_AMPLIFY_RX.

  A1  on a planted dvm/ tree: a builtin returning hex.EncodeToString of its string input with no size bound is an
      'amplification' finding anchored on the encoding line; sha256 (fixed 32-byte output) is not; a hash builtin
      that hex-encodes its fixed digest is not (the encoder must take the input itself); a hex builtin with a length
      bound is not
  A2  on this tree: the census classes hex amplification True and sha256 / sha3256 / keccak256 / hexdecode False; the
      one amplification finding is hex at its hex.EncodeToString line in dvm/dvm_functions.go (class only: no
      PoC text, the fix is consensus, D-21)
Planted defects: the kind removed, the input requirement dropped from DVM_AMPLIFY_RX (a digest encoder classed), the
size bound ignored.
  python3 -I harness/kat/test_dvm_amplify_r36a.py      exit 0 all pass and all caught · 1 otherwise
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

TABLE = '''package dvm

func init() {
	func_table["sha256"] = []func_data{func_data{Range: semver.MustParseRange(">=0.0.0"), ComputeCost: 25000, StorageCost: 0, PtrS: dvm_sha256}}
	func_table["hex"] = []func_data{func_data{Range: semver.MustParseRange(">=0.0.0"), ComputeCost: 10000, StorageCost: 0, PtrS: dvm_hex}}
	func_table["hexsha"] = []func_data{func_data{Range: semver.MustParseRange(">=0.0.0"), ComputeCost: 25000, StorageCost: 0, PtrS: dvm_hexsha}}
	func_table["hexcap"] = []func_data{func_data{Range: semver.MustParseRange(">=0.0.0"), ComputeCost: 10000, StorageCost: 0, PtrS: dvm_hexcap}}
}

func dvm_sha256(dvm *DVM_Interpreter, expr *ast.CallExpr) (handled bool, result string) {
	checkargscount(1, len(expr.Args))
	input_eval := dvm.eval(expr.Args[0])
	if _, ok := input_eval.(string); !ok {
		panic("input argument must be valid string")
	}
	hash := sha256.Sum256([]byte(input_eval.(string)))
	return true, string(hash[:])
}

func dvm_hex(dvm *DVM_Interpreter, expr *ast.CallExpr) (handled bool, result string) {
	checkargscount(1, len(expr.Args))
	input_eval := dvm.eval(expr.Args[0])
	if _, ok := input_eval.(string); !ok {
		panic("input argument must be valid string")
	}
	return true, hex.EncodeToString([]byte(input_eval.(string)))
}

func dvm_hexsha(dvm *DVM_Interpreter, expr *ast.CallExpr) (handled bool, result string) {
	checkargscount(1, len(expr.Args))
	input_eval := dvm.eval(expr.Args[0])
	if _, ok := input_eval.(string); !ok {
		panic("input argument must be valid string")
	}
	hash := sha256.Sum256([]byte(input_eval.(string)))
	return true, hex.EncodeToString(hash[:])
}

func dvm_hexcap(dvm *DVM_Interpreter, expr *ast.CallExpr) (handled bool, result string) {
	checkargscount(1, len(expr.Args))
	input_eval := dvm.eval(expr.Args[0])
	if _, ok := input_eval.(string); !ok {
		panic("input argument must be valid string")
	}
	if len(input_eval.(string)) > MAX_HEX_INPUT {
		panic("too long")
	}
	return true, hex.EncodeToString([]byte(input_eval.(string)))
}
'''


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kda_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(D):
    out = []
    r = R31.fixture({})
    R31.W(r, 'dvm/dvm_functions.go', TABLE)
    doc = D.run(r, 'dvm-builtins', rev='fixture', allow=None)
    amp = [(f['builtin'], f['line'], f['quote']) for f in doc['findings'] if f['kind'] == 'amplification']
    shutil.rmtree(r, ignore_errors=True)
    out.append(('A1', amp == [('hex', 26, 'return true, hex.EncodeToString([]byte(input_eval.(string)))')], amp))

    doc = D.run(ROOT, 'dvm-builtins', rev='tree', allow=None)
    cen = {c['builtin']: c.get('amplification') for c in doc['census'] if 'builtin' in c}
    amp = [f for f in doc['findings'] if f['kind'] == 'amplification']
    ok = (cen.get('hex') is True and all(cen.get(b) is False for b in ('sha256', 'sha3256', 'keccak256', 'hexdecode'))
          and len(amp) == 1 and amp[0]['builtin'] == 'hex' and amp[0]['file'] == 'dvm/dvm_functions.go'
          and 'hex.EncodeToString' in amp[0]['quote'] and sum(bool(v) for v in cen.values()) == 1)
    out.append(('A2', ok, {'amplifying': [b for b, v in cen.items() if v], 'finding': [(f['file'], f['line']) for f in amp]}))
    return out


MUTANTS = [
    ("        if amp and not size_bound:\n", "        if False:\n", 'the amplification kind removed'),
    ("(?:\\[\\]byte\\(\\s*)?\\w+\\.\\(string\\)')", "')", 'any encoder classed (the input requirement dropped)'),
    ("        if amp and not size_bound:\n", "        if amp:\n", 'the size bound ignored'),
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
    print(f'r36a dvm-amplification KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
