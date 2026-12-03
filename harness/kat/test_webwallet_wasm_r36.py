#!/usr/bin/env python3
"""test_webwallet_wasm_r36.py — KAT: the webwallet TX history call (R36 rft §7 B301, part of B362).

cmd/webwallet is a js/wasm-only package (`// +build js,wasm`): no native `go test` and no pipeline stage builds it, so
the R31 d2 defect (Show_Transfers got the literals "args[3].Bool()" / "args[4].Bool()" as sender / receiver and the
heights in the port slots; ParseUint errors dropped) stood since R19. This KAT runs the package's js-tagged tests as
GOOS=js GOARCH=wasm go test -exec $GOROOT/lib/wasm/go_js_wasm_exec (node runs the test binary), and plants each defect
back through `go test -overlay` (a mutated copy in a temp dir; the work tree is never edited).

  K1  TestR36WebwalletTxHistoryArgs: scid zero, flags in order, min/max heights in the height slots, ports 0, no
      sender / receiver filter, and a "success" message with the entries as JSON
  K2  TestR36WebwalletTxHistoryParseErrors: a bad min or max height is reported in error_message, the wallet is not read
Planted defects (each anchor occurs exactly once in cmd/webwallet/webwallet.go).
  python3 -I harness/kat/test_webwallet_wasm_r36.py      exit 0 all pass and all caught · 1 otherwise · 2 no node/wrapper
"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'cmd/webwallet/webwallet.go'
CALL = 'w.Show_Transfers(zeroscid, args[0].Bool(), args[1].Bool(), args[2].Bool(), min_height, max_height, "", "", 0, 0)'
MUTANTS = [
    (CALL, 'w.Show_Transfers(zeroscid, args[0].Bool(), args[1].Bool(), args[2].Bool(), 0, 0, "args[3].Bool()", '
           '"args[4].Bool()", min_height, max_height)', 'the R31 call restored (literal sender/receiver, heights as ports)'),
    (CALL, 'w.Show_Transfers(zeroscid, args[0].Bool(), args[1].Bool(), args[2].Bool(), min_height, max_height, '
           '"args[3].Bool()", "", 0, 0)', 'only the literal sender filter restored'),
    (CALL, 'w.Show_Transfers(zeroscid, args[0].Bool(), args[1].Bool(), args[2].Bool(), 0, 0, "", "", min_height, '
           'max_height)', 'only the heights moved back to the port slots'),
    ('	min_height, err := strconv.ParseUint(args[6].String(), 0, 64)\n	if err != nil {',
     '	min_height, err := strconv.ParseUint(args[6].String(), 0, 64)\n	if false {', 'the min_height ParseUint error dropped'),
    ('	max_height, err := strconv.ParseUint(args[7].String(), 0, 64)\n	if err != nil {',
     '	max_height, err := strconv.ParseUint(args[7].String(), 0, 64)\n	if false {', 'the max_height ParseUint error dropped'),
]


def go_test(overlay=None):
    goroot = subprocess.run(['go', 'env', 'GOROOT'], capture_output=True, text=True, cwd=ROOT, timeout=120).stdout.strip()
    wrapper = Path(goroot) / 'lib/wasm/go_js_wasm_exec'
    if not wrapper.exists():
        wrapper = Path(goroot) / 'misc/wasm/go_js_wasm_exec'
    env = dict(os.environ, GOOS='js', GOARCH='wasm')
    cmd = ['nice', '-n', '15', 'go', 'test', '-count=1', '-exec', str(wrapper), '-run', 'TestR36Webwallet']
    if overlay:
        cmd.append('-overlay=' + overlay)
    cmd.append('./cmd/webwallet/')
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, env=env, timeout=600)
    out = r.stdout + r.stderr
    return r.returncode, out


def main():
    if not shutil.which('node'):
        print('node is not installed: the wasm test binary cannot run')
        return 2
    rc, out = go_test()
    ok = rc == 0 and 'ok ' in out
    print(f"{'ok  ' if ok else 'FAIL'} K1+K2 GOOS=js go test ./cmd/webwallet {out.strip().splitlines()[-1] if out.strip() else ''}")
    if not ok:
        print(out[-2000:])
    src = SRC.read_text()
    tmp = Path(tempfile.mkdtemp(prefix='kat_webwallet_'))
    caught = 0
    try:
        for i, (a, b, why) in enumerate(MUTANTS):
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
                continue
            mf = tmp / f'm{i}.go'
            mf.write_text(src.replace(a, b))
            ov = tmp / f'm{i}.json'
            ov.write_text(json.dumps({'Replace': {str(SRC): str(mf)}}))
            mrc, mout = go_test(str(ov))
            built = '[build failed]' not in mout and 'setup failed' not in mout
            dead = mrc != 0 and built and '--- FAIL' in mout
            if not built:
                print(f'  INVALID (does not compile) {why}')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    good = ok and caught == len(MUTANTS)
    print(f'r36 webwallet wasm KATs: {int(ok)}/1 ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
