#!/usr/bin/env python3
"""test_gt_earn_gpu_r36.py — KAT: the earn job's miner may use the GPU and keeps the game tag (R36 GT-B181).

The user (2026-12-12): "why game earn miner cant run with gpu ? it should be able to run?". Until GT-B181 gt-dero-miner
refused --game-tag with --gpu: the GPU paths copied 12 random bytes over bytes 36..47 (half of the tag) and never applied
the tag. GT-B181 applies the tag in both GPU modes (gpu_prepare_work, split_next; Go test TestR36GPUGameTag) and the earn
job passes --gpu / --gpu-mode / --gpu-max / DERO_GSPLIT through.

  G1  without --gpu the slice argv is the R33 CPU argv (threads, cap, game tag) and carries no GPU flag
  G2  with --gpu the argv still carries the wallet's --game-tag and adds --gpu, --gpu-mode, --gpu-max
  G3  DERO_GSPLIT is set only with --gpu and --gsplit (else the environment is inherited: None)
  G4  source: miner.go no longer refuses --game-tag with --gpu; gpu_prepare_work applies the tag AFTER the random copy;
      split_next applies it after its random copy; the Go test TestR36GPUGameTag exists
Offline: no node, no wallet, no miner is started.
  python3 -I harness/kat/test_gt_earn_gpu_r36.py      exit 0 all pass and every planted defect caught · 1 otherwise
"""
import argparse, importlib.util, io, contextlib, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
EARN = ROOT / 'playbooks/gt_earn.py'
MINER = ROOT / 'cmd/dero-miner/miner.go'
GPUW = ROOT / 'cmd/dero-miner/gpu_worker.go'
GPUS = ROOT / 'cmd/dero-miner/gpu_split.go'
GOTEST = ROOT / 'cmd/dero-miner/r36_gpu_gametag_test.go'
ADDR = 'dero1-synthetic-kat-address'   # never decoded: pool_tag is stubbed in load()


def load(src=None):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    spec = importlib.util.spec_from_loader('gt_earn_kat', loader=None, origin=str(EARN))
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(EARN)
    with contextlib.redirect_stdout(io.StringIO()):
        exec(compile(src if src is not None else EARN.read_text(), str(EARN), 'exec'), m.__dict__)
    m.gtlib.pool_tag = lambda addr: 'a1b2c3d4e5f60718'   # the tag derivation has its own KATs; here only the argv is under test
    return m


def ns(**kw):
    d = dict(threads=20, cpu_max=100, gpu='', gpu_mode='split', gpu_max=100, gsplit='')
    d.update(kw)
    return argparse.Namespace(**d)


def kats(m, srcs):
    out = []
    tag = f'--game-tag={m.gtlib.pool_tag(ADDR)}'
    a1 = m.miner_argv(ns(), ADDR)
    out.append(('G1 CPU argv: threads, cap, game tag, no GPU flag',
                tag in a1 and '--mining-threads=20' in a1 and '--cpu-max=100' in a1 and not any(x.startswith('--gpu') for x in a1), a1))
    a2 = m.miner_argv(ns(gpu='/x/gpu_hash_sais', gpu_mode='split', gpu_max=90), ADDR)
    out.append(('G2 GPU argv keeps the game tag and adds the GPU flags',
                tag in a2 and '--gpu=/x/gpu_hash_sais' in a2 and '--gpu-mode=split' in a2 and '--gpu-max=90' in a2, a2))
    e0 = m.miner_env(ns(gsplit='8192,3,2'))
    e1 = m.miner_env(ns(gpu='/x/g', gsplit='8192,3,2'))
    e2 = m.miner_env(ns(gpu='/x/g'))
    out.append(('G3 DERO_GSPLIT only with --gpu and --gsplit', e0 is None and e2 is None and (e1 or {}).get('DERO_GSPLIT') == '8192,3,2',
                (e0, (e1 or {}).get('DERO_GSPLIT'), e2)))
    mg, gw, gs = srcs['miner'], srcs['gpuw'], srcs['gpus']
    i = gw.find('func gpu_prepare_work(')
    body = gw[i:gw.find('\n}', i)] if i >= 0 else ''
    j = gs.find('func split_next(')
    sbody = gs[j:gs.find('\n}', j)] if j >= 0 else ''
    ok4 = ('is CPU only and is not combined with --gpu' not in mg
           and 'apply_game_tag(work)' in body and body.find('copy(work[block.MINIBLOCK_SIZE-12:]') < body.find('apply_game_tag(work)')
           and 'gpu_prepare_work(&work, &w.random_buf)' in gw
           and 'apply_game_tag(&w.Blob)' in sbody and sbody.find('copy(w.Blob[block.MINIBLOCK_SIZE-12:]') < sbody.find('apply_game_tag(&w.Blob)')
           and GOTEST.exists() and 'func TestR36GPUGameTag(' in GOTEST.read_text())
    out.append(('G4 source: no refusal; both GPU modes tag after the random copy; Go test present', ok4, None))
    es = srcs.get('earn', EARN.read_text())
    starts = [ln for ln in es.splitlines() if 'gtlib.start_proc(run, f\'mainnet-miner-' in ln]
    out.append(('G5 every rotation slice (both miner start sites) is built by miner_argv, so --gpu reaches m1..m5',
                len(starts) == 2 and all('miner_argv(a, ' in ln and 'env=miner_env(a)' in ln for ln in starts)
                and es.count("str(gtlib.BIN / 'gt-dero-miner')") == 1, starts))
    return out


def srcs_now():
    return {'miner': MINER.read_text(), 'gpuw': GPUW.read_text(), 'gpus': GPUS.read_text()}


MUTANTS = [
    ('earn', "        argv += [f'--gpu={a.gpu}', f'--gpu-mode={a.gpu_mode}', f'--gpu-max={a.gpu_max}']",
     "        argv = [x for x in argv if not x.startswith('--game-tag')] + [f'--gpu={a.gpu}', f'--gpu-mode={a.gpu_mode}', f'--gpu-max={a.gpu_max}']",
     'G2: the GPU slice drops the game tag'),
    ('earn', "    if getattr(a, 'gpu', '') and getattr(a, 'gsplit', ''):", "    if getattr(a, 'gsplit', ''):", 'G3: DERO_GSPLIT without --gpu'),
    ('earn', "    if getattr(a, 'gpu', ''):\n        argv +=", "    if True:\n        argv +=", 'G1: GPU flags on a CPU-only slice'),
    ('miner', "\t\t// R36 GT-B181: --game-tag now combines with --gpu",
     "\t\tif g, _ := globals.Arguments[\"--gpu\"].(string); g != \"\" {\n\t\t\tlogger.Error(nil, \"--game-tag is CPU only and is not combined with --gpu\")\n\t\t\treturn\n\t\t}\n\t\t// R36 GT-B181: --game-tag now combines with --gpu",
     'G4: the R33 refusal back'),
    ('gpus', "\tapply_game_tag(&w.Blob) //", "\t_ = 0 //", 'G4: split mode without the tag'),
    ('earn', "        gtlib.start_proc(run, f'mainnet-miner-{n}', miner_argv(a, addrs[n]), env=miner_env(a))",
     "        gtlib.start_proc(run, f'mainnet-miner-{n}', [str(gtlib.BIN / 'gt-dero-miner'), f'--wallet-address={addrs[n]}', f'--game-tag={gtlib.pool_tag(addrs[n])}'])",
     'G5: the rotation slice built without miner_argv (CPU only for m2..m5)'),
]


def main():
    base = {'earn': EARN.read_text(), **srcs_now()}
    res = kats(load(), {**srcs_now(), 'earn': base['earn']})
    for name, ok, info in res:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ('' if ok else f'  {info}'))
    caught = 0
    for f, a, b, why in MUTANTS:
        if base[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({base[f].count(a)}x): {why}')
            continue
        mut = dict(base)
        mut[f] = base[f].replace(a, b)
        try:
            r = kats(load(mut['earn']), {**{k: mut[k] for k in ('miner', 'gpuw', 'gpus')}, 'earn': mut['earn']})
            hit = not all(ok for _, ok, _ in r)
        except Exception:
            hit = False                                    # a crash is not a catch
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 earn GPU KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
