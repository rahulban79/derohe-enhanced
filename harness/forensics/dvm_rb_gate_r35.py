#!/usr/bin/env python3
"""dvm_rb_gate_r35.py — the gate of the DVM resource-bound class (R35 O-DVM-RB, R35-P7; rft rows B346-B349, child
GT-B149/GT-B150). It reads the newest record of each of the three measurements and checks that each one is
internally consistent and passes its own bar. Offline, read-only, no subprocess, no network.

  census  harness/runtime/dvm_census_<ts>.json        tools/forensics/dvmcensus on an APFS clone (B348)
          no error; clone tip >= the pruned height 7,498,540; sc_meta_keys = contracts with + without code; with code =
          parsed + parse failures; the class counts equal the flagged rows (dvms1, hexchain, key_over_448,
          key_over_2045, empty_by_truncation, scid_byte_rule); a flagged row is {scid (64 hex), flags} only (no source
          text); a census digest is present.
  fuzz    harness/runtime/dvm_resource_fuzz_<ts>.json  dvm:TestR35ResourceFuzz (B349)
          0 unclassified runs; at least FUZZ_MIN programs; every hung run carries a static class (dvms1 / hexchain),
          every amplified run a HEX chain; the outcome counts add up to the programs.
  replay  harness/runtime/r35_rolling_replay_<ts>.json blockchain:TestR35RollingReplay (B349 / GT-B150)
          the window starts right after the R34 replay's tip (from_parent_height 7,926,395 or later, first height =
          from + 1); 0 mismatches, 0 fidelity failures; every replayed block's end state identical and equal to the
          stored state; compared = installs + calls; 0 verification failures; NODE-SHARE present and in [0, 1].

  python3 -I harness/forensics/dvm_rb_gate_r35.py [--json out.json] [--runtime DIR]
  exit 0 PASS · 3 a check failed or a record is missing
"""
import argparse, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RUNTIME = ROOT / 'harness/runtime'
FLOOR = 7498540
R34_TIP = 7926395
FUZZ_MIN = 100
FLAGS = {'dvms1', 'hexchain', 'key_over_448', 'key_over_2045', 'empty_by_truncation', 'scid_byte_rule', 'parse_fail'}
COUNT_OF_FLAG = {'dvms1': 's1_contracts', 'hexchain': 'hexchain_contracts', 'key_over_448': 'contracts_with_key_over_448',
                 'empty_by_truncation': 'empty_by_truncation_contracts', 'scid_byte_rule': 'scid_byte_rule_violations',
                 'parse_fail': 'contracts_parse_fail'}
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def latest(runtime, prefix):
    """the newest record whose name is <prefix><UTC stamp>.json (stamps sort as text), or None."""
    c = sorted(p for p in Path(runtime).glob(prefix + '*.json') if re.fullmatch(re.escape(prefix) + r'\d{8}T\d{6}Z\.json', p.name))
    return c[-1] if c else None


def check_census(r):
    p = []
    if r.get('kind') != 'dvm_census':
        p.append('not a dvm_census record')
    if r.get('error'):
        p.append(f"census error: {r['error']}")
    if not isinstance(r.get('topoheight'), int) or r['topoheight'] < FLOOR:
        p.append(f"clone tip {r.get('topoheight')} below {FLOOR}")
    if r.get('sc_meta_keys') != (r.get('contracts_with_code') or 0) + (r.get('contracts_without_code') or 0):
        p.append('sc_meta_keys != contracts with + without code')
    if r.get('contracts_with_code') != (r.get('contracts_parsed') or 0) + (r.get('contracts_parse_fail') or 0):
        p.append('contracts with code != parsed + parse failures')
    if not r.get('census_digest'):
        p.append('no census digest')
    flagged = r.get('flagged')
    if not isinstance(flagged, list):
        return p + ['no flagged list']
    seen = {f: 0 for f in FLAGS}
    for row in flagged:
        if not isinstance(row, dict) or set(row) != {'scid', 'flags'}:
            p.append(f'flagged row is not {{scid, flags}}: {str(row)[:80]}')
            continue
        if not HEX64.match(str(row['scid'])):
            p.append(f"flagged scid is not 64 hex: {str(row['scid'])[:20]}")
        for f in row['flags']:
            if f not in FLAGS:
                p.append(f'unknown flag {f}')
            else:
                seen[f] += 1
    for f, k in COUNT_OF_FLAG.items():
        if seen[f] != r.get(k):
            p.append(f'{k} = {r.get(k)} but {seen[f]} rows flag {f}')
    if (r.get('sc_keys_over_2045') or 0) > 0 and seen['key_over_2045'] == 0:
        p.append('keys over 2,045 bytes counted but no contract flagged key_over_2045')
    return p


def check_fuzz(r):
    p = []
    if r.get('kind') != 'dvm_resource_fuzz':
        p.append('not a dvm_resource_fuzz record')
    c = r.get('counts') or {}
    if r.get('unclassified') != 0:
        p.append(f"unclassified runs: {r.get('unclassified')}")
    if (r.get('programs') or 0) < FUZZ_MIN:
        p.append(f"{r.get('programs')} programs, at least {FUZZ_MIN}")
    outcomes = ('terminated', 'hung', 'amplified', 'crashed')
    if sum(c.get(o, 0) for o in outcomes) != r.get('programs'):
        p.append('outcome counts do not add up to the programs')
    for k, v in c.items():
        if '/' not in k or not v:
            continue
        outcome, static = k.split('/', 1)
        if outcome == 'hung' and not ({'dvms1', 'hexchain'} & set(static.split('+'))):
            p.append(f'{v} hung run(s) without a static class ({static})')
        if outcome == 'amplified' and 'hexchain' not in static.split('+'):
            p.append(f'{v} amplified run(s) without a HEX chain ({static})')
        if outcome == 'crashed':
            p.append(f'{v} crashed run(s) ({static})')
    return p


def check_replay(r):
    p = []
    if r.get('kind') != 'r35_rolling_replay':
        p.append('not an r35_rolling_replay record')
    c = r.get('counts') or {}
    frm = r.get('from_parent_height')
    if not isinstance(frm, int) or frm < R34_TIP:
        p.append(f'window starts at parent {frm}, before the R34 replay tip {R34_TIP}')
    elif r.get('first_height') != frm + 1:
        p.append(f"first height {r.get('first_height')} != from + 1")
    if c.get('mismatched', 0) or r.get('mismatches'):
        p.append(f"mismatches: {c.get('mismatched', 0)}")
    if c.get('fidelity_blocks_differ_from_stored', 0) or r.get('fidelity_failures'):
        p.append('fidelity failures')
    blocks = c.get('blocks_replayed', 0)
    if c.get('block_end_identical', 0) != blocks or c.get('fidelity_blocks_match_stored', 0) != blocks:
        p.append('not every replayed block is end-identical and equal to the stored state')
    if c.get('compared', 0) != c.get('action_install', 0) + c.get('action_call', 0) + c.get('action_none', 0) + c.get('action_other', 0):
        p.append('compared != installs + calls')
    if c.get('identical', 0) != c.get('compared', 0):
        p.append('identical != compared')
    if r.get('verify_failed', 0):
        p.append(f"verification failures: {r.get('verify_failed')}")
    ns = r.get('node_share_upper_r34')
    if not isinstance(ns, (int, float)) or not 0 <= ns <= 1:
        p.append(f'NODE-SHARE missing or out of range: {ns}')
    return p


CHECKS = (('census', 'dvm_census_', check_census), ('fuzz', 'dvm_resource_fuzz_', check_fuzz),
          ('replay', 'r35_rolling_replay_', check_replay))


def gate(runtime=RUNTIME):
    out = {'gate': 'dvm-resource-bound (R35-P7)', 'checks': {}}
    for name, prefix, fn in CHECKS:
        path = latest(runtime, prefix)
        if path is None:
            out['checks'][name] = {'record': None, 'problems': [f'no {prefix}<ts>.json record']}
            continue
        try:
            rec = json.loads(Path(path).read_text())
        except (OSError, ValueError) as e:
            out['checks'][name] = {'record': path.name, 'problems': [f'unreadable: {e}']}
            continue
        out['checks'][name] = {'record': path.name, 'problems': fn(rec)}
    out['verdict'] = 'PASS' if all(not c['problems'] for c in out['checks'].values()) else 'FAIL'
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--json')
    ap.add_argument('--runtime', default=str(RUNTIME))
    a = ap.parse_args(argv)
    g = gate(Path(a.runtime))
    for name, c in g['checks'].items():
        print(f"{name:7s} {c['record']}: {'ok' if not c['problems'] else '; '.join(c['problems'])}")
    print(f"dvm resource-bound gate: {g['verdict']}")
    if a.json:
        Path(a.json).write_text(json.dumps(g, indent=1) + '\n')
    return 0 if g['verdict'] == 'PASS' else 3


if __name__ == '__main__':
    sys.exit(main())
