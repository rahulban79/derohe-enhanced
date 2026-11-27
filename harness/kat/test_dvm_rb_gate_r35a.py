#!/usr/bin/env python3
"""test_dvm_rb_gate_r35a.py — KAT: the DVM resource-bound gate (R35-P7; rft B346-B349, child GT-B149/GT-B150) reads
the newest census, fuzz and rolling-replay records and refuses every inconsistent or failing one
(harness/forensics/dvm_rb_gate_r35.py). Offline: the records are fakes written to a temp runtime dir.

  K1 three good records: PASS; the newest record of each kind is the one read
  K2 census: an error, a tip below 7,498,540, a flagged count that disagrees with the rows, a row carrying source
     text, a non-hex SCID, meta != with + without code: each FAIL
  K3 fuzz: an unclassified run, a hung run with no static class, an amplified run without a HEX chain, too few
     programs, counts that do not add up: each FAIL
  K4 replay: a mismatch, a fidelity failure, a window that starts before the R34 tip, a verification failure,
     NODE-SHARE missing: each FAIL
  K5 a missing record kind: FAIL
  K6 the committed records (harness/runtime) PASS
Planted defects: each check's key line dropped (see MUTANTS).
  python3 -I harness/kat/test_dvm_rb_gate_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import copy, importlib.util, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/dvm_rb_gate_r35.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_dvmrb_'))
SCID = 'ab' * 32

CENSUS = {'kind': 'dvm_census', 'topoheight': 7953661, 'sc_meta_keys': 5, 'contracts_with_code': 5,
          'contracts_without_code': 0, 'contracts_parsed': 4, 'contracts_parse_fail': 1, 's1_contracts': 1,
          'hexchain_contracts': 1, 'contracts_with_key_over_448': 1, 'empty_by_truncation_contracts': 1,
          'scid_byte_rule_violations': 0, 'sc_keys_over_2045': 0, 'census_digest': 'e3' * 32,
          'flagged': [{'scid': SCID, 'flags': ['dvms1', 'empty_by_truncation']}, {'scid': 'cd' * 32, 'flags': ['hexchain']},
                      {'scid': 'ef' * 32, 'flags': ['key_over_448']}, {'scid': '12' * 32, 'flags': ['parse_fail']}]}
FUZZ = {'kind': 'dvm_resource_fuzz', 'programs': 120, 'unclassified': 0,
        'counts': {'terminated': 100, 'hung': 18, 'amplified': 2, 'terminated/none': 100, 'hung/dvms1': 18,
                   'amplified/hexchain': 2}}
REPLAY = {'kind': 'r35_rolling_replay', 'from_parent_height': 7926395, 'first_height': 7926396, 'verify_failed': 0,
          'node_share_upper_r34': 0.035, 'mismatches': [], 'fidelity_failures': [],
          'counts': {'blocks_replayed': 3, 'block_end_identical': 3, 'fidelity_blocks_match_stored': 3, 'compared': 4,
                     'identical': 4, 'action_install': 1, 'action_call': 3}}


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kdvmrb_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def runtime(census=CENSUS, fuzz=FUZZ, replay=REPLAY, older=True):
    d = TMP / uuid.uuid4().hex[:8]
    d.mkdir()
    for prefix, rec in (('dvm_census_', census), ('dvm_resource_fuzz_', fuzz), ('r35_rolling_replay_', replay)):
        if rec is None:
            continue
        (d / f'{prefix}20261125T190000Z.json').write_text(json.dumps(rec))
        if older:  # an older, failing record must not be the one read
            (d / f'{prefix}20261101T000000Z.json').write_text(json.dumps({'kind': 'stale'}))
    return d


def bad(base, path, value):
    r = copy.deepcopy(base)
    cur = r
    for k in path[:-1]:
        cur = cur[k]
    if value is KeyError:
        cur.pop(path[-1], None)
    else:
        cur[path[-1]] = value
    return r


def kats(m):
    out = []
    g = m.gate(runtime())
    out.append(('K1', g['verdict'] == 'PASS' and g['checks']['census']['record'].startswith('dvm_census_20261125'), g))
    k2 = [bad(CENSUS, ['error'], 'refused: live store'), bad(CENSUS, ['topoheight'], 7000000),
          bad(CENSUS, ['s1_contracts'], 2), bad(CENSUS, ['flagged', 0, 'code'], 'Function X'),
          bad(CENSUS, ['flagged', 1, 'scid'], 'nothex'), bad(CENSUS, ['sc_meta_keys'], 6),
          bad(CENSUS, ['hexchain_contracts'], 0), bad(CENSUS, ['census_digest'], '')]
    r2 = [m.gate(runtime(census=c))['verdict'] for c in k2]
    out.append(('K2', r2 == ['FAIL'] * len(k2), r2))
    k3 = [bad(FUZZ, ['unclassified'], 1), bad(bad(FUZZ, ['counts', 'hung/dvms1'], 17), ['counts', 'hung/none'], 1),
          bad(bad(FUZZ, ['counts', 'amplified/hexchain'], 1), ['counts', 'amplified/dvms1'], 1),
          bad(bad(bad(FUZZ, ['programs'], 50), ['counts', 'terminated'], 30), ['counts', 'terminated/none'], 30),
          bad(FUZZ, ['counts', 'terminated'], 99)]
    r3 = [m.gate(runtime(fuzz=f))['verdict'] for f in k3]
    out.append(('K3', r3 == ['FAIL'] * len(k3), r3))
    k4 = [bad(REPLAY, ['counts', 'mismatched'], 1), bad(REPLAY, ['fidelity_failures'], ['h=1 tree=balance']),
          bad(bad(REPLAY, ['from_parent_height'], 7926000), ['first_height'], 7926001), bad(REPLAY, ['verify_failed'], 2),
          bad(REPLAY, ['node_share_upper_r34'], KeyError), bad(REPLAY, ['counts', 'identical'], 3)]
    r4 = [m.gate(runtime(replay=r))['verdict'] for r in k4]
    out.append(('K4', r4 == ['FAIL'] * len(k4), r4))
    r5 = [m.gate(runtime(census=None))['verdict'], m.gate(runtime(fuzz=None))['verdict'], m.gate(runtime(replay=None))['verdict']]
    out.append(('K5', r5 == ['FAIL'] * 3, r5))
    live = m.gate(ROOT / 'harness/runtime')
    out.append(('K6', live['verdict'] == 'PASS', {k: v['problems'] for k, v in live['checks'].items()}))
    return out


MUTANTS = [
    ("    if r.get('error'):\n        p.append(f\"census error: {r['error']}\")\n", "", 'census error ignored'),
    ("    if not isinstance(r.get('topoheight'), int) or r['topoheight'] < FLOOR:", "    if False:", 'pruned-height floor dropped'),
    ("        if seen[f] != r.get(k):", "        if False:", 'flag counts not cross-checked'),
    ("        if not isinstance(row, dict) or set(row) != {'scid', 'flags'}:", "        if not isinstance(row, dict):", 'source text in a row allowed'),
    ("        if not HEX64.match(str(row['scid'])):", "        if False:", 'SCID shape unchecked'),
    ("    if r.get('sc_meta_keys') != (r.get('contracts_with_code') or 0) + (r.get('contracts_without_code') or 0):", "    if False:", 'meta = with + without unchecked'),
    ("    if r.get('unclassified') != 0:", "    if False:", 'unclassified runs ignored'),
    ("        if outcome == 'hung' and not ({'dvms1', 'hexchain'} & set(static.split('+'))):", "        if False:", 'unclassified hang ignored'),
    ("        if outcome == 'amplified' and 'hexchain' not in static.split('+'):", "        if False:", 'unclassified amplification ignored'),
    ("    if (r.get('programs') or 0) < FUZZ_MIN:", "    if False:", 'program floor dropped'),
    ("    if sum(c.get(o, 0) for o in outcomes) != r.get('programs'):", "    if False:", 'fuzz sum unchecked'),
    ("    if c.get('mismatched', 0) or r.get('mismatches'):", "    if False:", 'replay mismatches ignored'),
    ("    if c.get('fidelity_blocks_differ_from_stored', 0) or r.get('fidelity_failures'):", "    if False:", 'fidelity failures ignored'),
    ("    if not isinstance(frm, int) or frm < R34_TIP:", "    if not isinstance(frm, int):", 'window start unchecked'),
    ("    if r.get('verify_failed', 0):", "    if False:", 'verification failures ignored'),
    ("    if not isinstance(ns, (int, float)) or not 0 <= ns <= 1:", "    if False:", 'NODE-SHARE unchecked'),
    ("    if c.get('identical', 0) != c.get('compared', 0):", "    if False:", 'identical != compared ignored'),
    ("    if not r.get('census_digest'):", "    if False:", 'census digest unchecked'),
    ("            out['checks'][name] = {'record': None, 'problems': [f'no {prefix}<ts>.json record']}\n", "            out['checks'][name] = {'record': None, 'problems': []}\n", 'missing record passes'),
    ("    return c[-1] if c else None\n", "    return c[0] if c else None\n", 'newest record not chosen (oldest read)'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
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
    print(f'r35a DVM resource-bound gate KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
