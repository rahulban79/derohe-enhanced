#!/usr/bin/env python3
"""test_gt_outside_r34.py — R34 GT-B19 / GT-B26: the announcement draft and the gt_beacon content are generated from the
records (harness/gametheory/gt_announce.py), with the outreach rules applied (gametheory/research/r33_outreach.md OR-4,
OR-5, OR-7, OR-8; D-GT-49 claim gate). The OR-7 / OR-8 record fields themselves are KAT'd in test_gt_external_r34.py
EX9 / EX10. Offline: forged records in a temporary tree, no node.

  OA1 figures(): the newest pool record's epoch, proven blocks and proof-cost range, the audited epochs of every pool
      record, the census, K1 and the outside counts, each with its record and height range; the audit count from the
      rft's GT-A rows
  OA2 the beacon entries are exactly the figures' texts (the post and the beacon cannot disagree), keys <= 32 bytes,
      values <= 512, from <= upto
  OA3 OR-8: a suppressed aggregate (k < 5) appears as 'not published' and its value never appears in the draft or the
      beacon; a published one (k >= 5) shows its value
  OA4 rule_problems refuses: a forward-looking word (APY), a 64-hex id, an address, a home path, a value > 512 bytes,
      and a sentence the claim gate refuses; the clean draft passes
  OA5 main(): --check passes on what it wrote, fails (exit 3) when the draft is edited by hand, and a record without
      the OR-7 / OR-8 field is Missing (exit 2)
  OA6 wiring: regen_round TAIL_STEPS and the pipeline's S7 run gt_announce.py after gt_external.py; the committed draft
      carries the generated header (no hand-typed draft is left)
Planted defects (each must be caught by an assertion; a mutant that crashes the KAT itself is INVALID, not caught).

  python3 -I harness/kat/test_gt_outside_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, importlib.util, io, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'an': ROOT / 'harness/gametheory/gt_announce.py', 'rg': ROOT / 'harness/pipeline/regen_round.py',
       'fbv': ROOT / 'harness/pipeline/fix_build_verify.py'}


def load(text=None):
    spec = importlib.util.spec_from_file_location(f'an34_{uuid.uuid4().hex[:6]}', SRC['an'])
    m = importlib.util.module_from_spec(spec)
    exec(compile(text if text is not None else SRC['an'].read_text(), str(SRC['an']), 'exec'), m.__dict__)
    return m


def agg(name, k, v):
    pub = k >= 5
    return {'name': name, 'k': k, 'k_min': 5, 'published': pub, 'value': v if pub else None,
            'reason': f'k = {k} >= 5' if pub else f'suppressed: k = {k} < 5 distinct outside keys (OR-8)'}


def forge(d, k_mb=1):
    r = Path(d)
    rt = r / 'harness/runtime'
    rt.mkdir(parents=True)
    (r / 'gametheory').mkdir()
    (r / 'artifacts').mkdir()
    pool = lambda e, s, ok, fees: {'epoch': e, 'epochlen': 400, 'start_height': s, 'end_height': s + 320,
                                   'audit': {'ok': ok, 'proven': 7, 'proven_range': [s + 80, s + 150], 'burned': 4321},
                                   'proofs': [{'fee': f} for f in fees]}
    (rt / 'gt_pool_mainnet_20990101T000001.json').write_text(json.dumps(pool(100, 40000, True, [900, 950])))
    (rt / 'gt_pool_mainnet_20990102T000001.json').write_text(json.dumps(pool(101, 40400, False, [1000])))
    (rt / 'gt_pool_mainnet_20990103T000001.json').write_text(json.dumps(pool(103, 41200, True, [1700, 1650, 1800])))
    (rt / 'gt_pool_census_mainnet.json').write_text(json.dumps({'epochs': [101, 100, 103], 'miniblocks': 777, 'keyhashes': 21,
                                                                'top_share': 0.1234, 'threshold': 0.4, 'state': 'no alarm'}))
    (rt / 'gt_omv_mainnet.json').write_text(json.dumps({'height': 42000, 'kpis': {'K1': {'value': 0.3757, 'unit': '% of the block reward',
                                                                                         'blocks': 1738, 'round': 'R34'}}}))
    ext = {'height': 42010, 'summary': {'external_mat': 98765, 'externals': 6}, 'outside': {'counts': {'outside_accounts': 6, 'outside_actions': 9, 'outside_claims': 2,
                                                   'operator_keys_excluded': 5, 'opset_overlap': 0},
                                        'opset': {'size': 5, 'root_b64': 'Q' * 43, 'scheme': 's', 'salts': 'private'},
                                        'aggregates': [agg('outside miniblocks', k_mb, 98765), agg('MAT minted', 6, 4242)], 'k_min': 5}}
    (rt / 'gt_external_mainnet.json').write_text(json.dumps(ext))
    (r / 'artifacts/dero-game-theory-rft.md').write_text(
        '# x\n## 7. Backlog\n\n| ID | item | status | anchor |\n|---|---|---|---|\n| GT-A01 | a | FIXED 2026 | x |\n'
        '| GT-A02 | a | FIXED 2026 | x |\n| GT-A03 | a | OPEN | x |\n| GT-B1 | a | DONE | x |\n## 8. y\n')
    return r


def oa1(m):
    with tempfile.TemporaryDirectory() as d:
        F = m.figures(forge(d))
    ok = ('pool epoch 103: 7 blocks proven' in F['pool']['text'] and '1,650–1,800 atomic' in F['pool']['text']
          and (F['pool']['from'], F['pool']['upto']) == (41280, 41350) and F['pool']['record'].endswith('20990103T000001.json')
          and F['epochs']['text'].startswith('2 mainnet pool epochs') and '100, 103' in F['epochs']['text']
          and (F['epochs']['from'], F['epochs']['upto']) == (40000, 41520)
          and 'epochs 100–103: 777 verified miniblocks from 21 miner keys, the largest 12.3 %' in F['census']['text']
          and (F['census']['from'], F['census']['upto']) == (40000, 41599)
          and '0.3757 % of the block reward over 1,738 blocks of R34' in F['k1']['text']
          and 'outside accounts seen in our contracts: 6' in F['outside']['text'] and '4,321 atomic burned' in F['burned']['text']
          and F['audit']['text'].endswith('2 of 3 fixed, each with a regression test'))
    return ok, {k: v['text'][:70] for k, v in F.items()}


def oa2(m):
    with tempfile.TemporaryDirectory() as d:
        F = m.figures(forge(d))
    B = m.beacon(F)
    same = [b[1] for b in B] == [F[n]['text'] for _, n in m.BEACON_KEYS]
    lim = all(1 <= len(k.encode()) <= 32 and 1 <= len(v.encode()) <= 512 and 0 <= f <= u for k, v, f, u in B)
    return same and lim and len(B) == 7, f'{len(B)} entries, same text {same}, limits {lim}'


def oa3(m):
    with tempfile.TemporaryDirectory() as d:
        F = m.figures(forge(d, k_mb=4))
        F5 = m.figures(forge(Path(d) / 'b', k_mb=5))
    t, b = m.draft(F), json.dumps(m.beacon(F))
    t5 = m.draft(F5)
    ok = ('98765' not in t and '98,765' not in t and '98765' not in b and 'outside miniblocks: not published' in t
          and 'MAT minted: 4,242' in t and 'outside miniblocks: 98,765' in t5)
    return ok, f'suppressed hidden {"98,765" not in t}, published shown {"98,765" in t5}'


def oa4(m):
    with tempfile.TemporaryDirectory() as d:
        F = m.figures(forge(d))
    t, B = m.draft(F), m.beacon(F)
    gate = lambda s: (False, 'hashrate claim') if 'hashrate rose' in s else (True, '')
    clean = m.rule_problems(t, B, gate)
    planted = [m.rule_problems(t + '\nAPY 12 %.', B, gate), m.rule_problems(t + ' ' + 'ab' * 32, B, gate),
               m.rule_problems(t + ' dero1' + 'q' * 60, B, gate), m.rule_problems(t + ' ~/derohe-persist', B, gate),
               m.rule_problems(t, B + [['big', 'x' * 513, 1, 2]], gate), m.rule_problems(t + ' The network hashrate rose 4 %.', B, gate),
               m.rule_problems(t, B + [['k' * 33, 'v', 1, 2]], gate)]
    ok = clean == [] and all(planted)
    return ok, f'clean {clean}, planted refused {[bool(x) for x in planted]}'


def oa5(m):
    with tempfile.TemporaryDirectory() as d:
        r = forge(d)
        m._claim_ok = lambda root: None
        with contextlib.redirect_stdout(io.StringIO()):
            w = m.main(['--root', str(r)])
            c1 = m.main(['--root', str(r), '--check'])
            (r / m.DRAFT).write_text((r / m.DRAFT).read_text().replace('7 blocks', '9 blocks'))
            c2 = m.main(['--root', str(r), '--check'])
            x = json.loads((r / 'harness/runtime/gt_external_mainnet.json').read_text())
            x.pop('outside')
            (r / 'harness/runtime/gt_external_mainnet.json').write_text(json.dumps(x))
            c3 = m.main(['--root', str(r), '--check'])
    return (w, c1, c2, c3) == (0, 0, 3, 2), f'write {w}, check {c1}, hand edit {c2}, no OR field {c3}'


def oa6(m, texts):
    rg, fbv = texts['rg'], texts['fbv']
    i, j = rg.find("['harness/gametheory/gt_external.py']"), rg.find("['harness/gametheory/gt_announce.py']")
    k, l = fbv.find("[sys.executable, 'harness/gametheory/gt_external.py']"), fbv.find("[sys.executable, 'harness/gametheory/gt_announce.py']")
    draft = (ROOT / 'gametheory/ANNOUNCE_DRAFT.md').read_text()
    ok = 0 <= i < j and 0 <= k < l and 'Generated by `harness/gametheory/gt_announce.py`' in draft
    return ok, f'regen {i}<{j}, S7 {k}<{l}, generated header {"Generated by" in draft}'


def run(over=None):
    over = over or {}
    m = load(over.get('an'))
    texts = {k: over.get(k, SRC[k].read_text()) for k in ('rg', 'fbv')}
    res = []
    for n, f in (('OA1', oa1), ('OA2', oa2), ('OA3', oa3), ('OA4', oa4), ('OA5', oa5)):
        with contextlib.redirect_stdout(io.StringIO()):
            ok, d = f(load(over.get('an')) if n == 'OA5' else m)
        res.append((n, bool(ok), str(d)))
    ok, d = oa6(m, texts)
    res.append(('OA6', bool(ok), d))
    return res


MUTANTS = [
    ('an', "    prel, p = pr[-1]\n", "    prel, p = pr[0]\n", 'the draft reads the OLDEST pool record'),
    ('an', "    ok_epochs = sorted({r.get('epoch') for _, r in pr if (r.get('audit') or {}).get('ok') and r.get('epoch') is not None})",
     "    ok_epochs = sorted({r.get('epoch') for _, r in pr if r.get('epoch') is not None})", 'an epoch whose audit failed is announced as audited'),
    ('an', "    aggs = '; '.join(", "    aggs = f'raw total {ext.get(\"summary\", {}).get(\"external_mat\")}; ' + '; '.join(",
     'OR-8: a suppressed aggregate leaks its value'),
    ('an', "    return [[k, F[n]['text'], F[n]['from'], F[n]['upto']] for k, n in BEACON_KEYS]",
     "    return [[k, F[n]['text'].split(':')[0], F[n]['from'], F[n]['upto']] for k, n in BEACON_KEYS]", 'the beacon says less than the draft'),
    ('an', "FORWARD_RX = re.compile(r'\\b(?:APY|APR|", "FORWARD_RX = re.compile(r'\\b(?:", 'OR-5: an APY passes'),
    ('an', "PRIV_RX = (re.compile(r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{66})(?![0-9a-fA-F])'), ", "PRIV_RX = (",
     'a full 64-hex id passes'),
    ('an', "        if not (1 <= len(str(k).encode()) <= KEY_MAX and", "        if not (1 <= len(str(k).encode()) and", 'a beacon key over 32 bytes passes'),
    ('an', "            if not ok:\n                bad.append(f'hashrate claim refused", "            if False:\n                bad.append(f'hashrate claim refused",
     'the claim gate is not applied'),
    ('an', "    st = [l.split(' | ')[2] for l in sec.splitlines() if re.match(r'^\\| GT-A\\d+ \\|', l)]",
     "    st = [l.split(' | ')[2] for l in sec.splitlines() if re.match(r'^\\| GT-[AB]\\d+ \\|', l)]", 'the audit count includes backlog rows'),
    ('an', "        stale = [str(p.relative_to(root)) for p, want in ((d, text), (r, body)) if not p.exists() or p.read_text() != want]",
     "        stale = [str(p.relative_to(root)) for p, want in ((r, body),) if not p.exists() or p.read_text() != want]", 'a hand-edited draft passes --check'),
    ('rg', "            ['harness/gametheory/gt_announce.py'],", "            ['harness/gametheory/gt_status.py'],", 'regen never regenerates the draft'),
    ('fbv', "             [sys.executable, 'harness/gametheory/gt_announce.py'],\n", "", 'the pipeline never regenerates the draft'),
]


def main():
    res = run()
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d[:400]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        text = SRC[key].read_text()
        if text.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({text.count(a)}): {why}')
            continue
        try:
            r = run({key: text.replace(a, b)})
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception as e:                                   # noqa: BLE001 — a crash proves nothing
            dead, tag = False, f'INVALID ({type(e).__name__})'
        caught += dead
        print(f'  {tag} {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 gt-outside KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
