#!/usr/bin/env python3
"""gt_watch.py — the GT-B60 challenge watcher (R34 WS2; makes MAT safe to value: every outside gt_attest claim is
checked against the block headers, a definite over-claim is challenged inside the window).

Every poll (at most every 100 blocks; default 50) it reads the live gt_attest storage (DERO.GetSC, read-only), lists the
claims whose claimant key is not ours (ours = the pool tag_<tag> values of m1..m5 and every contract owner, as
harness/gametheory/gt_external.py), counts the claimant's NORMAL and FINAL miniblocks in [from, upto] from the headers
(gt_external.chain_counts; scanned once per claim, kept in the record) and applies the rule as code
(gt_external.b60_rule, gametheory/contracts/README.md §10a; R34c: GT-B60 SETTLED, k counts NORMAL miniblocks only):
  ok          k <= normal                              never challenged
  unresolved  ... <= normal + unknown slots            never challenged (an unresolved slot may be the key's)
  final-band  ... <= normal + final + unknown          v3 and older only (no rule stated at claim time): an over-claim
                                                       under the rule, reported, never challenged (grandfathered)
  over-claim  above (v4: every k > normal + unknown)   Challenge(i) with the claim's cb from one of our wallets, while
                                                       height <= claim height + window and the claim is open (s <= 1)
So a challenge is never false. R34c v4 (storage ver = 4): a challenger's due is PULLED after Finalize
(ClaimChallenger); the watcher pulls every due of our challenges ('pull' action, same --mainnet-confirm gate). Coverage KPI c = outside claims checked / outside
claims; MAT gets no DERO value (H9 deferred) until c is measured near 1 (gt_omv_mainnet.json payout.h9).
Sending a Challenge spends real DERO on mainnet: it runs only with --mainnet-confirm (the user's flag, D-GT-1); without
it the watcher records 'challenge due' and a user_action_required event and sends nothing. Every poll is a 'watch_poll'
event in <GT_HOME>/runs/<run-id>/events.jsonl: the stallwatch work file (the height moved = real work).

  python3 -I playbooks/gt_watch.py --once                         one read-only poll of the mainnet attest (no send)
  python3 -I playbooks/gt_watch.py --follow --every 50 [--mainnet-confirm --wallets m2,m3]
  python3 -I playbooks/gt_watch.py --drill                        the sim drill: planted claims -> rule -> the decision
                                                                  executed on gt_attest v3 in the DVM (go test
                                                                  ./dvm -run TestR34WatchDrill); an over-claim must end
                                                                  rejected (challenge upheld), no false challenge
  python3 -I playbooks/gt_watch.py --check [--out FILE]           the record check (KIT / pipeline)
R34 GT-B95: --daemon host:port (repeatable; mainnet default node 1 127.0.0.1:10102 + node 2 127.0.0.1:20102, the first is
polled and sends): every poll also reads the attest storage at ONE pinned topoheight on each daemon (min tips - 8,
refused below the max of the node floors) and alarms on any difference ('node-disagreement', field names only) or an
unreadable node ('node-unreadable'); the record's `nodes` names the read point and the result.
under stallwatch (a long --follow):
  python3 -I harness/kit/stallwatch.py --match 'gt_watch.py --follow' --cmd-file CMD \
      --work <GT_HOME>/runs/r34-watch-mainnet/events.jsonl --stall-s 3600 --log <log>
exit 0 ok · 2 node unreachable and no record · 3 check / drill failed · 5 a challenge is due and needs --mainnet-confirm ·
1 error.
"""
import argparse, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'harness' / 'gametheory'))
import gt_external as gx  # noqa: E402

ROOT = gx.ROOT
RT = gx.RT
MAX_EVERY = 100
DEFAULT_RUN = 'r34-mainnet-v3'           # the run whose state.json names the live v3 gt_attest
# R36 GT-B144: every installed gt_attest generation is watched (v3 and v4); a run without a state is skipped
DEFAULT_RUNS = 'r34-mainnet-v3,r34e-mainnet-v4'
B60_DECISIONS = ('ok', 'unresolved', 'final-band', 'over-claim')   # gt_external.b60_rule (None = unchecked)
DRILL_OUT = RT / 'gt_watch_drill_sim.json'
DRILL_OUT_V4 = RT / 'gt_watch_drill_v4_sim.json'


def out_path(network):
    return RT / f'gt_watch_{network}.json'


# ───────────────────────────── pure ─────────────────────────────
def outside_claims(sv, ours):
    """[{i, key, k, from, upto, h, s, nx, cb}] of every claim in gt_attest storage whose claimant key is not ours. Pure."""
    out = []
    for i in range(gx.iv(sv.get('nc')) or 0):
        p = f'c{i}'
        v = str(sv.get(p + 'm', ''))
        if not gx.KEY_RX.fullmatch(v) or v in ours:
            continue
        out.append({'i': i, 'key': v, 'k': gx.iv(sv.get(p + 'k')), 'from': gx.iv(sv.get(p + 'f')), 'upto': gx.iv(sv.get(p + 'u')),
                    'h': gx.iv(sv.get(p + 'h')), 's': gx.iv(sv.get(p + 's')), 'nx': gx.iv(sv.get(p + 'nx')) or 0,
                    'cb': gx.iv(sv.get(p + 'cb'))})
    return out


def ours_challenged(sv, i, ours):
    """True when one of our keys already challenged claim i (c<i>x<n> values). Pure."""
    return any(str(sv.get(f'c{i}x{n}', '')) in ours for n in range(gx.iv(sv.get(f'c{i}nx')) or 0))


def plan(claims, checks, height, window, sv=None, ours=()):
    """the action per outside claim: (row, action) with action in 'challenge', 'none', 'too late', 'already challenged',
    'settled', 'unchecked'. A challenge only for a DEFINITE over-claim (b60_rule) of an open claim inside the window.
    checks = {i: chain counts}. Pure."""
    rows = []
    for c in claims:
        cc = checks.get(c['i'])
        if cc is None:
            rows.append(dict(c, decision=None, action='unchecked'))
            continue
        d = gx.b60_rule(c['k'], cc, gx.iv((sv or {}).get('ver')))
        r = dict(c, decision=d['decision'], normal=d['normal'], final=d['final'], unknown=d['unknown'])
        if not d['challenge']:
            r['action'] = 'none'
        elif (c['s'] or 0) > 1:
            r['action'] = 'settled'
        elif height > (c['h'] or 0) + window:
            r['action'] = 'too late'
        elif sv is not None and ours_challenged(sv, c['i'], ours):
            r['action'] = 'already challenged'
        else:
            r['action'] = 'challenge'
        rows.append(r)
    return rows


def pulls_due(sv, ours):
    """R34c v4 (GT-B43, pull-paid challengers): [(claim i, our key)] of every settled claim (s >= 2) one of our keys
    challenged and has not pulled yet (no c<i>xp<signer> key; the storage name carries the raw signer, so the record of
    pulls is kept by the watcher: run state 'pulled'). v3 pays challengers inside Finalize: nothing is due. Pure."""
    if (gx.iv(sv.get('ver')) or 0) < 4:
        return []
    out = []
    for i in range(gx.iv(sv.get('nc')) or 0):
        if (gx.iv(sv.get(f'c{i}s')) or 0) < 2:
            continue
        for n in range(gx.iv(sv.get(f'c{i}nx')) or 0):
            v = str(sv.get(f'c{i}x{n}', ''))
            if v in ours:
                out.append((i, v))
    return out


NX_ALERT = 8      # AUD-ATT4-R1-03: more challengers than this on one claim dilutes the split (report it)
TIE_ALERT = 2     # AUD-ATT4-R1-06: this many undecided generations of one range = a forced-tie war (report it)


def alerts(sv, nx_max=NX_ALERT, tie_max=TIE_ALERT):
    """[{claim, kind, n, ...}] of the gt_attest storage: 'many-challengers' (nx > nx_max: Sybil dilution of the
    challenger split, AUD-ATT4-R1-03; on v4 the first challenge block keeps xf), 'shared-first-block' (v4 n0 > 1: more
    than one challenge executed in the first challenge block, so the reserve xf is shared and a fee-priority front-run
    may have taken part of it, AUD-ATT4-R2-01) and 'repeated-ties' (>= tie_max undecided
    claims of the same claimant and range: more honest juror stake breaks the tie, AUD-ATT4-R1-06). No key in the
    output. Pure."""
    out, ties = [], {}
    for i in range(gx.iv(sv.get('nc')) or 0):
        p = f'c{i}'
        nx = gx.iv(sv.get(p + 'nx')) or 0
        if nx > nx_max:
            out.append({'claim': p, 'kind': 'many-challengers', 'n': nx})
        n0 = gx.iv(sv.get(p + 'n0')) or 0
        if n0 > 1:
            out.append({'claim': p, 'kind': 'shared-first-block', 'n': n0})
        if gx.iv(sv.get(p + 's')) == 4:
            ties.setdefault((str(sv.get(p + 'm', '')), gx.iv(sv.get(p + 'f')), gx.iv(sv.get(p + 'u')), gx.iv(sv.get(p + 'k'))), []).append(p)
    for cl in ties.values():
        if len(cl) >= tie_max:
            out.append({'claim': cl[-1], 'kind': 'repeated-ties', 'n': len(cl), 'claims': cl})
    return out


def cross_attested(sv, other_sv, other_tag):
    """AUD-ATT4-R1-01: [{claim, kind, other, overlap}] of the claims in sv whose claimant also claimed an overlapping
    range in another gt_attest deployment (other_sv; other_tag = its 12-hex prefix), both not rejected (s != 3).
    Each deployment's MAT is its own asset (per SCID): such a range is attested twice, never one MAT counted twice;
    it is reported, never challenged (both claims may be true). Pure."""
    mine = {}
    for j in range(gx.iv(other_sv.get('nc')) or 0):
        q = f'c{j}'
        if gx.iv(other_sv.get(q + 's')) == 3:
            continue
        mine.setdefault(str(other_sv.get(q + 'm', '')), []).append((j, gx.iv(other_sv.get(q + 'f')), gx.iv(other_sv.get(q + 'u'))))
    out = []
    for i in range(gx.iv(sv.get('nc')) or 0):
        p = f'c{i}'
        if gx.iv(sv.get(p + 's')) == 3:
            continue
        f, u = gx.iv(sv.get(p + 'f')), gx.iv(sv.get(p + 'u'))
        for j, f2, u2 in mine.get(str(sv.get(p + 'm', '')), []):
            if None not in (f, u, f2, u2) and max(f, f2) <= min(u, u2):
                out.append({'claim': p, 'kind': 'cross-deployment', 'other': f'{other_tag}:c{j}', 'overlap': [max(f, f2), min(u, u2)]})
    return out


NODE2_DAEMON = '127.0.0.1:20102'      # R34 GT-B95: node 2's read-only RPC (its own peers: an eclipse of node 1 shows here)
NODE_ALERTS = ('node-disagreement', 'node-unreadable')
TESTNET_NODE1_DAEMON = '127.0.0.1:47512'   # R35 GT-B134: the testnet's second node (gtlib.SECOND_DAEMON['testnet'])


def daemons_of(a, networks):
    """R34 GT-B95: the daemons the watcher reads (host:port, the first is the one it polls and sends through): --daemon
    (repeatable) when given, else mainnet node 1 + node 2, else the network's daemon. Pure."""
    ds = list(getattr(a, 'daemon', None) or [])
    if not ds:
        second = {'mainnet': NODE2_DAEMON, 'testnet': TESTNET_NODE1_DAEMON}.get(a.network)   # R35 GT-B134: testnet node1
        ds = [networks[a.network]['daemon']] + ([second] if second else [])
    out = []
    for d in ds:
        if d not in out:
            out.append(d)
    return out


def nodes_agree(daemons, scid, call, PA=None):
    """R34 GT-B95: the attest state (DERO.GetSC variables + balance) read on every daemon at ONE pinned topoheight
    (pool_audit.shared_read_at: min(tips) - 8, refused below the max of the node floors or when the nodes name
    different blocks there). Returns ({'daemons', 'read_at', 'match', 'diff_n', 'fields'}, alerts): any difference is
    a 'node-disagreement' alert (field NAMES only, never a value: a claimant key never enters the record), an
    unreadable or refused node a 'node-unreadable' alert. call(hostport, method, params). Pure apart from call."""
    if PA is None:
        import pool_audit as PA       # harness/gametheory is on sys.path (above)
    urls = list(daemons)
    if len(urls) < 2:
        return {'daemons': len(urls), 'match': None, 'note': 'one daemon: no second observation point'}, []
    try:
        at = PA.shared_read_at(urls, call)
        reads = []
        for u in urls:
            r = call(u, 'DERO.GetSC', {'scid': scid, 'code': False, 'variables': True, 'topoheight': int(at['topoheight'])}) or {}
            reads.append({'stringkeys': r.get('stringkeys') or {}, 'balance': r.get('balance')})
    except Exception as ex:  # noqa: BLE001 — a node the watcher cannot read is itself an alarm, never a silent pass
        why = PA._short(f'{type(ex).__name__}: {ex}')[:240]
        return ({'daemons': len(urls), 'match': None, 'refused': why},
                [{'claim': '*', 'kind': 'node-unreadable', 'n': len(urls), 'why': why}])
    fields = set()
    for x in reads[1:]:
        fields |= {d['field'] for d in PA.field_diff(reads[0], x)}
    fields = sorted(PA._short(f) for f in fields)
    info = {'daemons': len(urls), 'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')},
            'match': not fields, 'diff_n': len(fields), 'fields': fields[:50]}
    al = [] if not fields else [{'claim': '*', 'kind': 'node-disagreement', 'n': len(fields), 'fields': fields[:20],
                                 'topoheight': at['topoheight']}]
    return info, al


def coverage(rows):
    """c = outside claims checked / outside claims (None with no outside claim). Pure."""
    if not rows:
        return None
    return round(sum(1 for r in rows if r.get('decision') is not None) / len(rows), 4)


def poll_due(last_h, h, every):
    """True when a new poll is due (the chain moved >= every blocks, every <= 100). Pure."""
    if every > MAX_EVERY or every < 1:
        raise ValueError(f'--every must be 1..{MAX_EVERY}')
    return last_h is None or h - last_h >= every


def public_row(r, labels):
    """the record row of one claim: label, never key or address. Pure."""
    return {'claim': f'c{r["i"]}', 'label': labels.get(gx.kid(r['key']), 'unlabelled outsider'), 'k': r['k'], 'from_h': r['from'],
            'upto_h': r['upto'], 'claim_h': r['h'], 'status': gx.STATUS.get(r['s'], str(r['s'])), 'normal': r.get('normal'),
            'final': r.get('final'), 'unknown': r.get('unknown'), 'decision': r.get('decision'), 'action': r.get('action')}


def check(rec):
    bad = []
    blob = json.dumps(rec)
    if re.search(r'(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{66})(?![0-9a-f])', blob) or re.search(r'\bde[rt]o1[0-9a-z]{50,}', blob) or '/Users/' in blob:
        bad.append('a full id or key, an address or a local path in the record')
    rows = rec.get('rows', [])
    for r in rows:
        if r.get('action') == 'challenge' and r.get('decision') != 'over-claim':
            bad.append(f'{r.get("claim")}: a challenge on a claim that is not a definite over-claim')
        if r.get('decision') == 'over-claim' and r.get('action') == 'none':
            bad.append(f'{r.get("claim")}: a definite over-claim the watcher left alone')
    if rec.get('coverage') != coverage([{'decision': r.get('decision')} for r in rows]):
        bad.append('coverage != checked / outside claims')
    for x in rec.get('alerts', []) or []:
        if x.get('kind') not in ('many-challengers', 'shared-first-block', 'repeated-ties', 'cross-deployment', 'challenge-capital'):
            if x.get('kind') not in NODE_ALERTS:          # R34 GT-B95: the two-node alarms
                bad.append(f'{x.get("claim")}: unknown alert kind {x.get("kind")}')
    if rec.get('every', 0) > MAX_EVERY:
        bad.append(f'poll interval above {MAX_EVERY} blocks')
    claims = [r.get('claim') for r in rows]
    if len(claims) != len(set(claims)):
        bad.append('two rows name the same claim (claims of different gt_attest generations must be told apart)')
    return bad


def check_record(rec):
    """R36 GT-B144: --check of a written record: check(), every decision in the b60_rule vocabulary (a pre-R34c
    'ambiguous' is refused) and its two-node read point ('nodes'), which every poll since GT-B95 writes (gt_fresh
    watch_vocab refuses the same). The writer runs check_record on every new record too. Pure."""
    bad = check(rec)
    for r in rec.get('rows', []):                      # the rule's vocabulary (gt_fresh watch_vocab agrees)
        if r.get('decision') is not None and r.get('decision') not in B60_DECISIONS:
            bad.append(f"{r.get('claim')}: decision {r.get('decision')!r} is not a b60_rule decision")
    return bad + ([] if 'nodes' in rec else ["no 'nodes' read point (a pre-GT-B95 single-node poll)"])


def claim_label(i, ver, first):
    """R36 GT-B144: the record name of claim i: 'c<i>' on the first (v3) generation, as before (gt_omv b60 names its
    claims so), '<v<ver> or g<n>>:c<i>' on every other generation. Pure."""
    return f'c{i}' if first else f'{ver}:c{i}'


def combine(gens):
    """R36 GT-B144: one record body from the polls of every watched gt_attest generation. gens = [{'scid12', 'ver',
    'run', 'rows', 'nodes', 'alerts', 'sent', 'window'}] (rows already public, claims named 'c<i>'). Returns rows (each
    with 'attest' = scid12 and a claim label unique across generations), the per-generation summary, the first
    generation's 'nodes' plus 'nodes_by_attest', and the alerts. Pure."""
    rows, att, by, al = [], [], [], []
    for n, g in enumerate(gens):
        tag = f"v{g['ver']}" if g.get('ver') else f'g{n}'
        for r in g['rows']:
            r = dict(r, attest=g['scid12'])
            r['claim'] = claim_label(str(r['claim'])[1:], tag, n == 0)
            rows.append(r)
        att.append({'run': g['run'], 'attest_scid': g['scid12'], 'ver': g.get('ver'), 'outside_claims': len(g['rows']),
                    'checked': sum(1 for r in g['rows'] if r.get('decision')), 'coverage': coverage(g['rows'])})
        by.append({'attest_scid': g['scid12'], **(g.get('nodes') or {})})
        al += [dict(x, attest=g['scid12']) for x in g.get('alerts') or []]
    return rows, att, (gens[0].get('nodes') if gens else None), by, al


# ───────────────────────────── drill (DVM) ─────────────────────────────
def drill_scenario(normal=18, final=2, base=1000, ver=None):
    """three planted claims of one key with `normal` + `final` miniblocks in each range: honest (k = normal), final-band
    (k = normal + final, the external #1 shape), over-claim (k = normal + final + 3). The watcher's rule makes each
    decision for the contract version: v3 (ver None) grandfathers the final band, v4 (ver 4) challenges it. Pure."""
    cc = {'normal': normal, 'final': final, 'unknown': 0, 'blocks': 50}
    out = []
    for j, (name, k) in enumerate((('honest', normal), ('final-band', normal + final), ('over-claim', normal + final + 3))):
        h = base * (j + 1)
        d = gx.b60_rule(k, cc, ver)
        out.append({'name': name, 'k': k, 'from': h - 50, 'upto': h - 1, 'h': h, 'decision': d['decision'],
                    'challenge': d['challenge'], 'juror_reject': d['decision'] == 'over-claim'})
    return out


def drill_verdict(scn, res):
    """ok when every challenged over-claim ended rejected (3, nothing minted) and every unchallenged claim finalized (2).
    Pure."""
    by = {r['name']: r for r in res.get('claims', [])}
    rows, ok = [], True
    for c in scn:
        r = by.get(c['name'])
        want = 3 if c['challenge'] else 2
        good = r is not None and r['status'] == want and (r['minted_delta'] == 0) == c['challenge']
        ok &= good
        rows.append({'claim': c['name'], 'k': c['k'], 'decision': c['decision'], 'challenged': c['challenge'],
                     'status': None if r is None else gx.STATUS.get(r['status']), 'minted': None if r is None else r['minted_delta'],
                     'ok': good})
    upheld = any(c['challenge'] and by.get(c['name'], {}).get('status') == 3 for c in scn)
    false_ch = sum(1 for c in scn if c['challenge'] and c['decision'] != 'over-claim')
    return {'ok': ok and upheld and false_ch == 0, 'upheld_challenge': upheld, 'false_challenges': false_ch, 'rows': rows}


def run_drill(out, version=3):
    ver = 4 if version >= 4 else None
    scn = drill_scenario(ver=ver)
    test = '^TestR34WatchDrillV4$' if version >= 4 else '^TestR34WatchDrill$'
    with tempfile.TemporaryDirectory(prefix='gtwatch-drill-') as d:
        fi, fo = Path(d) / 'in.json', Path(d) / 'out.json'
        fi.write_text(json.dumps({'claims': scn}))
        env = dict(os.environ, GT_WATCH_DRILL_IN=str(fi), GT_WATCH_DRILL_OUT=str(fo))
        p = subprocess.run(['nice', '-n', '15', 'go', 'test', './dvm', '-run', test, '-count=1', '-timeout', '900s'], cwd=ROOT,
                           env=env, capture_output=True, text=True, timeout=1200)
        res = json.loads(fo.read_text()) if fo.exists() else {}
    v = drill_verdict(scn, res)
    src = 'r34/gt_attest_v4.bas (v4: the rule stated, the final band challenged, the challenger pulls)' if version >= 4 else 'gt_attest v3'
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'sim (DVM world: dvm/r34_ws2_drill_test.go'
           + (', dvm/r34_attest_v4_test.go)' if version >= 4 else ')'), 'attest_version': version,
           'rule': 'gt_external.b60_rule (GT-B60 settled: normal miniblocks only)', 'go_test_ok': p.returncode == 0, **v,
           'note': f'planted claims of one key with 18 normal + 2 final miniblocks per range; the watcher decides, {src} '
                   'executes: every challenged over-claim must be rejected by honest jurors (challenge upheld)'}
    rec['ok'] = rec['ok'] and rec['go_test_ok']
    Path(out).write_text(json.dumps(rec, indent=1) + '\n')
    print(f"drill: {'PASS' if rec['ok'] else 'FAIL'} upheld={v['upheld_challenge']} false_challenges={v['false_challenges']} "
          + ' '.join(f"{r['claim']}:{r['decision']}->{r['status']}" for r in v['rows']))
    if p.returncode != 0:
        print(p.stdout[-1500:] + p.stderr[-800:])
    return 0 if rec['ok'] else 3


# ───────────────────────────── live ─────────────────────────────
def attest_scid(gt_home, run):
    s = json.loads((Path(gt_home) / 'runs' / run / 'state.json').read_text())
    sc = (s.get('scids') or {}).get('attest')
    if not re.fullmatch(r'[0-9a-f]{64}', str(sc)):
        raise RuntimeError(f'run {run}: no attest SCID')
    return sc


def our_keys(url, gt_home):
    dirs = gx.record_dirs(gt_home)
    inv, _ = gx.inventory(gt_home, dirs)
    tags = gx.our_tags(dirs, gt_home)
    ours = set()
    for c in inv:
        if c['name'] not in ('pool', 'attest'):
            continue
        sv = gx.rpc(url, 'DERO.GetSC', {'scid': c['scid'], 'code': False, 'variables': True}).get('stringkeys') or {}
        if gx.KEY_RX.fullmatch(str(sv.get('owner', ''))):
            ours.add(str(sv['owner']))
        if c['name'] == 'pool':
            for t in tags.values():
                v = str(sv.get(f'tag_{t}', ''))
                if gx.KEY_RX.fullmatch(v):
                    ours.add(v)
    return ours


def capital_alerts(rows, free):
    """AUD-ATT4-R5-01: [{claim, kind: 'challenge-capital', cb, need, free}] for every claim our plan must challenge
    ('challenge' action) whose deposit no longer fits the watcher key's free DERO. One challenge needs exactly
    cb = k * bond from ONE key (Challenge line 70; no partial or pooled deposit), v4 bounds cb by maxcb per claim, and the
    challenges of one poll are cumulative (need = the running sum of cb in claim order). free = the watcher key's free
    balance in atomic units (--free-atomic); None or < 0 = unknown, no alert. No key in the output. Pure."""
    if free is None or free < 0:
        return []
    out, need = [], 0
    for r in rows:
        if r.get('action') != 'challenge':
            continue
        need += int(r.get('cb') or 0)
        if need > free:
            out.append({'claim': f'c{r["i"]}', 'kind': 'challenge-capital', 'cb': int(r.get('cb') or 0), 'need': need, 'free': int(free)})
    return out


class Sender:
    """the Challenge path through gt_cycle.Cycle (served wallet, gas estimate, wait until final, fee recorded); built
    only when a challenge is due and allowed."""

    def __init__(self, a, scid):
        import gt_cycle  # noqa: E402
        ns = argparse.Namespace(network=a.network, run_id=a.run_id, wallets=a.wallets, fast=False, mainnet_confirm=a.mainnet_confirm,
                                plan=None, fast_confirm=False)
        self.cyc = gt_cycle.Cycle(ns)
        self.cyc.run.state['scids']['attest'] = scid
        self.cyc.run.save()
        self.cyc.serve()
        self.gt = gt_cycle

    def challenge(self, i, cb):
        n = self.cyc.names[0]
        return self.cyc.call(n, 'attest', 'Challenge', [self.gt.arg_u('i', i)], dero=cb)

    def pull(self, i):
        """R34c v4: ClaimChallenger(i) from the challenging wallet (no deposit)."""
        n = self.cyc.names[0]
        return self.cyc.call(n, 'attest', 'ClaimChallenger', [self.gt.arg_u('i', i)])


def tip_read(url, gtlib, rpc=None):
    """R34 GT-B93: the main loop's poll-due GetInfo (it only decides WHEN to poll): through gtlib.rpc_read (node 1, then
    node 2 on an error; logged) when url is node 1's default endpoint, else url alone. Never used inside poll(), whose
    reads feed a Challenge send and stay pinned to url."""
    if url == f'http://{gtlib.READ_NODES[0]}/json_rpc':
        return gtlib.rpc_read('DERO.GetInfo', None, rpc=rpc)
    return (rpc or (lambda hp, m, p: gx.rpc(f'http://{hp}/json_rpc', m, p)))(url.replace('http://', '').replace('/json_rpc', ''), 'DERO.GetInfo', None)


def poll(a, run, url, scid, ours, labels, prev_checks, sender_box, cross=()):
    """one watcher poll. R34 GT-B93: it can send (Challenge / ClaimChallenger), so it runs as one gtlib.send_sequence:
    a failover read (gtlib.rpc_read) is refused anywhere inside it; its reads go to url only."""
    import gtlib  # noqa: E402 (playbooks/ is on sys.path)
    with gtlib.send_sequence('gt_watch.poll'):
        return _poll(a, run, url, scid, ours, labels, prev_checks, sender_box, cross)


def _poll(a, run, url, scid, ours, labels, prev_checks, sender_box, cross=()):
    h = int(gx.rpc(url, 'DERO.GetInfo')['height'])
    r = gx.rpc(url, 'DERO.GetSC', {'scid': scid, 'code': False, 'variables': True})
    sv = r.get('stringkeys') or {}
    sender_box['ver'] = gx.iv(sv.get('ver'))           # R36 GT-B144: the generation's stated version (v4: 4; v3: none)
    al = alerts(sv)
    for osc in cross:                                     # AUD-ATT4-R1-01: the other gt_attest deployments (read-only)
        osv = gx.rpc(url, 'DERO.GetSC', {'scid': osc, 'code': False, 'variables': True}).get('stringkeys') or {}
        al += cross_attested(sv, osv, osc[:12])
    window = gx.iv(sv.get('window')) or 200
    claims = outside_claims(sv, ours)
    checks = {}
    for c in claims:
        key = f'{scid[:12]}:{c["i"]}:{c["from"]}:{c["upto"]}'
        if key in prev_checks:
            checks[c['i']] = prev_checks[key]
            continue
        if c['from'] is None or c['upto'] is None or c['upto'] >= h:
            continue
        cc = gx.chain_counts(lambda hh: gx.rpc(url, 'DERO.GetBlock', {'height': hh})['block_header'].get('miners') or [],
                             c['key'], c['from'], c['upto'])
        checks[c['i']] = prev_checks[key] = cc
    rows = plan(claims, checks, h, window, sv, ours)
    al += capital_alerts(rows, getattr(a, 'free_atomic', None))
    sent = []
    due = 0
    for x in rows:
        if x['action'] != 'challenge':
            continue
        due += 1
        if not run.user_action_gate(f'Challenge c{x["i"]} (definite over-claim)', f'gt_watch.py --follow --mainnet-confirm --wallets {a.wallets}'):
            x['action'] = 'challenge due (needs --mainnet-confirm)' if run.net['spends_real_dero'] and not a.mainnet_confirm else 'challenge due (dry run)'
            continue
        if sender_box.get('s') is None:
            sender_box['s'] = Sender(a, scid)
        txid = sender_box['s'].challenge(x['i'], x['cb'])
        x['action'] = 'challenged'
        sent.append({'claim': f'c{x["i"]}', 'tx_prefix': txid[:12], 'height': h})
        run.event('challenge_sent', claim=x['i'], txid=txid, decision=x['decision'])
    pulled = run.state.setdefault('pulled', [])
    for i, _key in pulls_due(sv, ours):                  # R34c v4: pull every due of our challenges after Finalize
        tag = f'{scid[:12]}:{i}'
        if tag in pulled:
            continue
        if not run.user_action_gate(f'ClaimChallenger c{i} (v4 pull)', f'gt_watch.py --follow --mainnet-confirm --wallets {a.wallets}'):
            continue
        if sender_box.get('s') is None:
            sender_box['s'] = Sender(a, scid)
        txid = sender_box['s'].pull(i)
        pulled.append(tag)
        sent.append({'claim': f'c{i}', 'tx_prefix': txid[:12], 'height': h, 'entry': 'ClaimChallenger'})
        run.event('challenger_pull', claim=i, txid=txid)
    pub = [public_row(x, labels) for x in rows]
    run.event('watch_poll', height=h, outside_claims=len(rows), checked=sum(1 for x in rows if x.get('decision')),
              due=due, sent=len(sent))
    return h, pub, sent, due, window, al


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--network', choices=['mainnet', 'sim', 'testnet'], default='mainnet')   # R35 GT-B134: + testnet
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--scid-run', default=DEFAULT_RUNS, help='the runs (comma) whose state.json names an attest SCID; '
                    'R36 GT-B144: every installed generation is watched, a run without a state is skipped')
    ap.add_argument('--wallets', default='m2,m3', help='the challenger first (a second name for the gt_cycle wallet pair)')
    ap.add_argument('--every', type=int, default=50, help=f'blocks between polls (<= {MAX_EVERY})')
    ap.add_argument('--once', action='store_true')
    ap.add_argument('--follow', action='store_true')
    ap.add_argument('--max-polls', type=int, default=0)
    ap.add_argument('--mainnet-confirm', action='store_true')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--drill', action='store_true')
    ap.add_argument('--attest-version', type=int, choices=[3, 4], default=3, help='R34c: --drill on gt_attest v3 or v4')
    ap.add_argument('--cross-run', default='', help='AUD-ATT4-R1-01: runs (comma) naming other gt_attest deployments; '
                    'a claim whose claimant also attested an overlapping range there is reported (alerts)')
    ap.add_argument('--free-atomic', type=int, default=None, help='AUD-ATT4-R5-01: the challenger key\'s free DERO (atomic); '
                    'a due challenge whose cumulative cb exceeds it is reported (alert challenge-capital)')
    ap.add_argument('--daemon', action='append', default=None, help='R34 GT-B95: a daemon to read (host:port, repeatable; '
                    f'the first is polled and sends; mainnet default node 1 + node 2 {NODE2_DAEMON}); every poll reads the '
                    'attest state at one topoheight on each and alarms on any difference')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--out', default=None)
    a = ap.parse_args(argv)
    if a.every > MAX_EVERY or a.every < 1:
        print(f'--every must be 1..{MAX_EVERY}'); return 1
    if a.drill:
        return run_drill(a.out or (DRILL_OUT_V4 if a.attest_version >= 4 else DRILL_OUT), a.attest_version)
    out = Path(a.out) if a.out else out_path(a.network)
    prev = json.loads(out.read_text()) if out.exists() else None
    if a.check:
        if prev is None:
            print('no record'); return 3
        bad = check_record(prev)
        print('ok' if not bad else 'FAIL ' + '; '.join(bad)); return 3 if bad else 0
    import gtlib  # noqa: E402
    a.run_id = a.run_id or f'r34-watch-{a.network}'
    run = gtlib.Run(a.run_id, a.network, dry_run=a.dry_run, mainnet_confirm=a.mainnet_confirm)
    daemons = daemons_of(a, gtlib.NETWORKS)                            # R34 GT-B95
    url = f'http://{daemons[0]}/json_rpc'
    gt_home = str(gtlib.GT_HOME)
    try:
        gens = []                                                      # R36 GT-B144: [(run, scid)] of every generation
        for rn in [x for x in (a.scid_run or '').split(',') if x]:
            try:
                gens.append((rn, attest_scid(gt_home, rn)))
            except (OSError, RuntimeError, ValueError):
                continue
        if not gens:
            raise RuntimeError(f'no attest in the runs {a.scid_run}')
        scid = gens[0][1]
        cross = [attest_scid(gt_home, x) for x in (a.cross_run or '').split(',') if x]
        ours = our_keys(url, gt_home)
    except (OSError, RuntimeError, ValueError) as e:
        print(f'node unreachable or no attest ({e})'); return 2 if prev is None else 0
    ext = json.loads((RT / 'gt_external_mainnet.json').read_text()) if (RT / 'gt_external_mainnet.json').exists() else {}
    labels = ext.get('labels') or {}
    prev_checks = (run.state.get('watch_checks') or {})
    sender, last_h, polls, sent_all, rc = {}, None, 0, list((prev or {}).get('challenges_sent') or []), 0
    while True:
        h = int(tip_read(url, gtlib)['height'])                        # R34 GT-B93: failover-safe (decides when only)
        if poll_due(last_h, h, a.every):
            polled = []
            for rn, sc in gens:                                        # R36 GT-B144: every generation, one poll each
                h, grows, sent, due, window, al = poll(a, run, url, sc, ours, labels, prev_checks, sender.setdefault(sc, {}),
                                                       cross)
                nodes, nal = nodes_agree(daemons, sc, lambda hp, m, p: gx.rpc(f'http://{hp}/json_rpc', m, p))   # R34 GT-B95
                al = al + nal
                if nal:
                    run.event('watch_nodes_alarm', kinds=[x['kind'] for x in nal], detail=nodes)
                polled.append({'scid12': sc[:12], 'ver': sender[sc].get('ver'), 'run': rn, 'rows': grows, 'nodes': nodes, 'alerts': al,
                               'sent': sent, 'due': due, 'window': window})
            rows, attests, nodes, nodes_by, al = combine(polled)
            sent = [x for g in polled for x in g['sent']]
            window = polled[0]['window']
            run.state['watch_checks'] = prev_checks          # chain counts only (no key): resumable across restarts
            run.save()
            sent_all += sent
            polls += 1
            last_h = h
            rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': a.network, 'height': h, 'attest_scid': scid[:12],
                   'attests': attests, 'nodes_by_attest': nodes_by,
                   'window': window, 'every': a.every, 'polls': polls, 'rule': 'gt_external.b60_rule (README §10a)',
                   'outside_claims': len(rows), 'checked': sum(1 for r in rows if r.get('decision')), 'coverage': coverage(rows),
                   'rows': rows, 'verdicts': {r['claim']: r['decision'] for r in rows}, 'challenges_sent': sent_all,
                   'challenges_due_unsent': sum(1 for r in rows if str(r.get('action', '')).startswith('challenge due')),
                   'alerts': al, 'nodes': nodes, 'mat_value': 'none until coverage is measured near 1 (H9 deferred); MAT is per SCID, '
                   'never added across gt_attest versions'}
            bad = check_record(rec)                                    # R36 GT-B144: vocabulary + read point too
            if bad:
                print('FAIL ' + '; '.join(bad)); return 3
            text = json.dumps(rec, indent=1) + '\n'
            if a.out:
                out.write_text(text)
            elif a.network == 'mainnet':
                gtlib.write_record(f'harness/runtime/{out.name}', text)       # the record outbox (regen_round ingests it)
            else:
                out.write_text(text)
            print(f"poll {polls} h={h}: outside claims {rec['outside_claims']}, checked {rec['checked']}, c={rec['coverage']}, "
                  + ', '.join(f"{r['claim']} k={r['k']} {r['normal']}+{r['final']} {r['decision']} -> {r['action']}" for r in rows))
            rc = 5 if rec['challenges_due_unsent'] else 0
            if a.once or not a.follow or (a.max_polls and polls >= a.max_polls):
                return rc
        time.sleep(10)


if __name__ == '__main__':
    sys.exit(main())
