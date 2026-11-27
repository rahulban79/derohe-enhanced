#!/usr/bin/env python3
"""sentinel_respond.py — r34 WS3 (D-GT-52, GT-B75): the DEFINED operator response when the audit bounty or a sentinel
check raises an alarm. A detection that nobody acts on prevents nothing; this playbook is the action, the same every
time, and it never changes consensus state (no pop, no rewind, no resync, no restart: those stay the user's).

Triggers (any one; --from-verify / --from-cycle / --from-task read the tools' records):
  contract  a settled gt_audit round with disp 1 or nd > 0 (the contract's own dispute signal)
  C1        audit_verify: COLLUDED-WRONG, DISPUTE-CORRECT, SPONSOR-WRONG or (R34 GT-B100) NODES-DISAGREE on a round
            that is not a labelled drill
  drill     a labelled drill round whose positive control FAILED (r34 WS3 fix B3): audit_verify drill_failed (the C1
            verdict is not the one its kind must produce) or the cycle record's drill.ok False. A drill label never
            silences a failed control.
  task 4    sentinel_tasks consensus digest: a line with ok 0 (difficulty, slots, finals, timestamp order)
  task 5    sentinel_tasks flows: a cross-check mismatch against GetEmissionAudit, or a FAIL flag (a public sum above
            formula supply); a NOTABLE flow (>= 100 ppm of formula supply) is reported, it does not trigger
  rolling   --rolling: a task-1 round at upto = tip - 20 computed on every --daemon and compared, joined with the
            same-hour consensus_intel D10/D12/D20 (alarm when OBSERVED/ANOMALY; D13 is context: v2 peers are dropped)
            and peer_intel D2/D11 (context). Different answers on two nodes = a fork, an eclipse or a corrupt state on
            one of them.
Response, in order (each step recorded; a failed step is recorded and the rest still run):
  1 re-derive the flagged range on a SECOND node (--second-daemon) and compare with the first. R34 GT-B89: on mainnet
    the second daemon defaults to node 2 (127.0.0.1:20102, its own peers); --second-daemon none turns it off; a range
    under node 2's floor (7,930,057) is not read there (compute_on: gtlib.floor_check) and the answer is None
  2 capture consensus_intel and peer_intel (read-only; their own outputs)
  3 run disclosure_track --live (read-only supply / integrity cross-checks)
  4 NOTIFY the user: one line appended to <GT_HOME>/notify/pending.jsonl and printed as "PUSH-NOTIFY: ..."; the main
    session forwards it with PushNotification at once (feedback-push-user-actions). A start, stop, restart or pop of
    derod stays a user action and is never taken here.
  5 write the disclosure_track fact (disclosure_track.sentinel_fact: MEASURED, anchored on this response record)
  6 never pop: the response refuses any command whose argv names pop / rewind / resync / --pop / flush
Writes harness/runtime/sentinel_response_<ts>.json through the record outbox (no address, key or full id) and the
beacon entry for the sentinel status (owner Publish by gt_cycle --publish-beacon or the pool cycle).

  python3 -I playbooks/sentinel_respond.py --from-verify FILE [--from-task FILE] [--from-cycle FILE] \
          [--daemon 127.0.0.1:10102] [--second-daemon HOST:PORT] [--network mainnet|sim] [--dry-run]
  python3 -I playbooks/sentinel_respond.py --rolling --daemon A --daemon B [--span 30]
  python3 -I playbooks/sentinel_respond.py --check FILE          # KIT check of a response record
R35 GT-B133 (D-GT-86): --drill LABEL marks a POSITIVE-CONTROL response (e.g. --rolling against the lying relay on
127.0.0.1:40102, harness/gametheory/twonode_round.py positive-control): the record carries status.drill = LABEL, the
whole response still runs (dry_run false), and the notify step writes <GT_HOME>/notify/drill.jsonl and prints
"DRILL-NOTIFY: ..." instead of the PUSH-NOTIFY queue, so a planted alarm never pages the user.
Exit 0 nothing to respond to · 1 responded (an alarm was handled; see the record) · 2 bad input · 5 --check failed.
"""
import argparse, datetime, hashlib, json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
SCHEMA = 'sentinel_response/1 (r34 WS3)'
FORBIDDEN = re.compile(r'(?i)\b(pop|rewind|resync|flush)\b')
HARD = ('D10-reorg-depth', 'D12-fork-fingerprint', 'D20-alt-blocks')
CONTEXT = ('D13-v2-remnant',)
PEER_CONTEXT = ('D2', 'D11')
SAME_HOUR_S = 3600
HEX64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64,66}(?![0-9a-f])')


def gt_home():
    return Path(os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')


# ───────────────────────────── triggers (pure) ─────────────────────────────
def triggers(verify=None, cycle=None, task=None):
    """[{source, round?, why}] from the records. Pure."""
    out = []
    for r in (verify or {}).get('rounds') or []:
        if r.get('verdict') in ('COLLUDED-WRONG', 'DISPUTE-CORRECT', 'SPONSOR-WRONG', 'NODES-DISAGREE') and not r.get('drill'):
            out.append({'source': 'C1', 'round': r['round'], 'task': r.get('task'), 'from': r.get('from'),
                        'upto': r.get('upto'), 'why': r['verdict']})
        elif r.get('drill') and r.get('drill_failed'):
            out.append({'source': 'drill', 'round': r['round'], 'task': r.get('task'), 'from': r.get('from'),
                        'upto': r.get('upto'), 'why': str(r['drill_failed'])[:200]})
    seen = {t['round'] for t in out if t['source'] == 'drill'}
    for x in ((cycle or {}).get('results') or {}).get('audits') or []:
        d = x.get('drill')
        if isinstance(d, dict) and d.get('ok') is False and x['audit_round'] not in seen:
            out.append({'source': 'drill', 'round': x['audit_round'], 'task': x.get('task'), 'from': x.get('from'),
                        'upto': x.get('upto'), 'why': f"drill {x.get('drill_kind') or 'planted-wrong'}: the cycle record says drill.ok False"})
    for x in ((cycle or {}).get('results') or {}).get('audits') or []:
        v = x.get('verdict') or {}
        if (int(v.get('disp') or 0) == 1 or int(v.get('nd') or 0) > 0) and not (x.get('planted_wrong') or x.get('drill_kind')):
            out.append({'source': 'contract', 'round': x['audit_round'], 'task': x.get('task'), 'from': x.get('from'),
                        'upto': x.get('upto'), 'why': f"disp {v.get('disp')} nd {v.get('nd')}"})
    t = task or {}
    s = t.get('summary') or {}
    if t.get('task') == 4 and int(s.get('bad') or 0) > 0:
        out.append({'source': 'task 4', 'task': 4, 'from': t.get('from'), 'upto': t.get('upto'), 'why': f"{s['bad']} block(s) break a consensus rule"})
    if t.get('task') == 5:
        cc = s.get('cross_check') or {}
        if cc.get('mismatches'):
            out.append({'source': 'task 5', 'task': 5, 'from': t.get('from'), 'upto': t.get('upto'),
                        'why': f"{len(cc['mismatches'])} total(s) differ from GetEmissionAudit"})
        for g, txt in s.get('flags') or []:
            if g == 'FAIL':
                out.append({'source': 'task 5', 'task': 5, 'from': t.get('from'), 'upto': t.get('upto'), 'why': txt})
    return out


def intel_status(consensus, peer, at, same=SAME_HOUR_S):
    """the same-hour join: {fresh, hard: {id: grade}, context: {...}, alarm}. Pure."""
    def ts(s):
        try:
            return datetime.datetime.fromisoformat(str(s)).timestamp()
        except ValueError:
            return None
    ct, pt = ts((consensus or {}).get('captured')), ts((peer or {}).get('captured'))
    fresh = ct is not None and pt is not None and abs(ct - at) <= same and abs(pt - at) <= same
    det = {d['id']: d.get('grade') for d in (consensus or {}).get('detectors') or []}
    pdet = {d.get('id'): d.get('grade') for d in (peer or {}).get('detectors') or []}
    hard = {k: det.get(k, 'NO-DATA') for k in HARD}
    return {'fresh': fresh, 'hard': hard, 'context': {**{k: det.get(k, 'NO-DATA') for k in CONTEXT},
                                                       **{f'peer {k}': pdet.get(k, 'NO-DATA') for k in PEER_CONTEXT}},
            'alarm': any(g in ('OBSERVED', 'ANOMALY') for g in hard.values())}


def refuse_forbidden(argv):
    """raise when a response command would change chain state (never pop). Pure."""
    if any(FORBIDDEN.search(str(a)) for a in argv):
        raise PermissionError(f'refused: the response never pops, rewinds or resyncs ({argv[:3]})')
    return argv


def beacon_entry(status, at_h):
    """(k, v, from, upto) of the sentinel status Publish. Pure."""
    v = (f"sentinel {status['state']} | triggers {len(status['triggers'])} | nodes {status.get('nodes')} | "
         f"agree {status.get('agree')} | intel {'fresh' if (status.get('intel') or {}).get('fresh') else 'stale'}")[:512]
    return 'sentinel', v, max(0, int(at_h) - 1), int(at_h)


# ───────────────────────────── the response ─────────────────────────────
class Responder:
    def __init__(self, a, runner=None, compute=None, notify_dir=None, now=None):
        self.a = a
        self.runner = runner or self._run
        self.compute = compute
        self.notify_dir = Path(notify_dir or gt_home() / 'notify')
        self.now = now or time.time
        self.steps = []

    def _run(self, argv):
        refuse_forbidden(argv)
        p = subprocess.run(['nice', '-n', '15', sys.executable, '-I', *argv], cwd=ROOT, capture_output=True, text=True, timeout=1800)
        return p.returncode, p.stdout[-2000:]

    def step(self, name, fn):
        try:
            res = fn()
            self.steps.append({'step': name, 'ok': True, **(res or {})})
        except Exception as e:  # noqa: BLE001 — a failed step is recorded, the response goes on
            self.steps.append({'step': name, 'ok': False, 'error': f'{type(e).__name__}: {str(e)[:160]}'})

    def rederive(self, trig):
        def fn():
            if not self.compute or not trig.get('task') or trig.get('from') is None:
                return {'skipped': 'no compute or no range'}
            a1 = self.compute(self.a.daemon[0], trig)
            a2 = self.compute(self.a.second_daemon, trig) if self.a.second_daemon else None
            return {'first_prefix': (a1 or '')[:12], 'second_prefix': (a2 or '')[:12] if a2 else None,
                    'agree': (a1 == a2) if a2 else None}
        return fn

    def capture(self):
        rc1, _ = self.runner(['harness/intel/consensus_intel.py', '--window', str(self.a.window), '--no-series'])
        rc2, _ = self.runner(['harness/intel/peer_intel.py', '--live'])
        return {'consensus_intel_rc': rc1, 'peer_intel_rc': rc2}

    def disclosure(self):
        rc, out = self.runner(['harness/intel/disclosure_track.py', '--live'])
        return {'disclosure_live_rc': rc, 'verdict': 'PASS' if ' PASS ' in f' {out} ' else ('FAIL' if 'FAIL' in out else 'unknown')}

    def notify(self, text):
        self.notify_dir.mkdir(parents=True, exist_ok=True)
        drill = getattr(self.a, 'drill', None)
        line = {'ts': datetime.datetime.fromtimestamp(self.now(), datetime.timezone.utc).isoformat(timespec='seconds'),
                'kind': 'sentinel-drill' if drill else 'sentinel', 'text': text[:300],
                'user_action': 'review; start/stop/restart/pop of derod stay yours'}
        name = 'drill.jsonl' if drill else 'pending.jsonl'      # R35 GT-B133: a planted alarm never pages the user
        with open(self.notify_dir / name, 'a') as f:
            f.write(json.dumps(line) + '\n')
        print(f'{"DRILL-NOTIFY" if drill else "PUSH-NOTIFY"}: {line["text"]}')
        return {'notified': True, 'file': f'notify/{name}'}

    def fact(self, trig_list, rec_rel):
        import importlib.util as _iu
        spec = _iu.spec_from_file_location('disclosure_track_sr', ROOT / 'harness/intel/disclosure_track.py')
        DT = _iu.module_from_spec(spec)
        spec.loader.exec_module(DT)
        f = DT.sentinel_fact(trig_list, rec_rel, self.a.round_id)
        if self.a.track:
            DT.add_fact(f, Path(self.a.track))
        return {'fact_id': f['id'], 'status': f['status'], 'track': 'written' if self.a.track else 'returned only'}

    def respond(self, trig, intel=None, agree=None, nodes=None, verify_measured_at=None):
        at = self.now()
        st = {'state': 'alarm' if trig else 'quiet', 'triggers': trig, 'intel': intel, 'agree': agree, 'nodes': nodes,
              # r34 WS3 fix B2: what this response answers, so the KIT gate matches it to the alarm (never by file mtime)
              'dry_run': bool(getattr(self.a, 'dry_run', False)), 'verify_measured_at': verify_measured_at,
              'second_daemon': getattr(self.a, 'second_daemon', None),     # R34 GT-B89: the node of step 1's re-derive
              'drill': getattr(self.a, 'drill', None)}                     # R35 GT-B133: a positive-control label
        ts = datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')
        rel = f'harness/runtime/sentinel_response_{ts}.json'
        if trig:
            for t in trig:
                self.step(f"rederive {t['source']} {t.get('round', '')}".strip(), self.rederive(t))
            self.step('capture consensus_intel + peer_intel', self.capture)
            self.step('disclosure_track --live', self.disclosure)
            self.step('notify', lambda: self.notify(f"sentinel: {len(trig)} alarm(s): " + '; '.join(f"{t['source']} {t['why']}" for t in trig)))
            self.step('disclosure_track fact', lambda: self.fact(trig, rel))
        self.steps.append({'step': 'never pop', 'ok': True, 'refused_commands': 0})
        doc = {'schema': SCHEMA, 'at': datetime.datetime.fromtimestamp(at, datetime.timezone.utc).isoformat(timespec='seconds'),
               'network': self.a.network, 'status': st, 'steps': self.steps,
               'beacon': list(beacon_entry(st, int(getattr(self.a, 'height', 0) or 0))),
               'limits': ['detection and response only: nothing here prevents a fault or recovers value',
                          'a second node that shares the first one\'s peers can share its eclipse',
                          'derod start/stop/restart/pop stay user actions']}
        return doc, rel


def check(doc):
    bad = []
    if not isinstance(doc, dict) or doc.get('schema') != SCHEMA:
        return ['schema']
    names = [s['step'] for s in doc.get('steps') or []]
    if 'never pop' not in names:
        bad.append('no never-pop step')
    if doc['status']['triggers']:
        for need in ('capture consensus_intel + peer_intel', 'disclosure_track --live', 'notify', 'disclosure_track fact'):
            if need not in names:
                bad.append(f'missing step {need}')
    if HEX64.search(json.dumps(doc)):
        bad.append('a full id or key is in the record')
    return bad


NODE2_DAEMON = '127.0.0.1:20102'      # R34 GT-B89: node 2's read-only RPC (same Mac, its own datadir and peers)


def second_daemon_of(value, network):
    """R34 GT-B89: the --second-daemon in effect: 'none' -> None (off), a host:port as given, unset -> node 2 on
    mainnet and None on sim. Pure."""
    if value is None:
        if network == 'testnet':                    # R35 GT-B134: the testnet's second node (gt-testnet node1)
            return '127.0.0.1:47512'
        return NODE2_DAEMON if network == 'mainnet' else None
    return None if str(value).strip().lower() == 'none' else str(value).strip()


def compute_on(hostport, trig, network='mainnet'):
    """re-derive a trigger's range on one node (audit_tasks.compute, read-only); the answer or None. R34 GT-B88: on
    mainnet the range is checked against THIS node's floor first (gtlib.floor_check: max(PRUNED_FLOOR, its
    prunedheight)); below it nothing is read and the answer is None."""
    import audit_tasks as AT
    floor = 0
    if network == 'mainnet':
        G = AT._gtlib()
        try:
            floor = G.floor_check(hostport, int(trig['from']))
        except G.BelowFloor:
            return None
    out, why = AT.compute(int(trig['task']), int(trig['from']), int(trig['upto']), rpc=AT.RI.Rpc(url=f'http://{hostport}/json_rpc'), floor=floor)
    return None if why else out['answer']


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--from-verify')
    ap.add_argument('--from-cycle')
    ap.add_argument('--from-task')
    ap.add_argument('--rolling', action='store_true')
    ap.add_argument('--daemon', action='append', default=[])
    ap.add_argument('--second-daemon', default=None, help=f'R34 GT-B89: the second node of step 1 (mainnet default node 2 '
                    f'{NODE2_DAEMON}; none = off)')
    ap.add_argument('--network', default='mainnet', choices=['mainnet', 'sim', 'testnet'])   # R35 GT-B134: + testnet
    ap.add_argument('--span', type=int, default=30)
    ap.add_argument('--window', type=int, default=600)
    ap.add_argument('--track', default=None, help='write the fact into this disclosure track (default: return it only)')
    ap.add_argument('--round-id', default='R34')
    ap.add_argument('--out', default=None)
    ap.add_argument('--dry-run', action='store_true', help='record the response steps without running a capture, the '
                    'live checks or the notification (pre-flight)')
    ap.add_argument('--check', default=None, metavar='FILE')
    ap.add_argument('--drill', default=None, metavar='LABEL', help='R35 GT-B133: a positive-control response (see the doc)')
    a = ap.parse_args(argv)
    if a.check:
        try:
            bad = check(json.loads(Path(a.check).read_text()))
        except (OSError, ValueError) as e:
            bad = [f'unreadable: {type(e).__name__}']
        print('sentinel_respond --check ' + ('PASS' if not bad else 'FAIL: ' + '; '.join(bad)))
        return 0 if not bad else 5
    if not a.daemon:
        a.daemon = [{'mainnet': '127.0.0.1:10102', 'testnet': '127.0.0.1:47502'}.get(a.network, '127.0.0.1:47102')]   # R35: testnet node0
    a.second_daemon = second_daemon_of(a.second_daemon, a.network)      # R34 GT-B89
    if a.second_daemon in a.daemon[:1]:
        a.second_daemon = None                                           # the same node twice compares nothing

    def load(p):
        return json.loads(Path(p).read_text()) if p else None
    try:
        vdoc = load(a.from_verify)
        trig = triggers(vdoc, load(a.from_cycle), load(a.from_task))
    except (OSError, ValueError) as e:
        print(f'sentinel_respond: bad input {type(e).__name__}')
        return 2
    import audit_tasks as AT
    rpc0 = AT.RI.Rpc(url=f'http://{a.daemon[0]}/json_rpc')
    a.height = int(rpc0('DERO.GetInfo')['height'])
    agree = nodes = intel = None
    if a.rolling:
        hi = a.height - AT.SETTLE
        t1 = {'task': 1, 'from': hi - a.span + 1, 'upto': hi}
        answers = {d: compute_on(d, t1, a.network) for d in a.daemon}
        fps = [AT.node_fingerprint(AT.RI.Rpc(url=f'http://{d}/json_rpc'), hi) for d in a.daemon]
        nodes, agree = AT.nodes_distinct(fps), len(set(answers.values())) == 1 and None not in answers.values()
        rt = ROOT / 'harness/runtime'
        intel = intel_status(load(rt / 'consensus_intel.json') if (rt / 'consensus_intel.json').exists() else None,
                             load(rt / 'peer_intel.json') if (rt / 'peer_intel.json').exists() else None, time.time())
        if not agree:
            trig.append(dict(t1, source='rolling', why='the nodes computed different task-1 answers'))
        if intel['alarm']:
            trig.append(dict(t1, source='rolling', why='consensus_intel ' + ', '.join(k for k, g in intel['hard'].items() if g in ('OBSERVED', 'ANOMALY'))))
    dry = (lambda argv: (refuse_forbidden(argv), (None, 'dry-run: ' + ' '.join(argv)))[1]) if a.dry_run else None
    r = Responder(a, runner=dry, compute=lambda hp, t: compute_on(hp, t, a.network),
                  notify_dir=(Path(a.out).parent / 'notify-dry') if (a.dry_run and a.out) else None)
    doc, rel = r.respond(trig, intel=intel, agree=agree, nodes=nodes, verify_measured_at=(vdoc or {}).get('measured_at'))
    bad = check(doc)
    if bad:
        print('sentinel_respond: refused to write: ' + '; '.join(bad))
        return 5
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if a.out:
        Path(a.out).write_text(text)
    else:
        sys.path.insert(0, str(ROOT / 'harness/kit'))
        import recordfence  # noqa: E402
        recordfence.write_record(rel, text)
    print(f"sentinel {doc['status']['state']}: {len(trig)} trigger(s); steps " + ', '.join(f"{s['step']} {'ok' if s['ok'] else 'FAILED'}" for s in doc['steps']))
    return 1 if trig else 0


if __name__ == '__main__':
    sys.exit(main())
