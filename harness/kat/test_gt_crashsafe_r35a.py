#!/usr/bin/env python3
"""test_gt_crashsafe_r35a.py — KAT: crash-safe playbooks (R35 GT-B137 / GT-B138, R35-GT12 / R35-GT13, objective
GT-R35-O6): the secret journal, the write-ahead txid journal with stable action keys, resume instead of re-send, and the
wallet-refusal / ambiguous-send handling (playbooks/gtjournal.py, gt_cycle.py, gt_pool_cycle.py, gt_pool_close.py,
gtlib.py).

Crash injection: the REAL playbook code runs in a child process against a fake chain and fake wallets that this KAT
serves on 127.0.0.1 ephemeral ports (one ThreadingHTTPServer per wallet and one daemon; the fake gt_prize / gt_pool
contracts follow gametheory/contracts/gt_prize.bas Enter / Reveal / Draw / Withdraw and gt_pool_v4 MakeWhole). The KAT
SIGKILLs the child at a planted point, optionally "restarts" the wallets (their in-memory idempotency store is dropped,
the harsher model: the journal is then the only defence), relaunches the child on the same run directory and checks
the chain.
  C1 SIGKILL after both prize Enters (the wallet answered; the playbook dies at its next daemon read), the chain moves
     past the commit window, relaunch: both Reveals land, both bonds come back by Withdraw (principal + rbond), forf 0,
     one tx per action, the secret file is 0600 outside the repository and empty after the round
  C2 SIGKILL after a prize Withdraw was answered (wallets keep running), relaunch: one Withdraw tx per entry, both paid
  C3 SIGKILL after a pool install was FINAL but before the SCID reached the run state, relaunch: exactly one install
     per contract, the run state SCIDs are those txs
  C4 SIGKILL after MakeWhole was answered (the deposit sits in the pool 70 blocks > MW_SEND_STALE; wallets restarted),
     relaunch, make-whole passes until the escrow holds it: one MakeWhole tx, mw == owed
  C5 as C4, but the crash lands inside the run-state write of the txid (the state keeps txid None): the write-ahead
     journal still names the txid, so the relaunch waits instead of resending after MW_SEND_STALE
  C6 the wallet accepts a transfer and the playbook dies before the reply (wallets NOT restarted): the relaunch uses
     the same idempotency key, the wallet answers the first txid: one tx, the relaunch returns that txid
Units (in a child, same mutated tree):
  U1 a -32098 preflight refusal: exactly 1 wallet call, WalletRefused, journal 'refused'
  U2 a -32098 "estimator unavailable" answer is retried (2 calls, then the txid)
  U3 accept-then-drop (the reply is lost once): exactly 1 tx, the same txid; asked again under its scope: 0 more calls
  U4 wallet_refusal classification table (-32098 alone is not a refusal: jrpc2 gives every untyped error that code)
  U5 the secret journal refuses a write carrying a DERO address; refuses a run dir inside the repository; is 0600
  U6 census(): two landed txids of one action = 1 duplicate; legacy_actions pairs a tx_lost trail with its sc_call
  U7 gt_pool_close.makewhole_in_flight reads a --cycle-run's makewhole_sent + its journal (read-only): an in-pool
     deposit is 'pending' and makewhole_pass sends nothing for it
  U8 resume_audit: a held sponsor + auditor secret of a Posted round -> RevealSponsor, Reveal, Settle, Withdraw sent once
  U9 resume_service: a held Commit secret whose Commit landed -> Notarize sent, the secret deleted
  U10 an intent-only scoped entry resumed with a re-estimated fee: the wallet's "idempotency_key ... already used for a
     different request (txid X)" answer is taken as the txid (1 call, entry final) — not a refusal, no second tx
Planted defects (exact source replacements; each must be caught): see MUTANTS.
  python3 -I harness/kat/test_gt_crashsafe_r35a.py      exit 0 all pass and all caught · 1 otherwise
"""
import base64, hashlib, http.server, json, os, shutil, signal, socketserver, subprocess, sys, tempfile, threading, time, types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PB = ROOT / 'playbooks'
CHILD_TIMEOUT = 240
FEE = 100
H0 = 1000
CW = RW = 30                      # gt_prize commitw / revealw of the fake instance (reveal_after needs >= 11)
RBOND, EFEE, PRINCIPAL, SPONSOR = 10000, 1000, 1000, 500
OWED = 5000
MW_DELAY = 70                     # blocks a MakeWhole sits in the pool (> gt_pool_cycle.MW_SEND_STALE 60)


# ============================================================================ the fake chain (KAT parent)
def _addr(name):
    for d in (ROOT / 'harness' / 'gametheory', PB):     # appended: a child's (mutated) tree stays first on the path
        if str(d) not in sys.path:
            sys.path.append(str(d))
    import banguard, gtlib   # noqa: E402
    key = b'\x02' + hashlib.sha256(f'kat-r35a-{name}'.encode()).digest()
    return gtlib.network_form(banguard.plain_mainnet(key), 'deto')


def _hexs(s):
    return str(s).encode().hex()


class Chain:
    """height grows by one per DERO.GetInfo; a tx is mined `delay` blocks after it was sent and executed then."""

    def __init__(self, names):
        if str(PB) not in sys.path:
            sys.path.append(str(PB))
        import gtlib  # noqa: E402
        self.gtlib = gtlib
        self.lock = threading.RLock()
        self.h = H0
        self.names = list(names)
        self.addr = {n: _addr(n) for n in names}
        self.key = {n: gtlib.address_key(self.addr[n]).hex() for n in names}
        self.bal = {n: 10 ** 9 for n in names}
        self.idem = {n: {} for n in names}
        self.txs, self.order = {}, []
        self.calls = []                              # every wallet transfer CALL: (wallet, entry, key)
        self.scs = {}
        self.payouts = []                            # (wallet, entry, amount, with_bond)
        self.kill = None                             # {'entry', 'count', 'mode', 'after', 'seen', 'armed'}
        self.child = None
        self.killed = False
        self.drop_once = set()                       # entries whose first reply is dropped (accept-then-drop)
        self.refuse = {}                             # entry -> error message answered (no tx)

    # ---- contracts
    def new_prize(self, scid='a1' * 32):
        self.scs[scid] = {'kind': 'prize', 'code': 'Function Initialize() Uint64\n', 'bal': 0,
                          'k': {'frozen': 1, 'rd': 0, 'rs': H0, 'commitw': CW, 'revealw': RW, 'rbond': RBOND, 'fee': EFEE,
                                'minp': 1000, 'maxn': 32, 'boost': 100, 'minmat': 100, 'n0': 0, 'prize0': 0, 'tw0': 0,
                                'sd0': 0, 'burned': 0}}
        return scid

    def new_pool(self, scid='b2' * 32):
        self.scs[scid] = {'kind': 'pool', 'code': '', 'bal': 0, 'k': {'epochlen': 400, 'grace': 100}}
        return scid

    def _exec_prize(self, sc, tx, entry, a, dep, n):
        k, h = sc['k'], tx['h_incl']
        signer = self.key[n]
        r = int(k['rd'])
        if entry == 'Fund':
            if dep <= 0:
                return False
            k[f'prize{r}'] = int(k.get(f'prize{r}', 0)) + dep
            return True
        if entry == 'Enter':
            c = a.get('commit', '')
            if h > k['rs'] + k['commitw'] or f'in{r}{signer}' in k or dep < RBOND + EFEE + 1000 or len(c) != 64:
                return False
            j = int(k.get(f'n{r}', 0))
            q = f'{r}_{j}'
            k.update({f'p{q}': signer, f'a{q}': dep - RBOND - EFEE, f't{q}': dep - RBOND - EFEE, f'h{q}': _hexs(c),
                      f'v{q}': 0, f'x{q}': 0, f'in{r}{signer}': j, f'n{r}': j + 1})
            k['burned'] = int(k['burned']) + EFEE
            return True
        if entry == 'Reveal':
            t = k['rs'] + k['commitw']
            j = int(a.get('j', -1))
            q = f'{r}_{j}'
            if not (t < h <= t + k['revealw']) or j >= int(k.get(f'n{r}', 0)) or k.get(f'p{q}') != signer or k.get(f'v{q}'):
                return False
            if _hexs(self.gtlib.commit_num_v3(int(a['num']), a['salt'], self.addr[n])) != k.get(f'h{q}'):
                return False
            k[f'v{q}'] = 1
            k[f'sd{r}'] = int(k.get(f'sd{r}', 0)) + int(a['num'])
            k[f'tw{r}'] = int(k.get(f'tw{r}', 0)) + int(k[f't{q}'])
            return True
        if entry == 'Draw':
            if h <= k['rs'] + k['commitw'] + k['revealw']:
                return False
            n_ = int(k.get(f'n{r}', 0))
            forf = sum(RBOND for j in range(n_) if not k.get(f'v{r}_{j}'))
            k['burned'] = int(k['burned']) + forf
            k[f'forf{r}'] = forf
            prize = int(k.get(f'prize{r}', 0))
            win = next((j for j in range(n_) if k.get(f'v{r}_{j}')), None)
            if win is not None:
                paid = min(prize, RBOND, 32 * EFEE)
                k[f'win{r}'], k[f'paid{r}'] = win, paid
                who = next(w for w in self.names if self.key[w] == k[f'p{r}_{win}'])
                self.bal[who] += paid
                prize -= paid
            k.update({f'drawn{r}': 1, 'rd': r + 1, 'rs': h, f'n{r + 1}': 0, f'prize{r + 1}': prize, f'tw{r + 1}': 0,
                      f'sd{r + 1}': 0})
            return True
        if entry == 'Withdraw':
            rr, j = int(a['r']), int(a['j'])
            q = f'{rr}_{j}'
            if f'drawn{rr}' not in k or k.get(f'p{q}') != signer or k.get(f'x{q}'):
                return False
            amt = int(k[f'a{q}']) + (RBOND if k.get(f'v{q}') else 0)
            k[f'x{q}'] = 1
            self.bal[n] += amt
            self.payouts.append((n, 'Withdraw', amt, bool(k.get(f'v{q}'))))
            return True
        return False

    def _exec_pool(self, sc, tx, entry, a, dep, n):
        if entry == 'MakeWhole':
            key = f"mw{int(a['e'])}_{a['x']}"
            sc['k'][key] = int(sc['k'].get(key, 0)) + dep
            return dep > 0
        return False

    def _execute(self, txid):
        tx = self.txs[txid]
        n, p = tx['wallet'], tx['params']
        self.bal[n] -= FEE
        if 'sc' in p:                                # an install: the SCID is the txid
            self.scs[txid] = {'kind': 'installed', 'code': base64.b64decode(p['sc']).decode(), 'bal': 0, 'k': {}}
            tx['ok'] = True
            return
        args = {x['name']: x['value'] for x in p.get('sc_rpc') or []}
        entry = args.pop('entrypoint', None)
        dep = sum(int(t.get('burn', 0) or 0) for t in p.get('transfers') or [])
        self.bal[n] -= dep
        sc = self.scs.get(p.get('scid'))
        ok = bool(sc) and (self._exec_prize if sc['kind'] == 'prize' else self._exec_pool)(sc, tx, entry, args, dep, n)
        if ok:
            sc['bal'] += dep
        else:
            self.bal[n] += dep                       # a reverted call keeps only its fee
        tx['ok'] = ok

    def mine(self):
        self.h += 1
        for t in self.order:
            x = self.txs[t]
            if not x['applied'] and x['h_incl'] <= self.h:
                x['applied'] = True
                self._execute(t)

    # ---- RPC
    def _child_kill(self):
        if self.child is not None and self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=30)
            self.killed = True

    def daemon(self, m, p):
        with self.lock:
            kl = self.kill
            if kl and kl.get('armed') is not None:
                kl['armed'] -= 1
                if kl['armed'] <= 0:
                    self.kill = None
                    self._child_kill()
                    raise ConnectionAbortedError('killed')
            if kl and kl.get('mode') == 'after_applied' and kl.get('txid') and kl.get('armed') is None \
                    and self.txs[kl['txid']]['applied']:
                kl['armed'] = kl['after']
            if m == 'DERO.GetInfo':
                self.mine()
                return {'height': self.h, 'topoheight': self.h, 'testnet': True, 'network': 'Simulator', 'prunedheight': 0}
            if m == 'DERO.GetTransaction':
                out = []
                for t in p.get('txs_hashes') or []:
                    x = self.txs.get(t)
                    if x is None:
                        out.append({'in_pool': False, 'valid_block': '', 'block_height': 0})
                    elif not x['applied']:
                        out.append({'in_pool': True, 'valid_block': '', 'block_height': 0})
                    else:
                        out.append({'in_pool': False, 'valid_block': 'cd' * 32, 'block_height': x['h_incl']})
                return {'txs': out}
            if m == 'DERO.GetSC':
                sc = self.scs.get(p.get('scid'))
                if sc is None:
                    raise ValueError('no such SC')
                return {'stringkeys': dict(sc['k']), 'balance': sc['bal'], 'code': sc['code']}
            if m == 'DERO.GetGasEstimate':
                return {'gascompute': 1000, 'gasstorage': 10, 'status': 'OK'}
            if m == 'DERO.GetBlockHeaderByTopoHeight':
                return {'block_header': {'height': int(p['topoheight'])}}
            raise ValueError(f'method {m}')

    def wallet(self, n, m, p, drop):
        with self.lock:
            if m == 'GetAddress':
                return {'address': self.addr[n]}
            if m == 'GetBalance':
                return {'unlocked_balance': self.bal[n], 'balance': self.bal[n]}
            if m == 'GetHeight':
                return {'height': self.h}
            if m == 'GetTransferbyTXID':
                x = self.txs.get(p.get('txid'))
                return {'entry': {'fees': FEE}} if x and x['applied'] else {'entry': {}}
            if m != 'transfer':
                raise ValueError(f'method {m}')
            args = {x['name']: x['value'] for x in p.get('sc_rpc') or []}
            entry = args.get('entrypoint') or ('install' if 'sc' in p else 'transfer')
            key = p.get('idempotency_key')
            self.calls.append((n, entry, key))
            if entry in self.refuse:
                raise RuntimeError(self.refuse[entry])
            if key and key in self.idem[n]:
                return {'txid': self.idem[n][key]}
            txid = hashlib.sha256(json.dumps([n, p, len(self.order)], sort_keys=True).encode()).hexdigest()
            delay = MW_DELAY if entry == 'MakeWhole' else 1
            self.txs[txid] = {'wallet': n, 'params': {k: v for k, v in p.items() if k != 'idempotency_key'}, 'entry': entry,
                              'args': {k: v for k, v in args.items() if k != 'entrypoint'}, 'h_sub': self.h,
                              'h_incl': self.h + delay, 'applied': False, 'ok': None}
            self.order.append(txid)
            if key:
                self.idem[n][key] = txid
            kl = self.kill
            if kl and kl['entry'] == entry:
                kl['seen'] = kl.get('seen', 0) + 1
                if kl['seen'] == kl['count']:
                    if kl['mode'] == 'in_transfer':
                        self.kill = None
                        self._child_kill()
                        drop[0] = True
                    elif kl['mode'] == 'next_daemon':
                        kl['armed'] = kl.get('after', 1)
                    elif kl['mode'] == 'after_applied':
                        kl['txid'] = txid
            if entry in self.drop_once:
                self.drop_once.discard(entry)
                drop[0] = True
            return {'txid': txid}

    def restart_wallets(self):
        with self.lock:
            self.idem = {n: {} for n in self.names}

    def mined(self, entry, **match):
        with self.lock:
            return [t for t in self.order if self.txs[t]['applied'] and self.txs[t]['entry'] == entry
                    and all(str(self.txs[t]['args'].get(k)) == str(v) for k, v in match.items())]


def _server(handler_fn):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))) or b'{}')
            drop = [False]
            try:
                res, err = handler_fn(req.get('method'), req.get('params') or {}, drop), None
            except ConnectionAbortedError:
                self.close_connection = True
                return
            except RuntimeError as e:
                res, err = None, {'code': -32098, 'message': str(e)}
            except Exception as e:  # noqa: BLE001
                res, err = None, {'code': -32000, 'message': f'{type(e).__name__}: {e}'}
            if drop[0]:                              # accepted, then the reply is lost
                self.close_connection = True
                return
            body = json.dumps({'jsonrpc': '2.0', 'id': req.get('id'), **({'error': err} if err else {'result': res})}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def handle_error(self, request, client_address):   # a killed child's broken pipe is expected here
            pass
    s = S(('127.0.0.1', 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


class Net:
    def __init__(self, names):
        self.chain = Chain(names)
        self.d = _server(lambda m, p, drop: self.chain.daemon(m, p))
        self.w = {n: _server(lambda m, p, drop, n=n: self.chain.wallet(n, m, p, drop)) for n in names}

    def ports(self):
        return {'daemon': self.d.server_address[1], 'wallets': {n: s.server_address[1] for n, s in self.w.items()}}

    def close(self):
        for s in [self.d, *self.w.values()]:
            s.shutdown()
            s.server_close()


# ============================================================================ the playbook child
def child_main(spec_path):
    spec = json.loads(Path(spec_path).read_text())
    root = Path(spec['root'])
    sys.path.insert(0, str(root / 'playbooks'))
    import gtlib, gt_cycle, gtjournal  # noqa: E402
    fast = types.SimpleNamespace(time=time.time, time_ns=time.time_ns, sleep=lambda s: time.sleep(0.001))
    gt_cycle.time = fast
    gtlib.NETWORKS['sim']['daemon'] = f"127.0.0.1:{spec['ports']['daemon']}"
    a = types.SimpleNamespace(run_id=spec['run_id'], network='sim', mainnet_confirm=False, wallets=','.join(spec['names']),
                              plan=None, fast=False, principal=PRINCIPAL, sponsor=SPONSOR, fast_confirm=True,
                              members=None, pool_version=4, beacon_version=3, lock=None, lock_exercise=None,
                              lock_periods=1, S=100000, S_source=None, cycle_run=None)
    mode = spec['mode']
    if mode in ('install', 'makewhole', 'makewhole_state'):
        import gt_pool_cycle as GP  # noqa: E402
        GP.time = fast
        c = GP.PoolCycle(a)
    else:
        c = gt_cycle.Cycle(a)
    c.net = dict(c.net, daemon=f"127.0.0.1:{spec['ports']['daemon']}")
    c.port = {n: int(p) for n, p in spec['ports']['wallets'].items()}
    for n in c.names:
        c.addr[n] = c.wallet(n, 'GetAddress')['address']
    out = {}
    if mode in ('prize', 'withdraw'):
        c.run.state['scids']['prize'] = spec['scid']
        c.run.save()
        gt_cycle.CONTRACTS['prize'] = gt_cycle.PRIZE_VERSIONS['v3.1']
        c.sweep_prize()
        if mode == 'prize' or spec.get('play'):
            out['round'] = c.m3_round()
        c.flush_withdraws()
    elif mode == 'send1':
        c.run.state['scids']['prize'] = spec['scid']
        c.run.save()
        out['txid'] = c.scall(('kat', 'fund', 1), c.names[0], 'prize', 'Fund', dero=SPONSOR)
    elif mode == 'install':
        c.install()
        out['scids'] = dict(c.run.state['scids'])
    elif mode in ('makewhole', 'makewhole_state'):
        c.run.state['scids']['pool'] = spec['scid']
        c.run.save()
        GP.member_address = lambda sv, x, net: spec['outsider']
        tag = 'f' * 64
        c.tags = {c.names[0]: tag}
        c.lockex = {'locks': [{'who': c.names[0]}], 'held': []}
        PV = types.SimpleNamespace(
            epoch_neutrality=lambda sv, e, ours: {'owed': {spec['x']: {'owed': OWED}}, 'boosted': [tag]},
            deposit_precheck=lambda *x, **k: [],
            exercise_epoch=lambda sv, e, ours, lockers, paid, txids: {'paid': dict(paid)})
        GP._pool_v4 = lambda: PV
        if spec.get('kill_in_save'):          # C5: the crash lands inside the run-state write of the txid
            save0 = c.run.save

            def save():
                if any(isinstance(v, dict) and v.get('txid') for v in (c.run.state.get('makewhole_sent') or {}).values()):
                    os.kill(os.getpid(), signal.SIGKILL)
                save0()
            c.run.save = save
        for _ in range(int(spec.get('passes', 1))):
            c.makewhole(7)
            if int(c.vars('pool')[0].get(f"mw7_{spec['x']}", 0) or 0) >= OWED:
                break
        out['mw'] = int(c.vars('pool')[0].get(f"mw7_{spec['x']}", 0) or 0)
    sj = c.secrets.path
    out['secrets'] = {'path': str(sj), 'mode': (sj.stat().st_mode & 0o777) if sj.exists() else None,
                      'held': len(json.loads(sj.read_text())['secrets']) if sj.exists() else 0,
                      'in_repo': Path(ROOT).resolve() in sj.resolve().parents or Path(root).resolve() in sj.resolve().parents}
    print('RESULT ' + json.dumps(out, default=str), flush=True)
    return 0


def units_main(spec_path):
    """U1..U9 in the (possibly mutated) tree; prints RESULT {name: [ok, detail]}."""
    spec = json.loads(Path(spec_path).read_text())
    root = Path(spec['root'])
    sys.path.insert(0, str(root / 'playbooks'))
    import gtlib, gt_cycle, gtjournal  # noqa: E402
    gt_cycle.time = types.SimpleNamespace(time=time.time, time_ns=time.time_ns, sleep=lambda s: None)
    res = {}
    tmp = Path(spec['gthome'])

    def ssend(c, scope, *a):
        with gt_cycle.action_scope(scope):
            return c.send(*a)
    names = ['m1', 'm2']

    def cyc(run_id, port=None):
        c = object.__new__(gt_cycle.Cycle)
        c.a = types.SimpleNamespace(run_id=run_id, network='sim', fast_confirm=True)
        d = tmp / 'runs' / run_id
        c.journal, c.secrets = gtjournal.TxJournal(d, run_id), gtjournal.SecretJournal(d)
        c.resumed_tx, c.bh_of, c.events, c.names = set(), {}, [], names
        c.ev = lambda k, **kw: c.events.append((k, kw))
        c.wait_tx = lambda t, timeout=1800: {'block_height': 5}
        c.landed = lambda txids: None
        if port:
            c.port, c.login = {'m1': port}, {}
        return c

    # U1 / U2 / U3 against the KAT's HTTP fake wallet (real gtlib.rpc_call)
    port = spec['ports']['wallets']['m1']
    c = cyc('u1', port)
    calls0 = spec['calls0']
    try:
        ssend(c, ('u1', 1), 'm1', {'scid': 'a1' * 32, 'sc_rpc': [gtlib.arg_s('entrypoint', 'Refused')], 'transfers': []}, 'prize.Refused')
        res['U1'] = [False, 'no refusal raised']
    except gtlib.WalletRefused as e:
        st = [x['status'] for x in c.journal.all()]
        res['U1'] = [st == ['refused'], {'status': st, 'msg': str(e)[:80]}]
    except Exception as e:  # noqa: BLE001
        res['U1'] = [False, f'{type(e).__name__}: {e}'[:200]]
    res['U1_calls_from'] = calls0
    try:
        t = ssend(c, ('u2', 1), 'm1', {'scid': 'a1' * 32, 'sc_rpc': [gtlib.arg_s('entrypoint', 'Busy')], 'transfers': []}, 'prize.Busy')
        res['U2'] = [bool(t), t[:12]]
    except Exception as e:  # noqa: BLE001
        res['U2'] = [False, f'{type(e).__name__}: {e}'[:200]]
    try:
        p3 = {'scid': 'a1' * 32, 'sc_rpc': [gtlib.arg_s('entrypoint', 'Fund')], 'transfers': []}
        t1 = ssend(c, ('u3', 1), 'm1', p3, 'prize.Fund')
        t2 = ssend(c, ('u3', 1), 'm1', p3, 'prize.Fund')
        res['U3'] = [t1 == t2 and bool(t1), {'t1': t1[:12], 't2': t2[:12]}]
    except Exception as e:  # noqa: BLE001
        res['U3'] = [False, f'{type(e).__name__}: {e}'[:200]]
    # U4
    tab = [("transfer: {'code': -32098, 'message': \"preflight: the SC call fails in the daemon's simulator at the tip ... "
            "Discarded knowingly (entrypoint ProveBlock)\"}", True),
           ("transfer: {'code': -32098, 'message': 'preflight: estimate unavailable: capacity'}", False),
           ("transfer: {'code': -32098, 'message': \"preflight: the SC call fails in the daemon's simulator at the tip ...: "
            "estimate unavailable: capacity\"}", False),
           ('transfer at 127.0.0.1:1: <urlopen error [Errno 61] Connection refused>', False),
           ("transfer: {'code': -32000, 'message': 'insufficient balance'}", True),
           ("transfer: {'code': -32029, 'message': 'rate limited'}", False),
           # R35 verify: -32098 is jrpc2's SystemError for every untyped handler error, transient ones included
           ("transfer: {'code': -32098, 'message': 'somehow the tx could not be built, please retry'}", False),
           ("transfer: {'code': -32098, 'message': 'could not obtain random ring member for scid 00'}", False),
           ("transfer: {'code': -32098, 'message': 'Insufficent funds for scid 00 Need 1 Actual 0'}", True),
           ("transfer: {'code': -32098, 'message': 'preflight: the call needs 30000 storage gas, more than any tx may "
            "provide (20000); nothing was sent'}", True)]
    got = [gtlib.wallet_refusal(m) == want for m, want in tab]
    res['U4'] = [all(got), got]
    # U5
    try:
        sj = gtjournal.SecretJournal(tmp / 'runs' / 'u5')
        sj.put('prize', 'ab' * 32, 0, 'm1', num=1, salt='00' * 16, commit='cd' * 32)
        mode = sj.path.stat().st_mode & 0o777
        try:
            sj.put('prize', 'ab' * 32, 1, 'm1', num=1, salt='00', note=_addr('leak'))
            refused = False
        except gtjournal.JournalRefused:
            refused = True
        try:
            gtjournal.SecretJournal(root / 'playbooks' / 'u5-in-repo')
            inrepo = False
        except gtjournal.JournalRefused:
            inrepo = True
        kept = sj.get('prize', 'ab' * 32, 0, 'm1')
        again = sj.put('prize', 'ab' * 32, 0, 'm1', num=2, salt='11' * 16, commit='ef' * 32)
        res['U5'] = [mode == 0o600 and refused and inrepo and again['num'] == 1 and kept['num'] == 1,
                     {'mode': oct(mode), 'addr_refused': refused, 'in_repo_refused': inrepo, 'first_kept': again['num'] == 1}]
    except Exception as e:  # noqa: BLE001
        res['U5'] = [False, f'{type(e).__name__}: {e}'[:200]]
    # U6
    ents = [{'id': 'a', 'what': 'pool.MakeWhole', 'txids': ['1' * 64, '2' * 64], 'status': 'final'},
            {'id': 'b', 'what': 'prize.Enter', 'txids': ['3' * 64, '4' * 64], 'status': 'final'}]
    cen = gtjournal.census(ents, lambda t: t[0] in '124')
    evs = [{'kind': 'tx_lost', 'who': 'm1', 'what': 'pool.ProveBlock', 'txid': '5' * 64},
           {'kind': 'sc_call', 'who': 'm1', 'sc': 'pool', 'entry': 'ProveBlock', 'txid': '6' * 64},
           {'kind': 'sc_call', 'who': 'm2', 'sc': 'prize', 'entry': 'Draw', 'txid': '7' * 64}]
    la = gtjournal.legacy_actions(evs)
    res['U6'] = [len(cen['duplicates']) == 1 and cen['duplicates'][0]['id'] == 'a' and cen['landed'] == 3
                 and la[0]['txids'] == ['5' * 64, '6' * 64] and la[1]['txids'] == ['7' * 64],
                 {'dups': cen['duplicates'], 'legacy': [len(x['txids']) for x in la]}]
    # U7: gt_pool_close reads a cycle run's makewhole_sent (txid None) + its journal (read-only)
    try:
        import gt_pool_close as GC, gt_pool_cycle as GP  # noqa: E402
        crun = 'u7-cycle'
        cd = tmp / 'runs' / crun
        cd.mkdir(parents=True, exist_ok=True)
        jr = gtjournal.TxJournal(cd, crun)
        how, ent = jr.begin('m1', 'pool.MakeWhole', ('mw', 7, 'x' * 8), 'dd')
        jr.note(ent, 'sent', txid='9' * 64, key='k')
        (cd / 'state.json').write_text(json.dumps({'scids': {'pool': 'b2' * 32}, 'makewhole_sent': {
            f"7_{'x' * 8}": {'txid': None, 'h': 100, 'payer': 'm1', 'scope': ['mw', 7, 'x' * 8]}}}))
        lines0 = len((cd / gtjournal.TXJ_NAME).read_text().splitlines())
        cl = object.__new__(GC.Close)
        cl.a = types.SimpleNamespace(cycle_run=crun)
        cl.height, cl.topoheight = (lambda: 120), (lambda: 120)
        cl.daemon = lambda m, p=None: {'txs': [{'in_pool': True}]}
        fly = cl.makewhole_in_flight(7, 'x' * 8)
        sent = []
        cl.vars = lambda k: ({'version': 4}, 0)
        cl.owners = lambda: {'t' * 64: 'm1'}
        cl.refused, cl.events = [], []
        cl.ev = lambda k, **kw: cl.events.append(k)
        cl.scall = lambda *x, **k: sent.append(x) or 'aa' * 32
        cl.call = lambda *x, **k: sent.append(x) or 'aa' * 32
        PV = types.SimpleNamespace(makewhole_due=lambda sv, owners, h: [{'payer_tag': 't' * 64, 'epoch': 7, 'x': 'x' * 8,
                                                                         'amount': OWED, 'owed': OWED, 'mw': 0}],
                                   deposit_precheck=lambda *x, **k: [])
        GC._pool_v4 = lambda: PV
        GC.version = lambda sv: 4
        out = cl.makewhole_pass()
        lines1 = len((cd / gtjournal.TXJ_NAME).read_text().splitlines())
        res['U7'] = [fly == 'pending' and not sent and out == [] and 'makewhole_in_flight' in cl.events and lines0 == lines1,
                     {'fly': fly, 'sent': len(sent), 'journal_untouched': lines0 == lines1}]
    except Exception as e:  # noqa: BLE001
        res['U7'] = [False, f'{type(e).__name__}: {e}'[:300]]
    # U8 resume_audit over a planted storage
    try:
        c = cyc('u8')
        ascid = 'c3' * 32
        c.run = types.SimpleNamespace(state={'scids': {'audit': ascid}}, save=lambda: None)
        c.P = {'audit': {'bond': 600, 'commitw': 20, 'revealw': 20, 'maxn': 8, 'efee': 1}}
        gt_cycle.CONTRACTS['audit'] = 'gt_audit.bas'
        c.secrets.put('audit', ascid, 3, 'm1', role='sponsor', answer='aa' * 32, salt='s1', commit='c1' * 32)
        c.secrets.put('audit', ascid, 3, 'm2', role='auditor', answer='aa' * 32, salt='s2', commit='c2' * 32)
        st = {'a3_start': 100, 'a3_0_c': _hexs('c2' * 32), 'commitw': 20, 'revealw': 20, 'bond': 600, 'maxn': 8}
        calls = []
        hgt = [125]

        def call(n, key, entry, args=(), dero=0, asset=None):
            calls.append((n, entry))
            if entry == 'Settle':
                st.update(a3_st=1, a3_0_cr=700)
            return 'ee' * 32
        c.call = call
        c.vars = lambda k: (dict(st), 0)
        c.height = lambda: hgt[0]
        c.wait_height = lambda h, timeout=7200: hgt.__setitem__(0, max(hgt[0], h))
        rounds = c.resume_audit()
        want = [('m1', 'RevealSponsor'), ('m2', 'Reveal'), ('m1', 'Settle'), ('m2', 'Withdraw')]
        res['U8'] = [rounds == [3] and calls == want and not c.secrets.of_round('audit', ascid, 3), {'calls': calls}]
    except Exception as e:  # noqa: BLE001
        res['U8'] = [False, f'{type(e).__name__}: {e}'[:300]]
    # U9 resume_service
    try:
        c = cyc('u9')
        sscid = 'd4' * 32
        c.run = types.SimpleNamespace(state={'scids': {'service': sscid}}, save=lambda: None)
        hc = 'e5' * 32
        c.secrets.put('service', sscid, hc[:16], 'm1', 0, doc='d' * 32, salt='s', h=hc)
        how, ent = c.journal.begin('m1', 'service.Commit', ('service', 'Commit', hc), 'dd')
        c.journal.note(ent, 'sent', txid='8' * 64)
        c.journal.note(ent, 'final', txid='8' * 64, h=50)
        c.landed = lambda txids: txids[0] if txids else None
        c.daemon = lambda m, p=None: {'txs': [{'block_height': 50, 'valid_block': 'cd' * 32}]}
        c.topoheight = lambda: 70
        c.height = lambda: 70
        c.wait_height = lambda h, timeout=7200: None
        calls = []
        c.call = lambda n, key, entry, args=(), dero=0, asset=None: calls.append((n, entry)) or 'ff' * 32
        out = c.resume_service()
        res['U9'] = [out == [('m1', 'notarized')] and calls == [('m1', 'Notarize')] and not c.secrets.open_items('service', sscid),
                     {'out': out, 'calls': calls}]
    except Exception as e:  # noqa: BLE001
        res['U9'] = [False, f'{type(e).__name__}: {e}'[:300]]
    # U10 (R35 verify): a crash left an intent-only scoped entry; the wallet holds its key with the OLD request digest
    # (the relaunch re-estimated the gas, so 'fees' differ) and answers like walletapi/rpcserver/r34_preflight.go lookup:
    # the relaunch takes the named txid (1 wallet call, no second tx, entry final) instead of refusing / retrying 8 times
    try:
        c0 = cyc('u10')
        scope10 = ('u10', 1)
        p_old = {'scid': 'a1' * 32, 'sc_rpc': [gtlib.arg_s('entrypoint', 'Fund')], 'transfers': [], 'fees': 300}
        how, ent = c0.journal.begin('m1', 'prize.Fund', scope10, gtjournal.params_digest(p_old))
        held = {c0.journal.idem_key(ent, 0): (json.dumps(p_old, sort_keys=True), '7a' * 32)}
        c = cyc('u10')
        wcalls = []

        def w10(n, m, p):
            wcalls.append(p.get('idempotency_key'))
            q = {k: v for k, v in p.items() if k != 'idempotency_key'}
            got = held.get(p.get('idempotency_key'))
            if got and got[0] != json.dumps(q, sort_keys=True):
                raise RuntimeError("transfer: {'code': -32098, 'message': 'idempotency_key \"%s\" was already used for a "
                                   "different request (txid %s); nothing was sent'}" % (p['idempotency_key'], got[1]))
            raise RuntimeError('a second tx would be built')
        c.wallet = w10
        p_new = dict(p_old, fees=420)
        t10 = ssend(c, scope10, 'm1', p_new, 'prize.Fund')
        e10 = c.journal.all()[-1]
        res['U10'] = [t10 == '7a' * 32 and len(wcalls) == 1 and e10['status'] == 'final' and e10['txids'] == ['7a' * 32],
                      {'txid': str(t10)[:12], 'wallet_calls': len(wcalls), 'status': e10['status']}]
    except Exception as e:  # noqa: BLE001
        res['U10'] = [False, f'{type(e).__name__}: {e}'[:300]]
    print('RESULT ' + json.dumps(res, default=str), flush=True)
    return 0


# ============================================================================ the parent: scenarios
def make_root(tmp, mutant=None):
    """a throw-away tree: the playbooks copied (one file mutated), harness and gametheory linked (read-only use)."""
    r = Path(tmp) / 'root'
    (r / 'playbooks').mkdir(parents=True)
    for f in PB.iterdir():
        if f.is_file():
            shutil.copy2(f, r / 'playbooks' / f.name)
    for d in ('harness', 'gametheory'):
        os.symlink(ROOT / d, r / d)
    if mutant:
        f, a, b = mutant
        p = r / 'playbooks' / f
        s = p.read_text()
        assert s.count(a) == 1, f'anchor lost in {f}'
        p.write_text(s.replace(a, b))
    return r


def run_child(root, gthome, spec, net, kill=None, argv='--child'):
    spec = dict(spec, root=str(root), ports=net.ports())
    sp = Path(gthome).parent / f"spec-{spec.get('mode')}-{time.time_ns()}.json"
    sp.write_text(json.dumps(spec))
    env = dict(os.environ, GT_HOME=str(gthome))
    with net.chain.lock:
        net.chain.kill = dict(kill) if kill else None
        net.chain.killed = False
        p = subprocess.Popen(['nice', '-n', '15', sys.executable, '-I', str(Path(__file__).resolve()), argv, str(sp)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, errors='replace')
        net.chain.child = p
    try:
        out, _ = p.communicate(timeout=CHILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate(timeout=30)
        return {'timeout': True, 'tail': out[-400:]}
    res = next((json.loads(l[7:]) for l in out.splitlines() if l.startswith('RESULT ')), None)
    return {'rc': p.returncode, 'killed': net.chain.killed or p.returncode == -signal.SIGKILL, 'res': res, 'tail': out[-600:]}


def dup_free(ch):
    """every action at most one mined tx: (wallet, entry, args) of applied txs, with Draw / Fund per round."""
    seen = {}
    for t in ch.order:
        x = ch.txs[t]
        if not x['applied']:
            continue
        k = (x['wallet'], x['entry'], json.dumps(x['args'], sort_keys=True), x['entry'] in ('Draw', 'Fund') and x['h_incl'])
        if x['entry'] in ('Enter',):          # one Enter per wallet per round (a fresh commit is still a 2nd Enter)
            k = (x['wallet'], 'Enter')
        if x['entry'] == 'install':
            k = (x['wallet'], 'install', hashlib.sha256(x['params']['sc'].encode()).hexdigest())
        seen[k] = seen.get(k, 0) + 1
    return {str(k): v for k, v in seen.items() if v > 1}


def scenarios(root, tmp):
    out = []
    names = ['m1', 'm2']
    # C1: SIGKILL after both Enters; relaunch past the commit window
    gth = Path(tmp) / 'c1' / 'gt'
    gth.mkdir(parents=True)
    net = Net(names)
    try:
        scid = net.chain.new_prize()
        r1 = run_child(root, gth, {'mode': 'prize', 'run_id': 'c1', 'names': names, 'scid': scid}, net,
                       kill={'entry': 'Enter', 'count': 2, 'mode': 'next_daemon', 'after': 1})
        ch = net.chain
        with ch.lock:
            ch.h = max(ch.h, H0 + CW - 2)       # the relaunch lands past commit - margin, inside the reveal window
        ch.restart_wallets()
        r2 = run_child(root, gth, {'mode': 'prize', 'run_id': 'c1', 'names': names, 'scid': scid}, net)
        k = ch.scs[scid]['k']
        rev = [k.get(f'v0_{j}') for j in range(int(k.get('n0', 0)))]
        bonds = sorted(x for x in ch.payouts if x[1] == 'Withdraw')
        sec = (r2.get('res') or {}).get('secrets') or {}
        ok = (r1.get('killed') and r2.get('rc') == 0 and int(k.get('n0', 0)) == 2 and rev == [1, 1] and k.get('forf0') == 0
              and len(bonds) == 2 and all(b[3] and b[2] == PRINCIPAL + RBOND for b in bonds) and not dup_free(ch)
              and sec.get('mode') == 0o600 and sec.get('held') == 0 and sec.get('in_repo') is False)
        out.append(('C1', bool(ok), {'killed': r1.get('killed'), 'rc2': r2.get('rc'), 'n0': k.get('n0'), 'revealed': rev,
                                     'forf0': k.get('forf0'), 'bonds': bonds, 'dups': dup_free(ch), 'secrets': sec,
                                     'tail': (r2.get('tail') or '')[-300:] if r2.get('rc') else ''}))
    finally:
        net.close()
    # C2: SIGKILL after the first Withdraw was answered (wallets restarted)
    gth = Path(tmp) / 'c2' / 'gt'
    gth.mkdir(parents=True)
    net = Net(names)
    try:
        scid = net.chain.new_prize()
        r1 = run_child(root, gth, {'mode': 'withdraw', 'play': True, 'run_id': 'c2', 'names': names, 'scid': scid}, net,
                       kill={'entry': 'Withdraw', 'count': 1, 'mode': 'next_daemon', 'after': 1})
        # the gt-wallet processes outlive the playbook (start_proc children are not in its fate): no wallet restart here.
        # (A wallet restart while the OTHER Withdraw sits between the wallet's accept and its reply is the residual the
        # wallet's own idempotency store covers; gt_prize Withdraw's x guard makes such a second tx revert, fee only.)
        r2 = run_child(root, gth, {'mode': 'withdraw', 'run_id': 'c2', 'names': names, 'scid': scid}, net)
        ch = net.chain
        k = ch.scs[scid]['k']
        wd = {(ch.txs[t]['wallet'], ch.txs[t]['args'].get('j')): 0 for t in ch.order if ch.txs[t]['entry'] == 'Withdraw'}
        for t in ch.order:
            if ch.txs[t]['entry'] == 'Withdraw':
                wd[(ch.txs[t]['wallet'], ch.txs[t]['args'].get('j'))] += 1
        ok = r1.get('killed') and r2.get('rc') == 0 and k.get('x0_0') == 1 and k.get('x0_1') == 1 and all(v == 1 for v in wd.values()) \
            and len(wd) == 2 and not dup_free(ch)
        out.append(('C2', bool(ok), {'killed': r1.get('killed'), 'rc2': r2.get('rc'), 'withdraw_txs': {str(a): b for a, b in wd.items()},
                                     'x': [k.get('x0_0'), k.get('x0_1')], 'tail': (r2.get('tail') or '')[-300:] if r2.get('rc') else ''}))
    finally:
        net.close()
    # C3: SIGKILL after a pool install was final, before its SCID reached the run state
    gth = Path(tmp) / 'c3' / 'gt'
    gth.mkdir(parents=True)
    net = Net(names)
    try:
        r1 = run_child(root, gth, {'mode': 'install', 'run_id': 'c3', 'names': names}, net,
                       kill={'entry': 'install', 'count': 1, 'mode': 'after_applied', 'after': 7})
        net.chain.restart_wallets()
        r2 = run_child(root, gth, {'mode': 'install', 'run_id': 'c3', 'names': names}, net)
        ch = net.chain
        inst = [t for t in ch.order if ch.txs[t]['entry'] == 'install']
        sc = ((r2.get('res') or {}).get('scids') or {})
        ok = r1.get('killed') and r2.get('rc') == 0 and len(inst) == 2 and sorted(sc.values()) == sorted(inst)
        out.append(('C3', bool(ok), {'killed': r1.get('killed'), 'rc2': r2.get('rc'), 'installs': len(inst),
                                     'state_is_chain': sorted(sc.values()) == sorted(inst), 'tail': (r2.get('tail') or '')[-300:] if r2.get('rc') else ''}))
    finally:
        net.close()
    # C4 / C5: MakeWhole in the pool past MW_SEND_STALE
    for name, extra in (('C4', {}), ('C5', {'kill_in_save': True})):
        gth = Path(tmp) / name.lower() / 'gt'
        gth.mkdir(parents=True)
        net = Net(names)
        try:
            scid = net.chain.new_pool()
            spec = {'mode': 'makewhole', 'run_id': name.lower(), 'names': names, 'scid': scid, 'x': 'ab' * 8,
                    'outsider': _addr('outsider')}
            r1 = run_child(root, gth, dict(spec, **extra), net,
                           kill=None if extra else {'entry': 'MakeWhole', 'count': 1, 'mode': 'next_daemon', 'after': 1})
            net.chain.restart_wallets()
            r2 = run_child(root, gth, dict(spec, passes=400), net)
            ch = net.chain
            mws = [t for t in ch.order if ch.txs[t]['entry'] == 'MakeWhole']
            mw = int(ch.scs[scid]['k'].get(f"mw7_{'ab' * 8}", 0))
            ok = r1.get('killed') and r2.get('rc') == 0 and len(mws) == 1 and mw == OWED
            out.append((name, bool(ok), {'killed': r1.get('killed'), 'rc2': r2.get('rc'), 'makewhole_txs': len(mws), 'mw': mw,
                                         'tail': (r2.get('tail') or '')[-300:] if r2.get('rc') else ''}))
        finally:
            net.close()
    # C6: accepted, the playbook dies before the reply; wallets keep their idempotency store
    gth = Path(tmp) / 'c6' / 'gt'
    gth.mkdir(parents=True)
    net = Net(names)
    try:
        scid = net.chain.new_prize()
        r1 = run_child(root, gth, {'mode': 'send1', 'run_id': 'c6', 'names': names, 'scid': scid}, net,
                       kill={'entry': 'Fund', 'count': 1, 'mode': 'in_transfer'})
        r2 = run_child(root, gth, {'mode': 'send1', 'run_id': 'c6', 'names': names, 'scid': scid}, net)
        ch = net.chain
        funds = [t for t in ch.order if ch.txs[t]['entry'] == 'Fund']
        ok = r1.get('killed') and r2.get('rc') == 0 and len(funds) == 1 and ((r2.get('res') or {}).get('txid') == funds[0])
        out.append(('C6', bool(ok), {'killed': r1.get('killed'), 'rc2': r2.get('rc'), 'fund_txs': len(funds),
                                     'same_txid': bool(funds) and (r2.get('res') or {}).get('txid') == funds[0]}))
    finally:
        net.close()
    # U1..U9 in one child, against a fake wallet that refuses / is busy once / drops one reply
    gth = Path(tmp) / 'u' / 'gt'
    gth.mkdir(parents=True)
    net = Net(names)
    try:
        ch = net.chain
        ch.new_prize()
        ch.refuse['Refused'] = "preflight: the SC call fails in the daemon's simulator at the tip, so on chain it would revert; Discarded knowingly"
        busy = {'n': 0}
        w0 = ch.wallet

        def wallet(n, m, p, drop):
            ent = next((x['value'] for x in (p or {}).get('sc_rpc') or [] if x.get('name') == 'entrypoint'), None)
            if m == 'transfer' and ent == 'Busy' and busy['n'] == 0:
                busy['n'] += 1
                ch.calls.append((n, 'Busy', p.get('idempotency_key')))
                # the real shape: r34_preflight.go wraps the estimator's error (%w) in the 'fails in the simulator' text
                raise RuntimeError("transfer: {'code': -32098, 'message': \"preflight: the SC call fails in the daemon's simulator at the tip, "
                                   "so on chain it would revert and keep the fee; nothing was built or sent: estimate unavailable: capacity, "
                                   "4 simulated calls still running past the deadline\"}")
            return w0(n, m, p, drop)
        ch.wallet = wallet
        ch.drop_once.add('Fund')
        r = run_child(root, gth, {'mode': 'units', 'run_id': 'u', 'names': names, 'gthome': str(gth), 'calls0': 0}, net, argv='--units')
        res = (r.get('res') or {})
        n_ref = sum(1 for x in ch.calls if x[1] == 'Refused')
        n_busy = sum(1 for x in ch.calls if x[1] == 'Busy')
        n_fund_tx = sum(1 for t in ch.order if ch.txs[t]['entry'] == 'Fund')
        n_fund_calls = sum(1 for x in ch.calls if x[1] == 'Fund')
        for k in ('U1', 'U2', 'U3', 'U4', 'U5', 'U6', 'U7', 'U8', 'U9', 'U10'):
            ok, d = (res.get(k) or [False, r.get('tail', '')[-300:]])
            if k == 'U1':
                ok, d = ok and n_ref == 1, {'detail': d, 'wallet_calls': n_ref}
            if k == 'U2':
                ok, d = ok and n_busy == 2, {'detail': d, 'wallet_calls': n_busy}
            if k == 'U3':
                ok, d = ok and n_fund_tx == 1 and n_fund_calls == 2, {'detail': d, 'txs': n_fund_tx, 'wallet_calls': n_fund_calls}
            out.append((k, bool(ok), d))
    finally:
        net.close()
    return out


def run_variant(mutant=None):
    tmp = tempfile.mkdtemp(prefix='kat-r35a-')
    try:
        root = make_root(tmp, mutant)
        return scenarios(root, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _src(f):
    return (PB / f).read_text()


MUTANTS = [
    ('gt_cycle.py', "                x = self.secrets.put('prize', scid, r, n, num=num, salt=salt, commit=c3)\n",
     "                x = {'num': num, 'salt': salt, 'commit': c3}\n", 'the prize secret is not journaled before the Enter'),
    ('gt_cycle.py', "        resume = bool(held) and self.height() <= rs + z['commitw'] + z['revealw']\n",
     "        resume = False\n", 'a held round is not resumed past the commit window (early Draw burns the bonds)'),
    ('gt_cycle.py', "                jr.note(ent, 'sent', txid=txid, key=key)     # write-ahead: before any wait can raise\n",
     "                pass\n", 'the txid is not written ahead of the wait'),
    ('gt_cycle.py', "                    refused = gtlib.wallet_refusal(e)\n", "                    refused = False\n",
     'a -32098 refusal is retried'),
    ('gtjournal.py', "                if last['status'] == 'final':\n", "                if False:\n",
     'a final scoped action is sent again'),
    ('gtjournal.py', "                if last['status'] in OPEN + ('failed',):    # failed: every attempt looked lost; re-checked first\n",
     "                if False:\n", 'an open scoped action is not resumed (new key, second tx)'),
    ('gtjournal.py', "        return hashlib.sha256(f'r35\\x1f{self.run_id}\\x1f{entry[\"id\"]}\\x1f{int(k)}'.encode()).hexdigest()\n",
     "        return hashlib.sha256(f'r35\\x1f{self.run_id}\\x1f{entry[\"id\"]}\\x1f{int(k)}\\x1f{os.getpid()}'.encode()).hexdigest()\n",
     'the idempotency key carries the process (no dedupe across a restart)'),
    ('gtjournal.py', "        why = privacy_scan(text)\n", "        why = []\n", 'the secret journal is not privacy-scanned'),
    ('gtjournal.py', "    os.chmod(tmp, 0o600)\n    os.replace(tmp, path)\n", "    os.chmod(tmp, 0o644)\n    os.replace(tmp, path)\n",
     'the secret file is not 0600'),
    ('gtjournal.py', "    if p == r or r in p.parents:\n", "    if False:\n", 'a journal inside the repository is accepted'),
    ('gtjournal.py', "        if len(got) > 1:\n", "        if len(got) > 2:\n", 'census misses a 2-tx duplicate'),
    ('gt_pool_cycle.py', "    if not txs and jr and sent.get('payer') and sent.get('scope'):\n", "    if False:\n",
     'makewhole_state ignores the journaled txid'),
    ('gt_pool_close.py', "            fly = self.makewhole_in_flight(d['epoch'], d['x'])\n", "            fly = None\n",
     'gt_pool_close pays a make-whole a cycle has in flight'),
    ('gtlib.py', "    return bool(_REFUSAL_RX.search(s)) and not _UNAVAILABLE_RX.search(s)\n", "    return bool(_REFUSAL_RX.search(s))\n",
     'an unavailable estimator is taken for a refusal'),
    ('gt_cycle.py', "        rounds = sorted({int(x['round']) for _k, x in sj.open_items('audit', ascid)})\n", "        rounds = []\n",
     'resume_audit reveals nothing'),
    ('gt_cycle.py', "                        self.scall(('service', 'Notarize', hc), n, 'service', 'Notarize', [arg_s('doc', x['doc']), arg_s('salt', x['salt'])])\n",
     "                        pass\n", 'resume_service does not notarize'),
    ('gt_cycle.py', "                    t_idem = gtlib.idempotent_txid(e) if ent is not None else None\n",
     "                    t_idem = None\n", "the wallet's idempotency answer (txid X) is not taken (U10)"),
    ('gtlib.py', '_REFUSAL_RX = re.compile(r"preflight: the (?:SC )?call (?:fails|needs)|insuffici?ent (?:balance|funds)|offline mode"\n',
     '_REFUSAL_RX = re.compile(r"-32098|insufficient (?:balance|funds)|offline mode"\n',
     'every -32098 (jrpc2 SystemError) is taken for a refusal (U4)'),
]


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--child':
        return child_main(sys.argv[2])
    if len(sys.argv) == 3 and sys.argv[1] == '--units':
        return units_main(sys.argv[2])
    res = run_variant()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {json.dumps(d, default=str)[:400]}")
    good_base = all(ok for _, ok, _ in res)
    caught, valid = 0, []
    for f, a, b, why in MUTANTS:
        if _src(f).count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
        else:
            valid.append((f, a, b, why))
    with ThreadPoolExecutor(max_workers=4) as ex:
        outs = list(ex.map(lambda m: (m, run_variant(m[:3])), valid))
    for (f, a, b, why), r in outs:
        dead = not all(ok for _, ok, _ in r)
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}" + (f" ({', '.join(k for k, ok, _ in r if not ok)})" if dead else ''))
    good = good_base and caught == len(MUTANTS)
    print(f'r35a crash-safe playbook KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
