#!/usr/bin/env python3
"""gt_call_plan.py — r34 close GT-B3: run the mainnet call plan harness/runtime/gt_call_plan_r34.json (call_plan.py,
built by `gas_census.py --plan` from the never_called entrypoints of every current contract version), WITHOUT any
LLM (python3 -I, stdlib only, JSONL events). Wallets, RPC, the ban guard, fees and records are gt_cycle's (Cycle:
serve, call with DERO.GetGasEstimate and the storage-gas fee, vars, wait_height).

Per step, in scenario order:
  version   the SCID the step runs on (the --from-run state, never a tracked file) must run the step's version byte
            for byte (gtlib.code_guard on DERO.GetSC code); else the scenario stops
  wait      a height expression over storage and the scenario's context (e.g. claim_h+window+commitw+1)
  pre       a storage predicate (PRED) on fresh GetSC storage at the tip; false = the step is SKIPPED with its reason
            (nothing is sent that would revert and keep its fee); the r34 wallet preflight refuses a reverting call too
  call      the entrypoint with its resolved args and deposit, one call per `who`
  delegate  a step owned by another playbook (the pool's R4 lock gate) is not sent here: its command is printed
--dry-run (the default) opens no wallet and sends nothing: it checks the versions and evaluates every `pre` that needs
no signer, from read-only GetSC. The record goes to the record outbox: harness/runtime/gt_call_plan_<net>_<ts>.json
(step, entry, outcome, fee, txid prefix; no SCID, no address).

  python3 -I playbooks/gt_call_plan.py --network mainnet [--scenario S ...]                       dry run (read-only)
  python3 -I playbooks/gt_call_plan.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5 [--scenario S]
  python3 -I playbooks/gt_call_plan.py --network sim --run-id R --from-run attest=R,... --wallets m1,m2,m3,m4,m5 --execute
Exit 0 ok · 2 bad input · 3 a version guard failed · 5 mainnet send without --mainnet-confirm · 1 error.
"""
import argparse, datetime, hashlib, json, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gtlib  # noqa: E402
from gtlib import arg_s, arg_u  # noqa: E402

ROOT = gtlib.ROOT
PLAN = ROOT / 'harness/runtime/gt_call_plan_r34.json'
FROM_RUN = {'mainnet': {'attest': 'r34e-mainnet-v4+r34-mainnet-v3', 'audit': 'r34e-mainnet-v4+r34-mainnet-v3',
                        'prize': 'r34e-mainnet-v4+r34-mainnet-v3', 'service': 'r34e-mainnet-v4+r34-mainnet-v3',
                        'pool': 'r34e-pool-mainnet-v4+r34-pool-mainnet-1', 'beacon': 'r34e-pool-mainnet-v4+r34-pool-mainnet-1'}}
# R34e: a key lists its runs joined by '+' (newest generation first); each step runs on the SCID whose on-chain code is
# the step's version byte for byte (pick_scid), so a v4 step never lands on the v3 contract of the same key


def pick_scid(cands, code, fetch):
    """the first SCID in `cands` whose on-chain code (fetch(scid) -> str) equals `code` byte for byte, else cands[0]
    (version_ok then refuses it). Pure apart from fetch."""
    for sc in cands:
        got = fetch(sc)
        if isinstance(got, str) and got.encode('utf-8', 'surrogateescape') == code.encode('utf-8', 'surrogateescape'):
            return sc
    return cands[0] if cands else None
BOUNTY = 1000          # audit-reclaim: the bounty of the path-0 round (returned by Reclaim)
FUND_MIN = 1000        # r34c prize32-refund: the Fund of a round nobody enters (returned by RefundFund)
U = lambda v, k, d=0: int(v.get(k, d) or 0)  # noqa: E731


def _k(key):
    return gtlib.go_render(bytes(key)) if key is not None else None


# ---------------------------------------------------------------- predicates (pure: storage v, tip h, ctx, signer key)
def p_frozen(v, h, ctx, key):
    return (U(v, 'frozen') == 1, 'frozen' if U(v, 'frozen') == 1 else 'not frozen')


def p_mined_k(v, h, ctx, key):
    k = int(ctx.get('mined') or 0)
    return (k > 0, f'{k} miniblocks of the claimer in the range')


def p_claim_open(v, h, ctx, key):
    i = ctx.get('claim')
    if i is None:
        return False, 'no claim made by this scenario'
    s = U(v, f'c{i}s', -1)
    end = U(v, f'c{i}h') + U(v, 'window')
    return (s in (0, 1) and h <= end, f'claim {i} status {s}, challenge until {end}')


def p_has_stake(v, h, ctx, key):
    return ((('st' + _k(key)) in v) and U(v, 'st' + _k(key)) >= U(v, 'minstake'), 'stake >= minstake')


def p_commit_open(v, h, ctx, key):
    i = ctx.get('claim')
    end = U(v, f'c{i}h') + U(v, 'window') + U(v, 'commitw')
    return (i is not None and U(v, f'c{i}s') == 1 and h <= end, f'commit until {end}')


def p_reveal_open(v, h, ctx, key):
    i = ctx.get('claim')
    t = U(v, f'c{i}h') + U(v, 'window') + U(v, 'commitw')
    return (i is not None and t < h <= t + U(v, 'revealw'), f'reveal in ({t}, {t + U(v, "revealw")}]')


def p_finalize_open(v, h, ctx, key):
    i = ctx.get('claim')
    t = U(v, f'c{i}h') + U(v, 'window') + U(v, 'commitw') + U(v, 'revealw')
    return (i is not None and h > t and U(v, f'c{i}s') in (0, 1), f'finalize after {t}')


def p_juror_unclaimed(v, h, ctx, key):
    i = ctx.get('claim')
    return (i is not None and U(v, f'c{i}s') >= 2, f'claim {i} finalized (status {U(v, f"c{i}s")})')


def p_juror_late(v, h, ctx, key):
    i = ctx.get('claim')
    t = U(v, f'c{i}h') + U(v, 'window') + U(v, 'commitw') + 11 * U(v, 'revealw')
    return (i is not None and h > t, f'ClaimJurorFor after {t}')


def p_stake_free(v, h, ctx, key):
    st = U(v, 'st' + _k(key)) if key is not None else 0
    return (st >= U(v, 'minstake'), f'stake {st}')


def p_treasury_pos(v, h, ctx, key):
    return (U(v, 'treasury') > 0, f"treasury {U(v, 'treasury')}")


def p_asset_held(v, h, ctx, key):
    a = ctx.get('assets') or {}
    held = {k: x for k, x in a.items() if k != '0' * 64 and int(x) > 0}
    return (bool(held), f'{len(held)} foreign asset(s) held')


def p_owner_is(v, h, ctx, key):
    o = v.get('owner')
    return (key is not None and isinstance(o, str) and o.lower() == bytes(key).hex(), 'signer is the owner')


def p_pending_is(v, h, ctx, key):
    o = v.get('pend')
    return (key is not None and isinstance(o, str) and o.lower() == bytes(key).hex(), 'signer is the pending owner')


def p_subscribed(v, h, ctx, key):
    """gt_beacon v2 keys a subscription sub_<SHA3(key)>; v3 (AB1-01) sub_<SHA3(SCID bytes + key)> (sim run 3: the v2
    form alone skipped the v3 Unsubscribe)."""
    if key is None:
        return False, 'no signer'
    forms = {'sub_' + hashlib.sha3_256(bytes(key)).hexdigest()}
    sc = ctx.get('scid_beacon')
    if sc:
        forms.add('sub_' + hashlib.sha3_256(bytes.fromhex(sc) + bytes(key)).hexdigest())
    return (bool(forms & set(v)), 'subscribed')


def p_not_subscribed(v, h, ctx, key):
    ok, _ = p_subscribed(v, h, ctx, key)
    return (key is not None and not ok, 'not subscribed')


def p_audit_path0(v, h, ctx, key):
    a = ctx.get('round')
    return (a is not None and U(v, f'a{a}_mode', -1) == 0, f'round {a} mode {v.get(f"a{a}_mode")}')


def p_sb_pos(v, h, ctx, key):
    a = ctx.get('round')
    return (a is not None and U(v, f'a{a}_sb') > 0, f'round {a} reclaimable {U(v, f"a{a}_sb")}')


def p_mat_held(v, h, ctx, key):
    return (int(ctx.get('mat_balance') or 0) >= U(v, 'minmat'), f"MAT {ctx.get('mat_balance')} >= minmat {U(v, 'minmat')}")


def p_mat_staked(v, h, ctx, key):
    s = U(v, 'ms' + _k(key)) if key is not None else 0
    ml = v.get('ml' + _k(key)) if key is not None else None
    if s > 0 and ml is not None and 'rd' in v and U(v, 'rd') <= int(ml):    # R34e: gt_prize UnstakeMAT:20 needs rd > ml
        return (False, f"MAT staked {s}, locked until a Draw moves rd {U(v, 'rd')} past ml {ml}")
    return (s > 0, f'MAT staked {s}')


def p_refund_due(v, h, ctx, key):
    e = refund_epoch(v, h, key)
    return (e is not None, f'refundable epoch {e}')


def p_sweep_due(v, h, ctx, key):
    e = sweep_epoch(v, h)
    return (e is not None, f'sweepable epoch {e}')


def p_r4_lock(v, h, ctx, key):
    return (False, 'delegated to gt_pool_cycle (R4 operator-lock gate, D-GT-54)')


def p_unlock_due(v, h, ctx, key):
    return (False, 'delegated to gt_pool_close (Unlock every matured stake)')


def p_always(v, h, ctx, key):
    return True, 'no precondition'


# r34c integrate: the new generations' entrypoints (gt_attest v4, gt_audit v3.4, gt_prize v3.2, gt_pool v4)
def p_challenger_open(v, h, ctx, key):
    """gt_attest v4 cclaim: claim finalized, the signer is a challenger of it (c<i>xi<key>) and has not pulled (xp)."""
    i = ctx.get('claim')
    if i is None or key is None:
        return False, 'no claim / signer'
    ok = U(v, f'c{i}s') >= 2 and (f'c{i}xi' + _k(key)) in v and (f'c{i}xp' + _k(key)) not in v
    return ok, f'claim {i} status {U(v, f"c{i}s")}, challenger of it, not pulled'


def p_challenger_late(v, h, ctx, key):
    """gt_attest v4 ClaimChallengerFor: finalized and past c<i>h + window + commitw + 11 * revealw."""
    i = ctx.get('claim')
    t = U(v, f'c{i}h') + U(v, 'window') + U(v, 'commitw') + 11 * U(v, 'revealw')
    return (i is not None and U(v, f'c{i}s') >= 2 and h > t, f'ClaimChallengerFor after {t}')


def p_audit_accept_open(v, h, ctx, key):
    """gt_audit v3.4 Accept: the signer is the pending owner and the newest round is past start + commitw + 2 * revealw."""
    ok, why = p_pending_is(v, h, ctx, key)
    na = U(v, 'na')
    end = U(v, f'a{na - 1}_start') + U(v, 'commitw') + 2 * U(v, 'revealw') if na else 0
    return (ok and h > end, f'{why}; newest round closed after {end}')


def p_prize_commit_open(v, h, ctx, key):
    """gt_prize v3.2 Fund: frozen and inside the commit phase of the current round."""
    end = U(v, 'rs') + U(v, 'commitw')
    return (U(v, 'frozen') == 1 and h <= end, f'round {U(v, "rd")} commit phase until {end}')


def p_fund_refundable(v, h, ctx, key):
    """gt_prize v3.2 RefundFund(r): rf<r> set (a draw with no reveal) and the signer's f<r>:<key> > 0."""
    r = ctx.get('fund_round')
    k = f'f{r}:' + _k(key) if key is not None else None
    return (r is not None and f'rf{r}' in v and k in v and U(v, k) > 0, f'round {r} refundable {U(v, k) if k else 0}')


def p_prize_drawable(v, h, ctx, key):
    """gt_prize Draw: frozen and past rs + commitw + revealw."""
    t = U(v, 'rs') + U(v, 'commitw') + U(v, 'revealw')
    return (U(v, 'frozen') == 1 and h > t, f'round {U(v, "rd")} drawable after {t}')


def p_mat_unlocked(v, h, ctx, key):
    """gt_prize v3.2 UnstakeMAT: a stake ms<key> > 0 and, when ml<key> exists (set only by a boosted Enter, r34d
    AUD3-S2: StakeMAT no longer locks), rd > ml<key> (locked until the Draw of that Enter's round)."""
    if key is None:
        return False, 'no signer'
    s = U(v, 'ms' + _k(key))
    if 'ml' + _k(key) not in v:
        return (s > 0, f'MAT staked {s}, no boosted Enter lock')
    ml = U(v, 'ml' + _k(key))
    return (s > 0 and U(v, 'rd') > ml, f'MAT staked {s}, locked through round {ml}, round now {U(v, "rd")}')


def p_delegated(v, h, ctx, key):
    return (False, 'delegated: run the command the step names')


PRED = {n[2:]: f for n, f in list(globals().items()) if n.startswith('p_') and callable(f)}


def refund_epoch(v, h, key):
    """the lowest ended epoch e with W<e> == 0 and a sponsor stake s<e>:<signer> > 0 (gt_service RefundSponsor). Pure."""
    L = U(v, 'epoch')
    if L <= 0 or key is None:
        return None
    for k in sorted(v):
        if k.startswith('W') and k[1:].isdigit():
            e = int(k[1:])
            if (e + 1) * L <= h and U(v, k) == 0 and U(v, f's{e}:' + _k(key)) > 0:
                return e
    return None


def sweep_epoch(v, h):
    """the lowest epoch past cend(e) with commits (C<e>), not swept (sw<e>) and not fully claimed (Z<e> < C<e>). Pure."""
    L = U(v, 'epoch')
    if L <= 0:
        return None
    for k in sorted(v):
        if k.startswith('C') and k[1:].isdigit():
            e = int(k[1:])
            if h >= (e + 1) * L + max(4800, 10 * L) and ('sw%d' % e) not in v and U(v, f'Z{e}') < U(v, k):
                return e
    return None


def wait_height(expr, v, ctx):
    """the height a step waits for: '+'-joined terms of storage keys (window, commitw, revealw, lockh), context values
    (claim_h, round_start, since) and integers, a term may be N*name. Pure."""
    tot = 0
    for t in str(expr).split('+'):
        t = t.strip()
        mul = 1
        if '*' in t:
            a, t = t.split('*', 1)
            mul = int(a)
        if t.isdigit():
            tot += mul * int(t)
        elif t in ctx:
            tot += mul * int(ctx[t])
        else:
            tot += mul * U(v, t)
    return tot


def steps_of(plan, scenarios=None):
    """the plan's steps in order, optionally of the named scenarios only. Pure."""
    st = sorted(plan.get('steps') or [], key=lambda s: int(s.get('order', 0)))
    return expand_then([s for s in st if not scenarios or s['scenario'] in scenarios])


def mat_of(v, fallback):
    """R34e: the MAT asset a prize / service contract accepts is its stored `mat` (the attest SCID it was Initialized
    with; the v3 prize holds the v3 attest), not whichever attest SCID the run selected last. Pure."""
    m = v.get('mat')
    return m.lower() if isinstance(m, str) and len(m) == 64 and all(c in '0123456789abcdefABCDEF' for c in m) else fallback


def expand_then(steps):
    """R34e: a step with then = transfer_back (the plan's ownership hand-over) is followed by the hand-back, so m1 stays
    the owner: Transfer(address(m1)) by the step's signer, then Accept by m1. Unknown `then` values are refused (the
    first mainnet run left a beacon with m2 because the playbook ignored the field). Pure."""
    out = []
    for s in steps:
        t = s.get('then')
        out.append(s)
        if t is None:
            continue
        if t != 'transfer_back':
            raise ValueError(f"step {s.get('order')} {s['scenario']} {s['entry']}: unknown then {t!r}")
        base = {k: v for k, v in s.items() if k not in ('then', 'args', 'dvm_gas', 'est_fee_atomic')}
        out.append(dict(base, entry='Transfer', who=str(s['who']).split(',')[0], args={'a': 'address(m1)'}, pre='owner_is'))
        out.append(dict(base, entry='Accept', who='m1', pre='pending_is'))
    return out


# ---------------------------------------------------------------- the run
class Runner:
    def __init__(self, a):
        import gt_cycle
        self.a, self.gc = a, gt_cycle
        self.net = gtlib.NETWORKS[a.network]
        self.ctx = {}
        self.out = []
        self.cyc = None
        self.scids, self.cands, self._code = {}, {}, {}
        for k, rs in (dict(FROM_RUN.get(a.network, {}), **(a.from_run or {}))).items():
            for r in str(rs).split('+'):
                f = gtlib.GT_HOME / 'runs' / r / 'state.json'
                if f.exists():
                    s = json.loads(f.read_text()).get('scids', {})
                    if k in s and s[k] not in self.cands.get(k, []):
                        self.cands.setdefault(k, []).append(s[k])
            if self.cands.get(k):
                self.scids[k] = self.cands[k][0]

    def onchain_code(self, scid):
        if scid not in self._code:
            self._code[scid] = self.daemon('DERO.GetSC', {'scid': scid, 'code': True, 'variables': False}).get('code', '')
        return self._code[scid]

    def select(self, step):
        """R34e: point self.scids[key] at the SCID that runs this step's version (pick_scid)."""
        rel = step['version'].split('#', 1)[0]
        code = (ROOT / 'gametheory/contracts' / rel).read_text()
        k = step['key']
        self.scids[k] = pick_scid(self.cands.get(k, []), code, self.onchain_code)
        if self.cyc is not None:     # R34e: Cycle.call reads run.state['scids'], so the send goes where the guard looked
            if self.cyc.run.state['scids'].get(k) != self.scids[k]:
                self.cyc.gas_cache = {c: e for c, e in self.cyc.gas_cache.items() if not (isinstance(c, tuple) and c[0] == k)}
            self.cyc.run.state['scids'][k] = self.scids[k]

    def daemon(self, m, p=None):
        return gtlib.rpc_call(self.net['daemon'], m, p)

    def storage(self, key):
        r = self.daemon('DERO.GetSC', {'scid': self.scids[key], 'variables': True, 'code': False})
        self.ctx['assets'] = r.get('balances') or {}
        self.ctx[f'scid_{key}'] = self.scids[key]              # r34c: the v3 beacon subscription key binds the SCID
        return r.get('stringkeys') or {}

    def version_ok(self, step):
        rel, sha = step['version'].split('#', 1)
        code = (ROOT / 'gametheory/contracts' / rel).read_text()
        if gtlib.code_version(rel)['sha12'] != sha:
            raise gtlib.CodeMismatch(f'{rel}: the plan names {sha}, the file is {gtlib.code_version(rel)["sha12"]} (re-plan)')
        got = self.daemon('DERO.GetSC', {'scid': self.scids[step['key']], 'code': True, 'variables': False}).get('code', '')
        return gtlib.code_guard(got, code, f"{step['key']} {self.scids[step['key']][:12]} ({rel})")

    def key_of(self, who):
        if self.cyc is None or who not in self.cyc.addr:
            return None
        return gtlib.address_key(self.cyc.addr[who])

    def who_list(self, step):
        ws = [w.strip() for w in str(step.get('who', '')).split(',') if w.strip()]
        return [self.cyc.names[0] if (w == 'owner' and self.cyc) else ('m1' if w == 'owner' else w) for w in ws]

    def resolve(self, step, who, v):
        """(args, deposit, asset) of one call. Raises KeyError on a value the scenario has not made yet."""
        c, args = self.ctx, []
        for name, spec in (step.get('args') or {}).items():
            sp = str(spec)
            if sp == 'claim':
                val = c['claim']
            elif sp == 'round':
                val = c['round']
            elif sp.startswith('tip-'):
                val = self.height() - int(sp[4:])
            elif sp == 'mined':
                val = c['mined']
            elif sp.startswith('commit_vote('):
                c.setdefault('salt', {})[who] = gtlib.new_password()
                v4 = str(step.get('version', '')).startswith('r34/gt_attest_v4.bas')     # GT-B44: bound to the SCID
                val = gtlib.commit_vote(c['claim'], int(sp[12:-1]), c['salt'][who], self.cyc.addr[who],
                                        scid=self.scids.get('attest') if v4 else None)
            elif sp.startswith('challenger_slot('):         # r34c: the slot c<i>xi<key> of that challenger
                val = U(v, f"c{c['claim']}xi" + _k(self.key_of(sp[16:-1])))
            elif sp == 'fund_round':
                val = c['fund_round']
            elif sp == 'vote_salt':
                val = c['salt'][who]
            elif sp == 'sponsor_commit':
                c['answer'] = hashlib.sha256(f'call-plan:{time.time_ns()}'.encode()).hexdigest()
                c['ssalt'] = gtlib.new_password()
                val = gtlib.audit_sponsor_commit_v3(c['answer'], U(v, 'na'), c['ssalt'])
            elif sp in ('minstake', 'treasury'):
                val = U(v, sp)
            elif sp == 'mat_staked':
                val = U(v, 'ms' + _k(self.key_of(who)))
            elif sp == 'refund_epoch':
                val = refund_epoch(v, self.height(), self.key_of(who))
            elif sp == 'sweep_epoch':
                val = sweep_epoch(v, self.height())
            elif sp == 'hdr_descr':
                val = bytes.fromhex(v.get('descrHdr', '')).decode('utf-8', 'replace') or 'DERO game-theory suite beacon'
            elif sp == 'hdr_icon':
                val = bytes.fromhex(v.get('iconURLHdr', '')).decode('utf-8', 'replace')
            elif sp.startswith('address('):
                val = self.cyc.addr[sp[8:-1]]
            elif sp.startswith('juror_slot('):
                val = c.get('slots', {}).get(sp[11:-1], 0)
            elif sp in ('held_asset', 'held_amount'):
                held = sorted((k, int(x)) for k, x in (c.get('assets') or {}).items() if k != '0' * 64 and int(x) > 0)
                val = held[0][0] if sp == 'held_asset' else held[0][1]
            else:
                val = int(sp) if sp.isdigit() else sp
            args.append(arg_u(name, val) if isinstance(val, int) else arg_s(name, str(val)))
        dep = 0
        d = str(step.get('deposit') or '')
        if d == 'minstake':
            dep = U(v, 'minstake')
        elif d == 'minstake+1':                          # r34d attest4-juror: an escrow whose 10 % cut does not divide
            dep = U(v, 'minstake') + 1
        elif d == 'k*bond':
            dep = int(c['mined']) * U(v, 'bond')
        elif d == 'claim_b':
            dep = U(v, f"c{c['claim']}b")
        elif d == 'bounty':
            dep = BOUNTY
        elif d == 'fund_min':                            # r34c prize32-refund: the smallest Fund (1 atomic would do)
            dep = FUND_MIN
        asset = None
        if str(step.get('asset', '')).startswith('mat:'):
            asset = (c['mat'], U(v, 'minmat'))
        return args, dep, asset

    def height(self):
        return int(self.daemon('DERO.GetInfo')['height'])

    def record(self, step, who, outcome, **kw):
        r = {'order': step['order'], 'scenario': step['scenario'], 'key': step['key'], 'entry': step['entry'], 'who': who,
             'outcome': outcome, 'version': step.get('version'), **kw}     # R34e: the census attributes the call by it
        self.out.append(r)
        print(f"{step['order']:>3} {step['scenario']:<16} {step['entry']:<16} {who or '-':<4} {outcome:<8} "
              f"{kw.get('reason') or kw.get('fee') or ''}")

    def before(self, step):
        """scenario context the next steps need (pure plumbing: mined counts, the claim index, the audit round)."""
        if step['entry'] == 'Claim' and self.cyc:
            h = self.height()
            self.ctx['mined'] = self.cyc.mined_range(self.cyc.addr[self.who_list(step)[0]], h - 60, h - 3)
            self.ctx['nc0'] = U(self.storage('attest'), 'nc')
        if step['entry'] == 'Post':
            self.ctx['na0'] = U(self.storage('audit'), 'na')
        if step['entry'] == 'Fund' and step['key'] == 'prize':     # r34c prize32-refund: the round the Fund goes to
            self.ctx['fund_round'] = U(self.storage('prize'), 'rd')
        if step['entry'] == 'StakeMAT' and self.cyc:
            self.ctx['mat'] = mat_of(self.storage(step['key']), self.scids.get('attest'))   # R34e: the contract's own MAT
            self.ctx['mat_balance'] = self.cyc.balance(self.who_list(step)[0], self.ctx['mat'])

    def after(self, step, v):
        if step['entry'] == 'Claim':
            self.ctx['claim'] = self.gc.claim_index(self.ctx['nc0'], U(v, 'nc'))
            self.ctx['claim_h'] = U(v, f"c{self.ctx['claim']}h")
        if step['entry'] == 'Post':
            if U(v, 'na') != self.ctx['na0'] + 1:
                raise RuntimeError('postcondition: Post reverted')
            self.ctx['round'] = self.ctx['na0']
            self.ctx['round_start'] = U(v, f"a{self.ctx['round']}_start")
        if step['entry'] == 'CommitVote':          # juror slots follow the commit order (c<i>j<k>)
            self.ctx['slots'] = {w: k for k, w in enumerate(self.who_list(step))}

    def run(self, steps, execute):
        stopped = set()
        for st in steps:
            if st['scenario'] in stopped:
                self.record(st, None, 'skipped', reason='an earlier step of this scenario failed')
                continue
            if st['key'] not in self.scids:
                self.record(st, None, 'skipped', reason=f"no SCID for {st['key']} in the run state")
                continue
            try:
                self.select(st)
                self.version_ok(st)
            except gtlib.CodeMismatch as e:
                self.record(st, None, 'refused', reason=str(e)[:160])
                return 3
            if st.get('delegate'):
                self.record(st, None, 'delegate', reason=st['delegate'])
                continue
            if not execute:
                v = self.storage(st['key'])
                needs_signer = st['pre'] not in ('frozen', 'treasury_pos', 'asset_held', 'always', 'prize_commit_open', 'challenger_late', 'prize_drawable')
                ok, why = PRED[st['pre']](v, self.height(), self.ctx, None) if not needs_signer else (None, 'needs the signer')
                self.record(st, None, 'dry-run', reason=f"pre {st['pre']}: {why}" + ('' if ok is None else f' -> {ok}'))
                continue
            try:
                self.before(st)
                if st.get('wait'):
                    self.cyc.wait_height(wait_height(st['wait'], self.storage(st['key']), self.ctx))
                sent = 0
                for who in self.who_list(st):
                    v = self.storage(st['key'])
                    ok, why = PRED[st['pre']](v, self.height(), self.ctx, self.key_of(who))
                    if not ok:
                        self.record(st, who, 'skipped', reason=f"pre {st['pre']}: {why}")
                        continue
                    args, dep, asset = self.resolve(st, who, v)
                    n0 = len(self.cyc.fees)
                    txid = self.cyc.call(who, st['key'], st['entry'], args, dero=dep, asset=asset)
                    f = self.cyc.fees[n0] if len(self.cyc.fees) > n0 else {}
                    self.record(st, who, 'sent', txid_prefix=txid[:12], fee=f.get('fee'), gas_est=f.get('gas_est'))
                    sent += 1
                if not sent:                 # R34e: nothing was sent, so there is no effect to check (a skip, not a revert)
                    continue
                self.after(st, self.storage(st['key']))
            except Exception as e:  # noqa: BLE001 — a failed step stops its scenario, the others go on
                self.record(st, None, 'failed', reason=f'{type(e).__name__}: {e}'[:200])
                stopped.add(st['scenario'])
        return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', choices=list(gtlib.NETWORKS), default='mainnet')   # R35 GT-B134: + testnet
    ap.add_argument('--plan', default=str(PLAN))
    ap.add_argument('--scenario', action='append', default=[])
    ap.add_argument('--wallets', default='m1,m2,m3,m4,m5')
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--from-run', action='append', default=[], help='key=run: the run state whose SCID the key uses')
    ap.add_argument('--execute', action='store_true', help='send the calls (sim; mainnet also needs --mainnet-confirm)')
    ap.add_argument('--mainnet-confirm', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args(argv)
    try:
        plan = json.loads(Path(a.plan).read_text())
        a.from_run = dict(x.split('=', 1) for t in a.from_run for x in t.split(',') if x)
    except (OSError, ValueError) as e:
        print(f'gt_call_plan: {e}; nothing done')
        return 2
    if a.mainnet_confirm:
        a.execute = True
    if a.network == 'mainnet' and a.execute and not a.mainnet_confirm:
        print('mainnet sends need --mainnet-confirm (D-GT-4); nothing done')
        return 5
    r = Runner(a)
    steps = steps_of(plan, set(a.scenario) or None)
    if a.execute:
        import types
        ns = types.SimpleNamespace(run_id=a.run_id or f'r34-call-plan-{a.network}', network=a.network,
                                   mainnet_confirm=a.mainnet_confirm, wallets=a.wallets, plan=None, fast=False)
        r.cyc = r.gc.Cycle(ns)
        r.cyc.run.state['scids'].update(r.scids)
        r.cyc.run.save()
        gtlib.ensure_bins(r.cyc.run, ['gt-wallet'], rebuild=a.rebuild)
        r.cyc.serve()
    try:
        rc = r.run(steps, a.execute)
    finally:
        if r.cyc:
            for n in r.cyc.names:
                gtlib.stop_proc(r.cyc.run, f'cycle-wallet-{n}')
    rec = {'record': 'r34 GT-B3 call plan run (playbooks/gt_call_plan.py)', 'network': a.network, 'executed': a.execute,
           'measured_at': gtlib.now(), 'plan': Path(a.plan).name, 'steps': r.out}
    text = json.dumps(rec, indent=1, sort_keys=True)
    if gtlib.banguard.scan_text(text):
        raise gtlib.banguard.BannedAddress('the call-plan record would carry a banned address')
    if a.execute:
        ts = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
        print('record', gtlib.write_record(f'harness/runtime/gt_call_plan_{a.network}_{ts}.json', text + '\n').name)
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
