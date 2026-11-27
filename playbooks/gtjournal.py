"""gtjournal.py — R35 GT-B137 / GT-B138 (R35-GT12 / R35-GT13, objective GT-R35-O6): crash-safe playbooks.

Two private journals per playbook run, both in the run directory <GT_HOME>/runs/<run_id>/ (0700), which must lie
OUTSIDE the repository (refused otherwise); neither is ever committed or copied into a record.

  SecretJournal  secrets.json, 0600. The commit secrets of a commit-reveal call ((num, salt, commit) of a gt_prize
                 Enter, (answer, salt, commit) of a gt_audit Post / Enter, (doc, salt, h) of a gt_service Commit) are
                 written and fsync'd BEFORE the send that commits to them. Before R35 they lived only in process memory
                 (gt_cycle.m3_round com, audit_round com / salt_s, m2_epoch notes), so a crash between the commit and
                 the reveal forfeited the bond (gt_prize Draw burns an unrevealed rbond; gt_audit Settle path 0). A
                 relaunch reads the secret back and reveals while the window is open; the secret is deleted once its
                 reveal is final or its window has closed. Every write is scanned first: no DERO address (privkit
                 ADDR_RX), no non-reserved IPv4 and no banned address (banguard) may enter it.
  TxJournal      txjournal.jsonl, 0600, append-only, one fsync'd JSON line per event. Every wallet send is journaled
                 AHEAD: 'intent' before the wallet call, 'sent' with the txid as soon as the wallet answers (before any
                 wait can raise or the process can die), then 'final' / 'lost' / 'refused' / 'failed'. The wallet's
                 idempotency_key is derived from the journal entry (run, wallet, action, scope or args, ordinal, resend
                 index): stable across a restart, with no process start time in it (the R34 key carried t0, so it
                 never deduplicated across a relaunch). A SCOPED action (an explicit scope such as ('prize', r, 'Draw'))
                 is once-only: a relaunch that asks for it again gets the journaled txid (final: returned; sent: waited
                 for; intent only: the same idempotency key again, so a wallet that already sent it answers the first
                 txid) instead of a second tx. An unscoped action is ordinal-keyed; an unscoped entry a crashed process
                 left open is closed 'abandoned' when the journal is reopened (kept for the census).

census() and legacy_actions() feed harness/gametheory/gt_journal_census.py: chain txs against journal entries (and,
for runs from before the journal, against the events.jsonl resend trail), so "0 duplicate sends" is measured.

stdlib only; no network; python3 -I.
"""
import hashlib, json, os, re, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SECRETS_NAME = 'secrets.json'
TXJ_NAME = 'txjournal.jsonl'
OPEN = ('intent', 'sent')                     # an entry in one of these states may still become a tx on chain
CLOSED = ('final', 'refused', 'failed', 'released', 'abandoned')
IGNORED_PARAMS = ('idempotency_key', 'fees')  # not part of what an action IS (fees follow a gas estimate)
_IPV4 = re.compile(r'(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])')


class JournalRefused(RuntimeError):
    """a journal path inside the repository, or a write that would carry an address / IP."""


def outside_repo(path, root=None):
    """the resolved path, or JournalRefused when it is inside the repository `root` (default: this checkout)."""
    p, r = Path(path).resolve(), Path(root or ROOT).resolve()
    if p == r or r in p.parents:
        raise JournalRefused(f'journal path inside the repository ({p.relative_to(r)}); set GT_HOME outside it')
    return p


def _privkit():
    sys.path.insert(0, str(ROOT / 'harness' / 'kit'))
    import privkit  # noqa: E402
    return privkit


def _banguard():
    sys.path.insert(0, str(ROOT / 'harness' / 'gametheory'))
    import banguard  # noqa: E402
    return banguard


def privacy_scan(text):
    """[] when text may be written to a private journal, else the reasons (no values). Fails closed: a scanner that
    cannot be loaded is a reason."""
    why = []
    try:
        if _privkit().ADDR_RX.search(text):
            why.append('a DERO address')
    except Exception as e:  # noqa: BLE001
        why.append(f'privkit unavailable ({type(e).__name__})')
    for m in _IPV4.finditer(text):
        q = [int(x) for x in m.groups()]
        if all(x <= 255 for x in q) and q[0] != 127:
            why.append('an IPv4 address')
            break
    try:
        if _banguard().scan_text(text):
            why.append('a banned address')
    except Exception as e:  # noqa: BLE001
        why.append(f'banguard unavailable ({type(e).__name__})')
    return why


def _fsync_dir(d):
    try:
        fd = os.open(str(d), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_private(path, text):
    """atomic 0600 write: tmp (created 0600) + fsync + rename + directory fsync."""
    path = Path(path)
    tmp = path.with_name(path.name + '.tmp')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def params_digest(p):
    """sha256[:32] of the send parameters minus IGNORED_PARAMS (what the action does: SC, entrypoint args, transfers,
    code). Pure."""
    q = {k: v for k, v in (p or {}).items() if k not in IGNORED_PARAMS}
    return hashlib.sha256(json.dumps(q, sort_keys=True, default=str).encode()).hexdigest()[:32]


class SecretJournal:
    """commit secrets, written before the commit is sent. Keys: mech|scid16|round|wallet|i."""

    def __init__(self, run_dir, root=None):
        d = outside_repo(run_dir, root)
        d.mkdir(parents=True, exist_ok=True)
        self.path = d / SECRETS_NAME
        self.lock = threading.Lock()
        self.doc = {'v': 1, 'secrets': {}}
        if self.path.exists():
            os.chmod(self.path, 0o600)
            self.doc = json.loads(self.path.read_text() or '{}') or self.doc
            self.doc.setdefault('secrets', {})

    @staticmethod
    def key(mech, scid, rnd, wallet, i=0):
        return f'{mech}|{str(scid or "")[:16]}|{rnd}|{wallet}|{i}'

    def _save(self):
        text = json.dumps(self.doc, indent=1, sort_keys=True)
        why = privacy_scan(text)
        if why:
            raise JournalRefused(f'secret journal write refused: it would carry {", ".join(why)}')
        write_private(self.path, text)

    def put(self, mech, scid, rnd, wallet, i=0, **secret):
        """record one secret (write-ahead: call BEFORE the send). An existing key is kept as it is (a relaunch reuses
        the first secret, never a fresh one for the same commit slot). -> the stored record."""
        k = self.key(mech, scid, rnd, wallet, i)
        with self.lock:
            if k in self.doc['secrets']:
                return dict(self.doc['secrets'][k])
            rec = dict(secret, mech=mech, round=rnd, wallet=wallet, i=i, at=time.time())
            self.doc['secrets'][k] = rec
            self._save()
            return dict(rec)

    def get(self, mech, scid, rnd, wallet, i=0):
        with self.lock:
            r = self.doc['secrets'].get(self.key(mech, scid, rnd, wallet, i))
            return dict(r) if r else None

    def of_round(self, mech, scid, rnd):
        """{(wallet, i): record} of one round."""
        p = f'{mech}|{str(scid or "")[:16]}|{rnd}|'
        with self.lock:
            return {(v['wallet'], int(v.get('i', 0))): dict(v) for k, v in self.doc['secrets'].items() if k.startswith(p)}

    def open_items(self, mech, scid):
        """[(key, record)] of every secret of mech on scid still held."""
        p = f'{mech}|{str(scid or "")[:16]}|'
        with self.lock:
            return sorted(((k, dict(v)) for k, v in self.doc['secrets'].items() if k.startswith(p)), key=lambda x: x[0])

    def drop(self, mech, scid, rnd, wallet, i=0):
        """delete a secret once its reveal is final (or its window closed). -> True when one was held."""
        k = self.key(mech, scid, rnd, wallet, i)
        with self.lock:
            if k not in self.doc['secrets']:
                return False
            del self.doc['secrets'][k]
            self._save()
            return True


class TxJournal:
    """the write-ahead txid journal of one run (append-only JSONL, folded into entries by id)."""

    def __init__(self, run_dir, run_id, root=None, readonly=False):
        d = outside_repo(run_dir, root)
        self.readonly = bool(readonly)           # another run's journal (gt_pool_close reading a cycle run): no writes
        if not self.readonly:
            d.mkdir(parents=True, exist_ok=True)
        self.path = d / TXJ_NAME
        self.run_id = str(run_id)
        self.sess = os.urandom(6).hex()          # this process; an open entry of another session was left by a crash
        self.lock = threading.Lock()
        self.entries = {}                        # id -> entry (insertion order = journal order)
        if self.path.exists():
            if not self.readonly:
                os.chmod(self.path, 0o600)
            for line in self.path.read_text().splitlines():
                try:
                    self._fold(json.loads(line))
                except ValueError:               # a torn last line (the crash itself): skipped
                    continue
        if not self.readonly:
            self._reconcile()

    # -- storage
    def _fold(self, ev):
        e = self.entries.get(ev['id'])
        if e is None:
            e = self.entries[ev['id']] = {k: ev.get(k) for k in ('id', 'base', 'scope', 'wallet', 'what', 'digest', 'ord')}
            e.update(txids=[], status=None, h=None, sess=ev.get('sess'), keys=[])
        st = ev.get('ev')
        if ev.get('txid') and ev['txid'] not in e['txids']:
            e['txids'].append(ev['txid'])
        if ev.get('key') and ev['key'] not in e['keys']:
            e['keys'].append(ev['key'])
        if ev.get('h') is not None:
            e['h'] = ev['h']
        if st == 'final' and ev.get('txid'):
            e['final_txid'] = ev['txid']
        e['status'] = st if st != 'lost' else 'sent'      # a lost attempt leaves the action open (a resend follows)
        if st == 'lost':
            e.setdefault('lost', []).append(ev.get('txid'))
        e['last_sess'] = ev.get('sess')
        return e

    def _append(self, ev):
        if self.readonly:
            raise JournalRefused('a read-only journal (another run) is never written')
        ev = dict(ev, sess=self.sess, ts=time.time())
        line = json.dumps(ev, sort_keys=True, default=str) + '\n'
        why = privacy_scan(line)
        if why:
            raise JournalRefused(f'tx journal write refused: it would carry {", ".join(why)}')
        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        return self._fold(ev)

    def _reconcile(self):
        """an UNSCOPED entry another session left open is closed 'abandoned' (its txids stay for the census); a scoped
        one stays open and is resumed by the next call of its scope."""
        for e in list(self.entries.values()):
            if e['status'] in OPEN and e['scope'] is None and e.get('last_sess') != self.sess:
                self._append({'id': e['id'], 'ev': 'abandoned'})

    # -- actions
    @staticmethod
    def base_of(wallet, what, scope, digest):
        return json.dumps([str(wallet), str(what), list(scope) if scope is not None else None,
                           None if scope is not None else digest], default=str)

    def begin(self, wallet, what, scope=None, digest=None):
        """the journal entry this send is (resume or new) and how: ('final' | 'resume' | 'new', entry). Scoped: the
        latest entry of the scope that is final or open is THE action (once-only); one refused / failed / released
        lets a new entry start. Unscoped: a new entry, ordinal = the number of entries with these parameters."""
        sc = tuple(scope) if scope is not None else None
        base = self.base_of(wallet, what, sc, digest)
        with self.lock:
            same = [e for e in self.entries.values() if e['base'] == base]
            if sc is not None and same:
                last = same[-1]
                if last['status'] == 'final':
                    return 'final', dict(last)
                if last['status'] in OPEN + ('failed',):    # failed: every attempt looked lost; re-checked first
                    return 'resume', dict(last)
            ordn = len(same)
            eid = hashlib.sha256(f'{self.run_id}\x1f{base}\x1f{ordn}'.encode()).hexdigest()[:24]
            e = self._append({'id': eid, 'ev': 'intent', 'base': base, 'scope': list(sc) if sc else None,
                              'wallet': str(wallet), 'what': str(what), 'digest': digest, 'ord': ordn})
            return 'new', dict(e)

    def idem_key(self, entry, k):
        """the wallet idempotency_key of resend k of this entry: stable across restarts (no process time). <= 128."""
        return hashlib.sha256(f'r35\x1f{self.run_id}\x1f{entry["id"]}\x1f{int(k)}'.encode()).hexdigest()

    def note(self, entry, ev, txid=None, h=None, key=None, why=None):
        rec = {'id': entry['id'], 'ev': ev}
        if txid:
            rec['txid'] = txid
        if h is not None:
            rec['h'] = int(h)
        if key:
            rec['key'] = key
        if why:
            rec['why'] = str(why)[:160]
        with self.lock:
            return dict(self._append(rec))

    def get(self, eid):
        with self.lock:
            e = self.entries.get(eid)
            return dict(e) if e else None

    def txids_of(self, wallet, what, scope):
        """every txid journaled under (wallet, what, scope), oldest first (a crash-time txid a caller's own state lost)."""
        base = self.base_of(wallet, what, tuple(scope), None)
        with self.lock:
            return [t for e in self.entries.values() if e['base'] == base for t in e['txids']]

    def is_open(self, wallet, what, scope):
        """True when the latest entry of (wallet, what, scope) may still become a tx (intent / sent / failed)."""
        base = self.base_of(wallet, what, tuple(scope), None)
        with self.lock:
            same = [e for e in self.entries.values() if e['base'] == base]
        return bool(same) and same[-1]['status'] in OPEN + ('failed',)

    def release(self, wallet, what, scope, why='released'):
        """close the latest entry of a scope so the next call of it is a NEW action (the caller proved from storage
        that the journaled tx had no effect, e.g. a reverted deposit)."""
        base = self.base_of(wallet, what, tuple(scope), None)
        with self.lock:
            same = [e for e in self.entries.values() if e['base'] == base]
        if same and same[-1]['status'] not in ('released',):
            return self.note(same[-1], 'released', why=why)
        return None

    def all(self):
        with self.lock:
            return [dict(e) for e in self.entries.values()]


def census(entries, landed):
    """duplicates of journaled actions: an entry with more than one txid that `landed(txid)` says is in a valid block.
    -> {'actions', 'sent', 'txids', 'landed', 'duplicates': [{'id', 'what', 'landed'}], 'open'}. Pure given landed."""
    out = {'actions': 0, 'sent': 0, 'txids': 0, 'landed': 0, 'duplicates': [], 'open': 0}
    for e in entries:
        out['actions'] += 1
        tx = list(e.get('txids') or [])
        out['txids'] += len(tx)
        out['sent'] += 1 if tx else 0
        out['open'] += 1 if e.get('status') in OPEN else 0
        got = [t for t in tx if landed(t)]
        out['landed'] += len(got)
        if len(got) > 1:
            out['duplicates'].append({'id': e['id'], 'what': e.get('what'), 'landed': [t[:12] for t in got]})
    return out


def legacy_actions(events):
    """actions of a run from before the journal, from its events.jsonl: each sc_call closes the action of (who, what)
    and takes the txids its tx_lost events named before it (a resend trail). -> [{'who', 'what', 'txids', 'txid'}];
    a tx_lost trail no sc_call closed is an action with txid None. Pure."""
    trail, out = {}, []
    for ev in events:
        k = ev.get('kind')
        if k == 'tx_lost' and ev.get('txid'):
            trail.setdefault((ev.get('who'), ev.get('what')), []).append(ev['txid'])
        elif k == 'sc_call' and ev.get('txid'):
            what = f"{ev.get('sc')}.{ev.get('entry')}"
            lost = trail.pop((ev.get('who'), what), [])
            out.append({'who': ev.get('who'), 'what': what, 'txids': [t for t in lost if t != ev['txid']] + [ev['txid']],
                        'txid': ev['txid']})
    for (who, what), lost in trail.items():
        out.append({'who': who, 'what': what, 'txids': list(lost), 'txid': None})
    return out
