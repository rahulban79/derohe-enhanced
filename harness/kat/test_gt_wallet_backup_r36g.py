#!/usr/bin/env python3
"""test_gt_wallet_backup_r36g.py — KAT: the GT mainnet wallets are backed up verifiably, opened by one program at a
time, and never named in full (R36g GT-B184, GT-B185, GT-B186; D-GT-107, parent D-70).

The user (2026-12-12): back the GT mainnet wallets up off the machine, give commands to check and operate them, and leak nothing but the address tail.

  T1  snapshot refuses a destination that is not inside an attached ENCRYPTED disk image (wallet file + password = the
      coins) and accepts one that is (hdiutil info plist, injected)
  T2  snapshot copies every wallet file (*.db, *.db.bak, *.pass) and no *.lock, writes a manifest with no address and
      no password, and verify reads every file 'same'
  T3  verify: a copy changed after the snapshot is 'corrupt', a deleted copy 'missing' (exit 1); a source that moved on
      is 'older' (exit 0: re-snapshot)
  T4  snapshot refuses (exit 3) while a wallet's one-opener lock (<n>.db.lock) is held, and copies nothing more
  T5  the earn rotation keeps a wallet's last balance when gt-wallet answers 'in use' (exit 3) instead of None, and
      reads the others normally
  T6  open_check prints the address tail only (6 characters), never the address, and flags a wallet that does not open
  T7  source: gt-wallet takes the lock before any wallet is opened and exits 3 on it; the Go test exists; the lock is
      non-blocking
  T8  the earn START survives a held wallet (2026-12-12 12:50: four relaunches died on 'wallet file in use' and the watch
      went STUCK): a successful open caches the address (0600); 'in use' with a cache uses it at once; without a cache
      the start waits and retries instead of dying; any other failure still raises; the start calls wallet_address
  T9  (R36h GT-B200) wallet_env creates ONE wallet's pass (0600) and refuses a comma list before writing anything;
      main() builds no '<--wallet>.pass' from the raw list and calls wallet_env only after the list is split
Offline: no node, no wallet, no gt-wallet is started (runner and hdiutil plist are stubs; files are synthetic).
  python3 -I harness/kat/test_gt_wallet_backup_r36g.py   exit 0 all pass and every planted defect caught · 1 otherwise
"""
import contextlib, fcntl, importlib.util, io, os, plistlib, subprocess, sys, tempfile, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
WB = ROOT / 'harness/gametheory/wallet_backup.py'
EARN = ROOT / 'playbooks/gt_earn.py'
GOMAIN = ROOT / 'cmd/gt-wallet/main.go'
GOLOCK = ROOT / 'cmd/gt-wallet/lock_unix.go'
GOTEST = ROOT / 'cmd/gt-wallet/r36g_lock_test.go'
FAKE = 'dero1qsynthetickataddressnotarealwalletxxxxxxxxxxxxxxxxxxxxxxxxxxtail99'   # synthetic, never decoded


def load(path, src, name):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    m = types.ModuleType(name)
    m.__file__ = str(path)
    with contextlib.redirect_stdout(io.StringIO()):
        exec(compile(src, str(path), 'exec'), m.__dict__)
    return m


def plist(mount, encrypted):
    return plistlib.dumps({'images': [{'image-encrypted': encrypted, 'system-entities': [{'mount-point': mount}]}]})


def mkwallets(d):
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    for n in ('m1', 'm2'):
        (d / f'{n}.db').write_bytes(os.urandom(4096))
        (d / f'{n}.db.bak').write_bytes(os.urandom(4096))
        (d / f'{n}.pass').write_text('0123456789abcdef0123456789abcdef')
    (d / 'm1,m2.pass').write_text('fedcba9876543210fedcba9876543210')
    (d / 'm1.db.lock').write_text('')
    (d / 'notes.txt').write_text('x')


class R:
    def __init__(self, rc, out=''):
        self.returncode, self.stdout, self.stderr = rc, out, ''


def kats(wb, earn, srcs):
    out = []
    quiet = lambda *_: None
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src, dest = td / 'src', td / 'vol' / 'gt'
        mkwallets(src)
        r_plain = wb.snapshot(src, dest, info=plist(str(td / 'vol'), False), out=quiet)
        r_enc = wb.snapshot(src, dest, info=plist(str(td / 'vol'), True), out=quiet)
        out.append(('T1 plain destination refused, encrypted image accepted', r_plain == 2 and r_enc == 0, (r_plain, r_enc)))
        names = sorted(p.name for p in dest.iterdir())
        man = (dest / wb.MANIFEST).read_text() if (dest / wb.MANIFEST).exists() else ''
        res, rc = wb.verify(src, dest, out=quiet)
        want = ['MANIFEST.sha256', 'm1,m2.pass', 'm1.db', 'm1.db.bak', 'm1.pass', 'm2.db', 'm2.db.bak', 'm2.pass']
        out.append(('T2 every wallet file copied, no lock / other file; manifest without address or password; all same',
                    names == want and 'dero1' not in man and '0123456789abcdef' not in man and rc == 0
                    and all(s == 'same' for _, s in res) and len(res) == 7, (names, rc, res)))
        (src / 'm2.db').write_bytes(os.urandom(4096))
        res_o, rc_o = wb.verify(src, dest, out=quiet)
        (dest / 'm1.db').write_bytes(b'torn')
        (dest / 'm1.pass').unlink()
        res_b, rc_b = wb.verify(src, dest, out=quiet)
        d = dict(res_b)
        out.append(('T3 older is exit 0; corrupt and missing are exit 1',
                    rc_o == 0 and dict(res_o).get('m2.db') == 'older' and rc_b == 1 and d.get('m1.db') == 'corrupt'
                    and d.get('m1.pass') == 'missing', (rc_o, res_o, rc_b, res_b)))
        src2, dest2 = td / 'src2', td / 'vol' / 'gt2'
        mkwallets(src2)
        lk = open(str(src2 / 'm1.db') + '.lock', 'a+')
        fcntl.flock(lk.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            r_held = wb.snapshot(src2, dest2, info=plist(str(td / 'vol'), True), out=quiet)
        finally:
            lk.close()
        out.append(('T4 a held one-opener lock refuses the snapshot (exit 3), nothing past it copied',
                    r_held == 3 and not (dest2 / 'm1.db').exists() and not (dest2 / wb.MANIFEST).exists(), r_held))
        calls = []

        def runner(argv, **kw):
            f = argv[argv.index('--file') + 1]
            calls.append(Path(f).name)
            return R(3) if Path(f).name == 'm1.db' else R(0, '{"mature": 4200000, "registered": true}')
        prev = {'m1': 4201229, 'm2': 4309937}
        ev = []
        got = earn.read_balances(['m1', 'm2'], src, ['gw'], 'D', prev, runner=runner, event=lambda k, **f: ev.append((k, f)))
        out.append(('T5 in-use keeps the last balance (not None); the other wallet is read',
                    got == {'m1': 4201229, 'm2': 4200000} and calls == ['m1.db', 'm2.db'] and ev and ev[0][0] == 'earn_balance_wallet_in_use',
                    (got, calls, ev)))
        lines = []

        def gwrun(argv, **kw):
            return R(0, '{"address": "%s"}' % FAKE) if Path(argv[argv.index('--file') + 1]).name == 'm2.db' else R(1, '')
        rc6 = wb.open_check(dest, gw='gw', runner=gwrun, out=lines.append)
        text = '\n'.join(lines)
        out.append(('T6 open_check prints the tail only and flags the wallet that does not open',
                    FAKE not in text and FAKE[-6:] in text and FAKE[:12] not in text and rc6 == 1
                    and 'm1: no password file' in text and 'm2: opens' in text, text))
    with tempfile.TemporaryDirectory() as td8:
        w8 = Path(td8)
        seq, ev8, slept = [R(0, '{"address": "%s"}' % FAKE)], [], []
        a1 = earn.wallet_address('m4', w8, ['gw'], {}, runner=lambda *x, **k: seq.pop(0), sleep=slept.append,
                                 event=lambda k, **f: ev8.append(k))
        cache_ok = (w8 / 'm4.addr').read_text() == FAKE and ((w8 / 'm4.addr').stat().st_mode & 0o777) == 0o600
        seq = [R(3), R(0, '{"address": "OTHER"}')]
        try:
            a2 = earn.wallet_address('m4', w8, ['gw'], {}, runner=lambda *x, **k: seq.pop(0), sleep=slept.append,
                                     event=lambda k, **f: ev8.append(k))
        except RuntimeError as e:
            a2 = f'raised {e}'
        b_ok = a2 == FAKE and not slept and 'earn_wallet_in_use_cached' in ev8
        (w8 / 'm4.addr').unlink()
        seq = [R(3), R(3), R(0, '{"address": "%s"}' % FAKE)]
        try:
            a3 = earn.wallet_address('m4', w8, ['gw'], {}, runner=lambda *x, **k: seq.pop(0), sleep=slept.append,
                                     event=lambda k, **f: ev8.append(k))
        except RuntimeError as e:
            a3 = f'raised {e}'
        c_ok = a3 == FAKE and len(slept) == 2 and ev8.count('earn_wallet_in_use_wait') == 1
        seq = [R(1)]
        try:
            earn.wallet_address('m5', w8, ['gw'], {}, runner=lambda *x, **k: seq.pop(0), sleep=slept.append)
            d_ok = False
        except RuntimeError:
            d_ok = True
        out.append(('T8 a held wallet never kills the earn start (cached address, else wait); other errors raise',
                    a1 == FAKE and cache_ok and b_ok and c_ok and d_ok
                    and 'addrs[nm] = wallet_address(' in srcs['earn'], (a1 == FAKE, cache_ok, b_ok, c_ok, d_ok, a3)))
    with tempfile.TemporaryDirectory() as td9:
        w9 = Path(td9)
        try:
            earn.wallet_env(w9, 'm1,m2')
            refused = False
        except ValueError:
            refused = True
        env9, f9 = earn.wallet_env(w9, 'm3')
        made = sorted(x.name for x in w9.iterdir())
        mode_ok = (os.stat(w9 / 'm3.pass').st_mode & 0o777) == 0o600
        e = srcs['earn']
        i9 = e.find('\ndef main(')
        body9 = e[i9:]
        split9 = body9.find("names = [x for x in a.wallet.split(',') if x]")
        call9 = body9.find('env, f = wallet_env(wdir, a.wallet)')
        src_ok = ("f'{a.wallet}.pass'" not in body9 and split9 > 0 and call9 > split9
                  and body9.find('a.wallet = names[0]') < call9)
        out.append(('T9 no comma-list .pass: one wallet per pass file, created only after the --wallet list is split',
                    refused and made == ['m3.pass'] and mode_ok and env9.get('GT_WALLET_PASSWORD')
                    and f9[1].endswith('m3.db') and src_ok, (refused, made, mode_ok, src_ok)))
    gm, gl = srcs['gomain'], srcs['golock']
    i = gm.find('func run(cmd string, o opts) error {')
    body = gm[i:gm.find('\n\tswitch cmd {', i)] if i >= 0 else ''
    ok7 = ('lockWallet(o.file)' in body and 'errors.Is(err, errWalletInUse)' in gm and 'os.Exit(walletInUseExit)' in gm
           and 'walletInUseExit = 3' in gm and 'syscall.LOCK_EX|syscall.LOCK_NB' in gl
           and GOTEST.exists() and 'func TestR36gGTWalletOneOpener(' in GOTEST.read_text()
           and 'WALLET_IN_USE = 3' in srcs['earn'])
    out.append(('T7 source: lock before any open, exit 3, non-blocking, Go test present, earn knows exit 3', ok7, None))
    return out


MUTANTS = [
    ('wb', "    if not allow_plain and not encrypted_volume(dest, info):", "    if False:", 'T1: a plain destination accepted'),
    ('wb', "WANT = re.compile(r'^(m\\d+\\.db|m\\d+\\.db\\.bak|[\\w,]+\\.pass)$')", "WANT = re.compile(r'^m.*$')", 'T2: lock files copied'),
    ('wb', "        elif sha256(dest / n) != man[n][0]:\n            res.append((n, 'corrupt'))", "        elif False:\n            pass",
     'T3: a torn copy reads same'),
    ('wb', "            if lk is None:\n                out(f'REFUSED: {tgt.name}", "            if False:\n                out(f'REFUSED: {tgt.name}",
     'T4: copied while another program holds the wallet'),
    ('earn', "            bals[nn] = (prev or {}).get(nn)", "            bals[nn] = None", 'T5: in-use becomes unknown (rotation order lost)'),
    ('wb', "    return ('…' + a[-TAIL:]) if len(a) > TAIL else '?'", "    return a", 'T6: the full address printed'),
    ('earn', "        if r.returncode != WALLET_IN_USE:\n            raise", "        if True:\n            raise",
     'T8: a held wallet kills the earn start (the 12:50 defect)'),
    ('earn', "        if cache.exists() and cache.read_text().strip():", "        if False:", 'T8: the cached address ignored'),
    ('earn', "        sleep(every_s)", "        raise RuntimeError('in use')", 'T8: no cache: the start dies instead of waiting'),
    ('earn', "    if not name or ',' in name or '/' in name:", "    if not name:", 'T9: a comma list writes a stray <list>.pass (R36h GT-B200)'),
    ('earn', "    gw = [str(gtlib.BIN / 'gt-wallet')]\n", "    gw = [str(gtlib.BIN / 'gt-wallet')]\n    pf = wdir / f'{a.wallet}.pass'\n",
     'T9: the old early <--wallet>.pass path in main() (the defect line)'),
    ('gomain', "\tlk, err := lockWallet(o.file)", "\tvar lk *os.File\n\tvar err error", 'T7: gt-wallet opens without the lock'),
    ('golock', "syscall.LOCK_EX|syscall.LOCK_NB", "syscall.LOCK_EX", 'T7: a blocking lock (an earn tick would hang)'),
]


def main():
    base = {'wb': WB.read_text(), 'earn': EARN.read_text(), 'gomain': GOMAIN.read_text(), 'golock': GOLOCK.read_text()}

    def run(b):
        return kats(load(WB, b['wb'], 'wallet_backup_kat'), load(EARN, b['earn'], 'gt_earn_kat'), b)
    res = run(base)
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
            hit = not all(ok for _, ok, _ in run(mut))
        except Exception:
            hit = False                                    # a crash is not a catch
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36g wallet backup KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
