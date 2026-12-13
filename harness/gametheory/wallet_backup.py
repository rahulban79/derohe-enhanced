#!/usr/bin/env python3
"""wallet_backup.py — an off-machine backup of the GT mainnet wallets m1..m5 that can be verified (R36g GT-B184, D-GT-107).

The user (2026-12-12): back the GT mainnet wallets up off the machine, with commands to check and operate them. The wallet directory (gtlib.WALLETS / mainnet) holds per wallet an encrypted
wallet file (<n>.db, the wallet's own <n>.db.bak) and its password in plain text (<n>.pass). Wallet file + password =
the coins, so a copy of both may only land inside an ENCRYPTED volume (an AES-256 disk image whose passphrase only the
user holds); a plain destination (an iCloud Drive folder as is) is refused unless --allow-plain names it on purpose.

  snapshot  copies every wallet file (*.db, *.db.bak, *.pass; never *.lock) of --src into --dest, only while no other
            program holds a wallet (the gt-wallet one-opener lock <n>.db.lock, GT-B185, is taken for each copy so the
            earn job / follower cannot write mid-copy), re-reads the source after the copy (a changed source is copied
            again, at most 3 times), and writes MANIFEST.sha256 (name, size, sha-256; no address, no password)
  verify    recomputes every file of --dest against its MANIFEST and against --src: each file is 'same', 'older' (the
            wallet changed since the snapshot: normal for a live wallet, re-run snapshot), 'missing' or 'corrupt'
            (the copy no longer matches its own manifest). Exit 0 only when no file is missing or corrupt.
  --open    (verify) opens each backed-up wallet in a scratch COPY with its backed-up password via `gt-wallet address`
            and prints the address TAIL only (last 6 characters): proves the copy decrypts, never prints the address
Privacy: nothing here prints a full address, a password or a path outside --src/--dest; output is safe for a log.
  python3 -I harness/gametheory/wallet_backup.py snapshot --dest /Volumes/<image> [--src DIR] [--allow-plain]
  python3 -I harness/gametheory/wallet_backup.py verify   --dest /Volumes/<image> [--src DIR] [--open [--gw BIN]]
The user's backup script runs a copy of this file kept beside it (outside the repository) with explicit --src / --gw.
"""
import argparse, fcntl, hashlib, os, plistlib, re, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / 'playbooks'))
WANT = re.compile(r'^(m\d+\.db|m\d+\.db\.bak|[\w,]+\.pass)$')   # the wallet files; never *.lock
MANIFEST = 'MANIFEST.sha256'
TAIL = 6


def default_src():
    import gtlib
    return Path(gtlib.WALLETS) / 'mainnet'


def wallet_files(src):
    """sorted names of the wallet files of src (WANT); a *.lock, a directory or any other file is not one. Pure apart
    from the listing."""
    return sorted(p.name for p in Path(src).iterdir() if p.is_file() and WANT.match(p.name))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def take_lock(db):
    """the gt-wallet one-opener lock of a wallet file (GT-B185: <file>.lock, flock LOCK_EX|LOCK_NB): the open lock file
    or None when another program holds it."""
    f = open(str(db) + '.lock', 'a+')
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def lock_target(src, name):
    """the wallet file whose lock guards `name`: m1.db and m1.db.bak -> m1.db; a password file has none. Pure."""
    m = re.match(r'^(m\d+\.db)(\.bak)?$', name)
    return Path(src) / m.group(1) if m else None


def encrypted_volume(dest, info=None):
    """True when dest lies on an attached disk image that is encrypted (hdiutil info -plist: an image whose
    system-entities mount-point contains dest and whose 'image-encrypted' is true). info: that plist (bytes) for tests."""
    if info is None:
        try:
            info = subprocess.run(['hdiutil', 'info', '-plist'], capture_output=True, timeout=30).stdout
        except (OSError, subprocess.SubprocessError):
            return False
    try:
        doc = plistlib.loads(info)
    except Exception:
        return False
    d = os.path.realpath(dest)
    for img in doc.get('images', []):
        if not img.get('image-encrypted'):
            continue
        for ent in img.get('system-entities', []):
            mp = ent.get('mount-point')
            if mp and (d == os.path.realpath(mp) or d.startswith(os.path.realpath(mp).rstrip('/') + '/')):
                return True
    return False


def snapshot(src, dest, allow_plain=False, info=None, out=print):
    src, dest = Path(src), Path(dest)
    if not allow_plain and not encrypted_volume(dest, info):
        out(f'REFUSED: {dest.name} is not inside an attached encrypted disk image (wallet file + password = the coins); '
            'attach the AES-256 image and pass its mount point, or --allow-plain on purpose')
        return 2
    names = wallet_files(src)
    if not names:
        out('REFUSED: no wallet file in the source')
        return 2
    dest.mkdir(parents=True, exist_ok=True)
    os.chmod(dest, 0o700)
    rows = []
    for n in names:
        lk = None
        tgt = lock_target(src, n)
        if tgt is not None:
            lk = take_lock(tgt)
            if lk is None:
                out(f'REFUSED: {tgt.name} is in use (its one-opener lock is held: the earn job, the follower or a wallet '
                    'session); nothing more copied — re-run in a minute')
                return 3
        try:
            for _ in range(3):
                before = sha256(src / n)
                shutil.copy2(src / n, dest / n)
                after, copy = sha256(src / n), sha256(dest / n)
                if before == after == copy:
                    break
            else:
                out(f'FAILED: {n} kept changing during the copy')
                return 4
        finally:
            if lk is not None:
                lk.close()
        os.chmod(dest / n, 0o600)
        rows.append(f'{copy}  {(dest / n).stat().st_size}  {n}')
    (dest / MANIFEST).write_text('\n'.join(rows) + '\n')
    os.chmod(dest / MANIFEST, 0o600)
    out(f'snapshot: {len(rows)} wallet file(s) copied and hashed -> {MANIFEST}')
    return 0


def read_manifest(dest):
    rows = {}
    for ln in (Path(dest) / MANIFEST).read_text().splitlines():
        p = ln.split()
        if len(p) == 3:
            rows[p[2]] = (p[0], int(p[1]))
    return rows


def verify(src, dest, out=print):
    """[(name, state)] and the exit code: 0 when nothing is missing or corrupt."""
    src, dest = Path(src), Path(dest)
    if not (dest / MANIFEST).is_file():
        out(f'FAILED: no {MANIFEST} in the backup')
        return [], 1
    man = read_manifest(dest)
    res = []
    for n in sorted(set(man) | set(wallet_files(src))):
        if n not in man or not (dest / n).is_file():
            res.append((n, 'missing'))
        elif sha256(dest / n) != man[n][0]:
            res.append((n, 'corrupt'))
        elif (src / n).is_file() and sha256(src / n) != man[n][0]:
            res.append((n, 'older'))
        else:
            res.append((n, 'same'))
    for n, s in res:
        out(f'  {s:8} {n}')
    bad = [n for n, s in res if s in ('missing', 'corrupt')]
    out(f"verify: {len(res)} file(s): {sum(s == 'same' for _, s in res)} same, {sum(s == 'older' for _, s in res)} "
        f"older (re-snapshot), {len(bad)} missing/corrupt")
    return res, (1 if bad else 0)


def tail(addr):
    """the last TAIL characters of an address, never more. Pure."""
    a = (addr or '').strip()
    return ('…' + a[-TAIL:]) if len(a) > TAIL else '?'


def open_check(dest, gw=None, runner=subprocess.run, out=print):
    """open each backed-up wallet (a scratch copy, its backed-up password) with `gt-wallet address`; print the tail."""
    import json
    if gw is None:
        import gtlib
        gw = str(gtlib.BIN / 'gt-wallet')
    dest, bad = Path(dest), 0
    for n in sorted(p.name[:-3] for p in dest.glob('m*.db')):
        pw = dest / f'{n}.pass'
        if not pw.is_file():
            out(f'  {n}: no password file in the backup'); bad += 1
            continue
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o700)
            shutil.copy2(dest / f'{n}.db', Path(td) / f'{n}.db')
            r = runner([gw, 'address', '--file', str(Path(td) / f'{n}.db'), '--mainnet-confirm'], capture_output=True,
                       text=True, timeout=120, env=dict(os.environ, GT_WALLET_PASSWORD=pw.read_text().strip()))
        try:
            addr = json.loads(r.stdout.strip().splitlines()[-1])['address'] if r.returncode == 0 else ''
        except Exception:
            addr = ''
        if addr:
            out(f'  {n}: opens with its backed-up password · address {tail(addr)}')
        else:
            out(f'  {n}: does NOT open (rc {r.returncode})'); bad += 1
    return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('cmd', choices=('snapshot', 'verify'))
    ap.add_argument('--src', default=None)
    ap.add_argument('--dest', required=True)
    ap.add_argument('--allow-plain', action='store_true')
    ap.add_argument('--open', action='store_true')
    ap.add_argument('--gw', default=None, help='the gt-wallet binary for --open (default gtlib.BIN/gt-wallet)')
    a = ap.parse_args(argv)
    src = Path(a.src) if a.src else default_src()
    if a.cmd == 'snapshot':
        return snapshot(src, a.dest, a.allow_plain)
    _, rc = verify(src, a.dest)
    if a.open:
        rc = max(rc, open_check(a.dest, gw=a.gw))
    return rc


if __name__ == '__main__':
    sys.exit(main())
