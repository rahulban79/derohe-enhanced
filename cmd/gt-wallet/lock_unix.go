//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockWallet (R36g GT-B185): one opener per wallet file. The earn job reads each balance every ~20 min, the follower
// serves the same files, and the user's own wallet session may open them too; the DERO wallet file is rewritten whole
// on save, so two openers can each write it and one copy is lost. Every gt-wallet command that opens a wallet first
// takes an exclusive non-blocking flock on "<file>.lock" (the user's session takes the same lock through its wrapper);
// a held lock is errWalletInUse (exit walletInUseExit) and the caller retries later. The kernel drops the lock when the
// process ends, so a crash never leaves it held.
func lockWallet(file string) (*os.File, error) {
	f, err := os.OpenFile(file+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: %s.lock is held (another gt-wallet, a backup or the user's wallet session)", errWalletInUse, filepath.Base(file))
	}
	return f, nil
}
