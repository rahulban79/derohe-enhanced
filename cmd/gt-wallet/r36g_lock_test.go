package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deroproject/derohe/walletapi"
)

// TestR36gGTWalletOneOpener (R36g GT-B185): a held "<file>.lock" refuses a second opener at once (no wait), run()
// refuses before opening the wallet, and the lock is free again once the holder closes it.
func TestR36gGTWalletOneOpener(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(d, "m1.db")
	l1, err := lockWallet(f)
	if err != nil || l1 == nil {
		t.Fatalf("first lock: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, e := lockWallet(f); done <- e }()
	select {
	case e := <-done:
		if !errors.Is(e, errWalletInUse) {
			t.Fatalf("second lock while held: got %v, want errWalletInUse", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second lock blocked: the lock must be non-blocking")
	}
	if e := run("address", opts{file: f}); !errors.Is(e, errWalletInUse) {
		t.Fatalf("run address while held: got %v, want errWalletInUse before the wallet is opened", e)
	}
	l1.Close()
	l3, err := lockWallet(f)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	l3.Close()
	if walletInUseExit == 1 || walletInUseExit == 2 {
		t.Fatalf("walletInUseExit %d must differ from the usage (2) and error (1) exits", walletInUseExit)
	}
}

// TestR36gGTWalletPasswd (R36g GT-B186): passwd re-encrypts the file with GT_WALLET_NEW_PASSWORD (never argv): the new
// password opens it with the same address, the old one no longer does, and a short or unchanged password is refused
// before the file is touched.
func TestR36gGTWalletPasswd(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(d, "m9.db")
	const oldPW, newPW = "old-test-password-123", "new-test-password-456"
	t.Setenv("GT_WALLET_PASSWORD", oldPW)
	if err := run("create", opts{file: f, mc: true}); err != nil {
		t.Fatalf("create: %v", err)
	}
	w, err := walletapi.Open_Encrypted_Wallet(f, oldPW)
	if err != nil {
		t.Fatalf("open with the old password: %v", err)
	}
	addr := w.GetAddress().String()
	w.Close_Encrypted_Wallet()
	before, _ := os.ReadFile(f)
	for _, bad := range []string{"", "short", oldPW} {
		t.Setenv("GT_WALLET_NEW_PASSWORD", bad)
		if rerr := run("passwd", opts{file: f, mc: true}); rerr == nil {
			t.Fatalf("passwd accepted new password %q", bad)
		}
		if after, _ := os.ReadFile(f); string(after) != string(before) {
			t.Fatalf("a refused passwd (%q) changed the file", bad)
		}
	}
	t.Setenv("GT_WALLET_NEW_PASSWORD", newPW)
	if perr := run("passwd", opts{file: f, mc: true}); perr != nil {
		t.Fatalf("passwd: %v", perr)
	}
	w2, err := walletapi.Open_Encrypted_Wallet(f, newPW)
	if err != nil {
		t.Fatalf("the new password does not open the file: %v", err)
	}
	if got := w2.GetAddress().String(); got != addr {
		t.Fatalf("address changed: %s -> %s", addr[len(addr)-6:], got[len(got)-6:])
	}
	w2.Close_Encrypted_Wallet()
	if _, err := walletapi.Open_Encrypted_Wallet(f, oldPW); err == nil {
		t.Fatal("the old password still opens the file")
	}
}
