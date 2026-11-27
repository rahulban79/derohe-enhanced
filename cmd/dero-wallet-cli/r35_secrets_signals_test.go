package main

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/deroproject/derohe/walletapi"
	"github.com/go-logr/logr"
)

// r35 CMD-06: the environment carries the secrets and wins over argv; argv use is reported; each variable is removed
// from the environment once read.
func TestR35EnvSecretsPrecedence(t *testing.T) {
	args := map[string]interface{}{"--password": "argv-pass", "--electrum-seed": nil, "--rpc-login": nil}
	env := map[string]string{"DERO_WALLET_PASSWORD": "env-pass", "DERO_WALLET_SEED": "w1 w2", "DERO_WALLET_RPC_LOGIN": "u:p"}
	var unset []string
	on_argv := apply_env_secrets(args, func(k string) string { return env[k] }, func(k string) error { unset = append(unset, k); return nil })
	if args["--password"] != "env-pass" || args["--electrum-seed"] != "w1 w2" || args["--rpc-login"] != "u:p" {
		t.Fatalf("args %v", args)
	}
	if len(on_argv) != 1 || on_argv[0] != "--password" {
		t.Fatalf("argv secrets %v, want [--password]", on_argv)
	}
	if len(unset) != 3 {
		t.Fatalf("unset %v", unset)
	}
	// nothing in the environment: argv values stay as given
	args = map[string]interface{}{"--password": "argv-pass", "--electrum-seed": nil, "--rpc-login": nil}
	apply_env_secrets(args, func(string) string { return "" }, nil)
	if args["--password"] != "argv-pass" || args["--electrum-seed"] != nil {
		t.Fatalf("args without env %v", args)
	}
}

// r35 CMD-06: SIGTERM saves and closes the open wallet before the exit, and the file reopens with the state it had.
func TestR35SignalSavesAndClosesWallet(t *testing.T) {
	file := filepath.Join(t.TempDir(), "r35.db")
	w, err := walletapi.Create_Encrypted_Wallet_Random(file, "pw")
	if err != nil {
		t.Fatal(err)
	}
	w.SetRingSize(32) // a change since creation, saved only by a save
	addr := w.GetAddress().String()
	saved_wallet, saved_exit := wallet, exit_func
	defer func() { wallet, exit_func = saved_wallet, saved_exit; exit_once = sync.Once{} }()
	exit_once = sync.Once{}
	wallet = w
	codes := make(chan int, 1)
	exit_func = func(c int) { codes <- c }

	sigs := make(chan os.Signal, 1)
	sigs <- syscall.SIGTERM
	handle_exit_signals(logr.Discard(), sigs)
	if c := <-codes; c != 0 {
		t.Fatalf("exit code %d", c)
	}
	if wallet != nil {
		t.Fatal("wallet still open after the signal")
	}
	w2, err := walletapi.Open_Encrypted_Wallet(file, "pw")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w2.Close_Encrypted_Wallet()
	if w2.GetAddress().String() != addr || w2.GetRingSize() != 32 {
		t.Fatalf("reopened wallet: address match %v ring %d (want 32)", w2.GetAddress().String() == addr, w2.GetRingSize())
	}
}
