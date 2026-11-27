package main

// r35 (CMD-06): secrets from the environment, and a saved, closed wallet on every exit path.
//
// The password, the 25-word recovery seed and the RPC login were accepted on argv only (--password, --electrum-seed,
// --rpc-login), where every local process can read them from the process table for the whole run (the r19 redaction
// covers the log only). They can now come from DERO_WALLET_PASSWORD, DERO_WALLET_SEED and DERO_WALLET_RPC_LOGIN; the
// environment takes precedence, the variables are removed from the process environment once read, and the argv form
// still works but logs a warning. The wallet also caught no signal, and Ctrl-C/EOF at a prompt called os.Exit without
// Close_Encrypted_Wallet: under a supervisor, SIGTERM ended the process without the final save. SIGINT/SIGTERM and the
// prompt exits now go through save_and_exit.

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/go-logr/logr"
)

// secret_env maps each secret option to the environment variable that can carry it instead of argv.
var secret_env = []struct{ option, env string }{
	{"--password", "DERO_WALLET_PASSWORD"},
	{"--electrum-seed", "DERO_WALLET_SEED"},
	{"--rpc-login", "DERO_WALLET_RPC_LOGIN"},
}

// apply_env_secrets fills args from the environment (env wins over argv) and returns the options that were given on
// argv (for the warning). unset removes a variable once read.
func apply_env_secrets(args map[string]interface{}, getenv func(string) string, unset func(string) error) (on_argv []string) {
	for _, s := range secret_env {
		if v, ok := args[s.option]; ok && v != nil {
			on_argv = append(on_argv, s.option)
		}
		if e := getenv(s.env); e != "" {
			args[s.option] = e
			if unset != nil {
				unset(s.env)
			}
		}
	}
	return on_argv
}

func warn_argv_secrets(log logr.Logger, on_argv []string) {
	for _, o := range on_argv {
		log.Info("WARNING: a secret was given on the command line, where other local processes can read it; use the environment instead", "option", o)
	}
}

var (
	exit_once  sync.Once
	exit_func  = os.Exit  // tests stand in
	close_hook = func() { // saves and closes the open wallet, if any (exit_once runs it once)
		if wallet != nil {
			wallet.Close_Encrypted_Wallet()
			wallet = nil
		}
	}
)

// save_and_exit saves and closes the wallet, then exits (once, whichever path comes first).
func save_and_exit(code int) {
	exit_once.Do(func() {
		close_hook()
		exit_func(code)
	})
}

// handle_exit_signals saves and closes the wallet on SIGINT or SIGTERM (sigs is signal.Notify's channel).
func handle_exit_signals(log logr.Logger, sigs <-chan os.Signal) {
	if s, ok := <-sigs; ok {
		log.Info("Signal received, saving and closing the wallet", "signal", s.String())
		save_and_exit(0)
	}
}

func install_exit_signals(log logr.Logger) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go handle_exit_signals(log, sigs)
}
