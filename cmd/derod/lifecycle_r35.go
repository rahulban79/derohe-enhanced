// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package main

// r35 (dero-rft §7 B365/B366, CMD-01/02/04/08/11/12): fail-closed start-up and lifecycle. Non-consensus: only how
// derod starts, stops and runs console commands changes; blockchain/ and every validation path are untouched.
//
//   - a bad --rpc-bind / --getwork-bind, a port that cannot be bound and every start-up failure exit non-zero (they
//     returned from main, exit status 0, or derod ran on without the server);
//   - SIGHUP (the terminal of a tty-attached derod closing) runs the ordered shutdown instead of killing the node,
//     unless it was ignored at start (nohup), as dero-miner does since r20;
//   - console pop refuses N <= 0, and refuses to pop a node whose tip is fresh unless the operator says so;
//   - the console history, block_export/block_import and graph files live under the node's datadir, not the shared
//     TempDir or /tmp.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	derodrpc "github.com/deroproject/derohe/cmd/derod/rpc"
	"github.com/deroproject/derohe/globals"
)

// derod_exit_signals: SIGINT, SIGTERM and SIGHUP, SIGHUP only when it was not ignored at start (signal.Notify would
// remove the SIG_IGN that nohup installs, and a nohup'd derod would then exit when its terminal closed).
func derod_exit_signals(ignored func(os.Signal) bool) []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// exit_process is os.Exit (a variable so a test sees the status).
var exit_process = os.Exit

// startup_failed logs why derod cannot start, repeats it on stderr (a supervisor's log) and exits 1.
func startup_failed(err error, msg string) {
	logger.Error(err, msg)
	fmt.Fprintf(os.Stderr, "derod: %s: %v\n", msg, err)
	exit_process(1)
}

// exit_status is the status main exits with after the ordered shutdown: 0, or 1 once a subsystem failed at run time
// (the getwork server could not bind).
var exit_status int32

// fail_after_shutdown records a run-time failure, then asks for the ordered shutdown (closing the console so a
// blocked Readline returns); main exits with exit_status 1 after it.
func fail_after_shutdown(err error, msg string, console interface{ Close() error }) {
	logger.Error(err, msg)
	fmt.Fprintf(os.Stderr, "derod: %s: %v\n", msg, err)
	atomic.StoreInt32(&exit_status, 1)
	request_exit()
	if console != nil {
		console.Close()
	}
}

// check_bind_flags refuses an --rpc-bind or --getwork-bind that does not resolve, before anything is opened. The
// RPC port itself is bound by RPCServer_Start, the getwork port by Getwork_server.
func check_bind_flags(args map[string]interface{}, mainnet bool, getwork_port int) error {
	if _, _, err := derodrpc.RPCBindAddress(args, mainnet); err != nil {
		return err
	}
	if _, _, err := derodrpc.GetworkBindAddress(args, getwork_port); err != nil {
		return err
	}
	return nil
}

// POP_FRESH_TIP: a tip younger than this means the node is extending the chain; popping it is the Round 5 mistake
// (rft §5: never pop blocks off a node that is extending at the 18-19 s cadence).
const POP_FRESH_TIP = 5 * time.Minute

// POP_OVERRIDE is the explicit flag that pops a node whose tip is fresh.
const POP_OVERRIDE = "--i-know-the-node-is-healthy"

// pop_request parses "pop [n] [--i-know-the-node-is-healthy]" and decides whether it may run: n must be a positive
// integer, and a tip younger than POP_FRESH_TIP needs the override. Pure. Rewind_Chain (blockchain/) refuses only
// n == 0; a negative n there purged the miniblock pool and printed "Rewind successful".
func pop_request(args []string, tip_age time.Duration) (n int, err error) {
	n = 1
	override := false
	rest := []string{}
	for _, a := range args {
		if a == POP_OVERRIDE {
			override = true
		} else {
			rest = append(rest, a)
		}
	}
	switch len(rest) {
	case 0:
	case 1:
		v, perr := strconv.Atoi(rest[0])
		if perr != nil {
			return 0, fmt.Errorf("POP needs argument n to pop this many blocks from the top")
		}
		n = v
	default:
		return 0, fmt.Errorf("POP needs argument n to pop this many blocks from the top")
	}
	if n <= 0 {
		return 0, fmt.Errorf("pop refused: n must be a positive number of blocks (got %d)", n)
	}
	if tip_age < POP_FRESH_TIP && !override {
		return 0, fmt.Errorf("pop refused: the tip block is %s old, so this node is extending the chain; popping a healthy node forces a recovery. For a stalled node use salvage -> archive -> fastsync, or repeat with %s",
			tip_age.Round(time.Second), POP_OVERRIDE)
	}
	return n, nil
}

// console_dir is <datadir>/console (0700): the console's history, block exports/imports and graph files. They were
// in the shared os.TempDir() (one history for every derod of the user, mainnet and testnet alike) and /tmp.
func console_dir(datadir string) (string, error) {
	dir := filepath.Join(datadir, "console")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// console_history_file is the readline history path, created 0600 (readline itself would create it 0666 & umask).
func console_history_file(datadir string) (string, error) {
	dir, err := console_dir(datadir)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "readline_history")
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing a history file that is a symlink: %s", path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return path, f.Chmod(0600)
}

// console_file is <datadir>/console/<name> ("" and the error when the directory cannot be made).
func console_file(name string) (string, error) {
	dir, err := console_dir(console_datadir())
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// console_datadir is globals.GetDataDirectory (a variable so a test points it at a temp dir).
var console_datadir = globals.GetDataDirectory

// cpu_profile_file is the file of the running console "profile" (nil: none).
var cpu_profile_file *os.File

func stop_cpu_profile() {
	if cpu_profile_file != nil {
		pprof.StopCPUProfile()
		cpu_profile_file.Close()
		cpu_profile_file = nil
	}
}
