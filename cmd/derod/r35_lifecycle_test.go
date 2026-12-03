package main

// r35 (dero-rft §7 B365/B366/B367; R35-P11, R35-P24): fail-closed start-up and lifecycle, unit level. The built-binary
// exit-code tests are in r35_binary_test.go.

import (
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
)

func r35_main_src(t *testing.T) string {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// r35_body is the text of the function whose signature starts with sig, up to the next top-level func.
func r35_body(t *testing.T, src, sig string) string {
	i := strings.Index(src, sig)
	if i < 0 {
		t.Fatalf("%q not found", sig)
	}
	body := src[i:]
	if j := strings.Index(body[1:], "\nfunc "); j > 0 {
		body = body[:j+1]
	}
	return body
}

// CMD-02: SIGHUP joins SIGINT/SIGTERM unless it was ignored at start (nohup), and derod's exit_signals use it.
func TestR35DerodExitSignalsSIGHUP(t *testing.T) {
	has := func(sigs []os.Signal, s os.Signal) bool {
		for _, x := range sigs {
			if x == s {
				return true
			}
		}
		return false
	}
	tty := derod_exit_signals(func(os.Signal) bool { return false })
	if !has(tty, syscall.SIGHUP) || !has(tty, syscall.SIGTERM) || !has(tty, os.Interrupt) {
		t.Fatalf("tty-attached: %v", tty)
	}
	if nohup := derod_exit_signals(func(s os.Signal) bool { return s == syscall.SIGHUP }); has(nohup, syscall.SIGHUP) || !has(nohup, syscall.SIGTERM) {
		t.Fatalf("nohup: %v (a Notify(SIGHUP) would undo nohup's SIG_IGN)", nohup)
	}
	// R36 (pipeline_20261128T180445, run under nohup): the rule depends on the start disposition this process inherited
	if want := !signal.Ignored(syscall.SIGHUP); has(exit_signals, syscall.SIGHUP) != want {
		t.Fatalf("exit_signals %v: SIGHUP present %v, want %v (SIGHUP ignored at start: %v)", exit_signals, !want, want, !want)
	}
	if !strings.Contains(r35_main_src(t), "var exit_signals = derod_exit_signals(signal.Ignored)\n") {
		t.Fatal("main.go exit_signals is not derod_exit_signals(signal.Ignored)")
	}
}

// CMD-04: pop refuses N <= 0, a non-number and a fresh tip (unless overridden); a stale tip pops N.
func TestR35PopRequest(t *testing.T) {
	stale, fresh := 2*time.Hour, 20*time.Second
	for _, c := range []struct {
		args []string
		age  time.Duration
		n    int
		ok   bool
	}{
		{nil, stale, 1, true},
		{[]string{"3"}, stale, 3, true},
		{[]string{"0"}, stale, 0, false},
		{[]string{"-5"}, stale, 0, false},
		{[]string{"x"}, stale, 0, false},
		{[]string{"1", "2"}, stale, 0, false},
		{nil, fresh, 0, false},
		{[]string{"2"}, fresh, 0, false},
		{[]string{"2", POP_OVERRIDE}, fresh, 2, true},
		{[]string{POP_OVERRIDE, "-1"}, fresh, 0, false},
		{[]string{"1"}, POP_FRESH_TIP - time.Second, 0, false},
		{[]string{"1"}, POP_FRESH_TIP, 1, true},
	} {
		n, err := pop_request(c.args, c.age)
		if (err == nil) != c.ok || n != c.n {
			t.Errorf("pop %v at tip age %s: n=%d err=%v, want n=%d ok=%v", c.args, c.age, n, err, c.n, c.ok)
		}
	}
	body := r35_body(t, r35_main_src(t), "func readline_loop(")
	i := strings.Index(body, `case command == "pop":`)
	if i < 0 || !strings.Contains(body[i:i+700], "pop_count, err := pop_request(line_parts[1:], tip_age)") ||
		strings.Contains(body[i:i+700], "chain.Rewind_Chain(1)") {
		t.Fatal("the console pop does not go through pop_request")
	}
}

// CMD-12: Ctrl-C at an empty prompt requests the exit (closes Exit_In_Progress), as exit/quit do.
func TestR35CtrlCRequestsExit(t *testing.T) {
	body := r35_body(t, r35_main_src(t), "func readline_loop(")
	i := strings.Index(body, "if err == readline.ErrInterrupt {")
	if i < 0 {
		t.Fatal("no ErrInterrupt branch")
	}
	br := body[i:]
	br = br[:strings.Index(br, "} else {")]
	if !strings.Contains(br, "request_exit()") || !strings.Contains(br, "return nil") {
		t.Fatalf("Ctrl-C branch does not request the exit:\n%s", br)
	}
}

// B367 (GL35-03): per network. Mainnet refuses every override; testnet allows TESTNET_* and refuses the rest.
func TestR35ConsensusEnvRefusalPerNetwork(t *testing.T) {
	savedS, savedL, savedN, savedF := config.Settings, logger, consensus_env_overrides, consensus_env_check_failed
	defer func() {
		config.Settings, logger, consensus_env_overrides, consensus_env_check_failed = savedS, savedL, savedN, savedF
	}()
	logger = funcr.New(func(prefix, args string) {}, funcr.Options{})
	def := config.SettingsStruct{MAINNET_BOOTSTRAP_DIFFICULTY: 10000000, MAINNET_MINIMUM_DIFFICULTY: 100000,
		TESTNET_BOOTSTRAP_DIFFICULTY: 10000, TESTNET_MINIMUM_DIFFICULTY: 10000}
	tn := def
	tn.TESTNET_MINIMUM_DIFFICULTY, tn.TESTNET_BOOTSTRAP_DIFFICULTY = 1, 1
	mn := def
	mn.MAINNET_MINIMUM_DIFFICULTY = 1
	for _, c := range []struct {
		name    string
		s       config.SettingsStruct
		mainnet bool
		refused bool
	}{
		{"defaults mainnet", def, true, false},
		{"defaults testnet", def, false, false},
		{"TESTNET_* on testnet (the recipe)", tn, false, false},
		{"TESTNET_* on mainnet", tn, true, true},
		{"MAINNET_* on mainnet", mn, true, true},
		{"MAINNET_* on testnet", mn, false, true},
	} {
		config.Settings, consensus_env_check_failed = c.s, false
		report_consensus_env_overrides()
		code := -1
		got := refuse_on_consensus_env_overrides(func(x int) { code = x }, c.mainnet)
		if got != c.refused || (c.refused && code != 1) || (!c.refused && code != -1) {
			t.Errorf("%s: refused %v exit %d, want refused %v", c.name, got, code, c.refused)
		}
	}
	// a failed check still refuses on testnet
	consensus_env_check_failed = true
	if code := -1; !refuse_on_consensus_env_overrides(func(x int) { code = x }, false) || code != 1 {
		t.Fatal("failed check not refused on testnet")
	}
	// main runs it after Initialize (InitNetwork) and before the chain is opened
	src := r35_main_src(t)
	ini, ref, start := strings.Index(src, "\tglobals.Initialize() // setup network and proxy\n"),
		strings.Index(src, "refuse_on_consensus_env_overrides(os.Exit, globals.IsMainnet())"),
		strings.Index(src, "blockchain.Blockchain_Start(params)")
	if ini < 0 || ref < ini || start < ref {
		t.Fatalf("order Initialize %d < refusal %d < Blockchain_Start %d does not hold", ini, ref, start)
	}
}

// CMD-01: a bind flag that does not resolve is an error (no fallback), port 0 disables, a good one passes.
func TestR35CheckBindFlags(t *testing.T) {
	for _, c := range []struct {
		args map[string]interface{}
		ok   bool
	}{
		{map[string]interface{}{}, true},
		{map[string]interface{}{"--rpc-bind": "127.0.0.1:47602", "--getwork-bind": "127.0.0.1:47600"}, true},
		{map[string]interface{}{"--rpc-bind": "127.0.0.1:0"}, true},
		{map[string]interface{}{"--rpc-bind": "127.0.0.1:notaport"}, false},
		{map[string]interface{}{"--rpc-bind": "127.0.0.1"}, false},
		{map[string]interface{}{"--getwork-bind": "127.0.0.1:99999"}, false},
	} {
		if err := check_bind_flags(c.args, false, 10100); (err == nil) != c.ok {
			t.Errorf("%v: err %v, want ok %v", c.args, err, c.ok)
		}
	}
	src := r35_main_src(t)
	chk, start := strings.Index(src, "check_bind_flags(globals.Arguments, globals.IsMainnet(), globals.Config.GETWORK_Default_Port)"),
		strings.Index(src, "blockchain.Blockchain_Start(params)")
	if chk < 0 || start < chk {
		t.Fatal("main does not check the bind flags before the chain starts")
	}
	if !strings.Contains(src, "rpcserver, err := derodrpc.RPCServer_Start(params)\n\tif err != nil {") {
		t.Fatal("main discards RPCServer_Start's error")
	}
}

// CMD-08: every start-up failure path exits non-zero.
func TestR35StartupFailuresExitNonZero(t *testing.T) {
	saved, savedL := exit_process, logger
	defer func() { exit_process, logger = saved, savedL }()
	logger = logr.Discard()
	code := -1
	exit_process = func(c int) { code = c }
	startup_failed(os.ErrInvalid, "test")
	if code != 1 {
		t.Fatalf("startup_failed exit %d", code)
	}
	src := r35_main_src(t)
	for _, want := range []string{
		`startup_failed(err, "error Parsing --prune-history ")`,
		`startup_failed(fmt.Errorf("--prune-history should be positive and more than 1"), "invalid argument")`,
		`startup_failed(err, "not pruning")`,
		`startup_failed(err, "Error pruning blockchain ")`,
		`startup_failed(err, "Error starting blockchain")`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("main.go: %s missing", want)
		}
	}
}

// CMD-11: history and console files under <datadir>/console (0700/0600), never TempDir or /tmp; a symlinked history
// file is refused.
func TestR35ConsoleFilesUnderDatadir(t *testing.T) {
	dir := t.TempDir()
	p, err := console_history_file(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "console", "readline_history"); p != want {
		t.Fatalf("history %s, want %s", p, want)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
		t.Fatalf("history mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0700 {
		t.Fatalf("console dir mode %v", fi.Mode().Perm())
	}
	d2 := t.TempDir()
	os.MkdirAll(filepath.Join(d2, "console"), 0700)
	os.Symlink(filepath.Join(d2, "elsewhere"), filepath.Join(d2, "console", "readline_history"))
	if _, err := console_history_file(d2); err == nil {
		t.Fatal("symlinked history accepted")
	}
	saved := console_datadir
	defer func() { console_datadir = saved }()
	console_datadir = func() string { return dir }
	if f, err := console_file("x.block"); err != nil || f != filepath.Join(dir, "console", "x.block") {
		t.Fatalf("console_file %s %v", f, err)
	}
	src := r35_main_src(t)
	for _, bad := range []string{`os.TempDir(), "derod_readline`, `"/tmp/%s.block"`, `"/tmp/graph.dot", start, stop`, `os.Create(filepath.Join(globals.GetDataDirectory(), "cpuprofile.prof"))`} {
		if strings.Contains(src, bad) {
			t.Errorf("main.go still has %s", bad)
		}
	}
}
