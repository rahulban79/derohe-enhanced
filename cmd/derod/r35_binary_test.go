package main

// r35 (dero-rft §7 B365/B366/B367; R35-P11, R35-P24): built-binary exit-code tests. Each case builds THIS derod and
// runs it as an ISOLATED testnet node (testnet.Env: no seed nodes, no NTP; every bind on 127.0.0.1 on a free
// ephemeral port; one never-bound exclusive peer; a temp datadir), so nothing leaves the host and no DERO default
// port is touched. Skipped with -short.

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/deroproject/derohe/testnet"
)

var r35_bin_once sync.Once
var r35_bin_path, r35_bin_err = "", error(nil)

func r35_derod_binary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("built-binary test (-short)")
	}
	r35_bin_once.Do(func() {
		dir, err := os.MkdirTemp("", "r35derodbin")
		if err != nil {
			r35_bin_err = err
			return
		}
		r35_bin_path = filepath.Join(dir, "derod")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", r35_bin_path, ".").CombinedOutput()
		if err != nil {
			r35_bin_err = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if r35_bin_err != nil {
		t.Fatal(r35_bin_err)
	}
	return r35_bin_path
}

// TestMain removes the built binary's temp directory after the package's tests.
func TestMain(m *testing.M) {
	code := m.Run()
	if r35_bin_path != "" {
		os.RemoveAll(filepath.Dir(r35_bin_path))
	}
	os.Exit(code)
}

// r35_free_port is a loopback port nothing listens on now (TCP and UDP), outside every DERO default.
func r35_free_port(t *testing.T) int {
	t.Helper()
	for i := 0; i < 50; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if _, reserved := testnet.ReservedPorts[port]; reserved || (port >= 10100 && port <= 11011) || (port >= 20100 && port <= 21011) || port == 40102 {
			continue
		}
		if u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			u.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

type r35_node struct {
	dir, rpc, getwork, p2p, sink string
}

func r35_new_node(t *testing.T) r35_node {
	hp := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	return r35_node{dir: t.TempDir(), rpc: hp(r35_free_port(t)), getwork: hp(r35_free_port(t)), p2p: hp(r35_free_port(t)), sink: hp(r35_free_port(t))}
}

func (n r35_node) argv(over map[string]string) []string {
	flags := map[string]string{"--data-dir": n.dir, "--rpc-bind": n.rpc, "--getwork-bind": n.getwork, "--p2p-bind": n.p2p,
		"--log-dir": n.dir, "--add-exclusive-node": n.sink, "--p2p-nat": "off"}
	for k, v := range over {
		flags[k] = v
	}
	a := []string{"--testnet"}
	for _, k := range []string{"--data-dir", "--rpc-bind", "--getwork-bind", "--p2p-bind", "--log-dir", "--add-exclusive-node", "--p2p-nat", "--prune-history"} {
		if v, ok := flags[k]; ok {
			a = append(a, k+"="+v)
		}
	}
	return a
}

type r35_proc struct {
	cmd   *exec.Cmd
	stdin *os.File // the write end, held open so Readline blocks instead of seeing EOF
	out   *r35_buf
	done  chan struct{} // closed when the process has exited
	code  int
}

// r35_buf is a bytes.Buffer safe for the exec copier and the test reading it
type r35_buf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *r35_buf) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *r35_buf) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func r35_start(t *testing.T, bin string, argv []string, env ...string) *r35_proc {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, argv...)
	cmd.Env = append(append(os.Environ(), testnet.Env()...), env...)
	cmd.Stdin = r
	out := &r35_buf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.Close()
	p := &r35_proc{cmd: cmd, stdin: w, out: out, done: make(chan struct{})}
	go func() { cmd.Wait(); p.code = cmd.ProcessState.ExitCode(); close(p.done) }()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			cmd.Process.Kill()
			<-p.done
		}
		w.Close()
	})
	return p
}

// R35_DEADLINE_MARGIN: wait gives up this long before the go test -timeout deadline. A test binary killed by its
// -timeout panics without running t.Cleanup, and the derod child (blocked on Readline, waiting for Exit_In_Progress
// after stdin EOF) then ran on as an orphan; go_mutate runs each mutant with -timeout 120s, and a mutant that keeps
// derod running (e.g. a getwork bind failure ignored) left one such orphan per run.
const R35_DEADLINE_MARGIN = 10 * time.Second

// r35_cap is d, shortened so it ends R35_DEADLINE_MARGIN before the test deadline (at least 1 s).
func r35_cap(t *testing.T, d time.Duration) time.Duration {
	if dl, ok := t.Deadline(); ok {
		if rem := time.Until(dl) - R35_DEADLINE_MARGIN; rem < d {
			d = rem
		}
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}

// wait returns the exit code (-1: killed by a signal) or fails after d (capped by r35_cap: the child is always killed
// and reaped before the test binary's own -timeout can fire).
func (p *r35_proc) wait(t *testing.T, d time.Duration) int {
	t.Helper()
	d = r35_cap(t, d)
	select {
	case <-p.done:
		return p.code
	case <-time.After(d):
		p.cmd.Process.Kill()
		<-p.done
		t.Fatalf("derod did not exit within %s; output tail:\n%s", d, r35_tail(p.out.String()))
		return 0
	}
}

func r35_tail(s string) string {
	if len(s) > 3000 {
		return s[len(s)-3000:]
	}
	return s
}

// r35_rpc_up polls DERO.GetHeight on addr until it answers (true) or the process exits / d passes (false).
func r35_rpc_up(p *r35_proc, addr string, d time.Duration) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		resp, err := client.Post("http://"+addr+"/json_rpc", "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"DERO.GetHeight"}`))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return true
			}
		}
		select {
		case <-p.done:
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
	return false
}

func r35_log(t *testing.T, dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "derod.log"))
	return string(b)
}

// CMD-01/CMD-08: bad flags exit 1 before the chain is opened; a port in use exits 1 (ordered), never a fallback.
func TestR35BinaryStartupFailuresExitNonZero(t *testing.T) {
	bin := r35_derod_binary(t)
	for _, c := range []struct {
		name string
		over map[string]string
		want string
	}{
		{"invalid --rpc-bind", map[string]string{"--rpc-bind": "127.0.0.1:notaport"}, "--rpc-bind address is invalid"},
		{"invalid --getwork-bind", map[string]string{"--getwork-bind": "127.0.0.1:99999"}, "--getwork-bind address is invalid"},
		{"--prune-history=1", map[string]string{"--prune-history": "1"}, "--prune-history should be positive"},
	} {
		n := r35_new_node(t)
		p := r35_start(t, bin, n.argv(c.over))
		if code := p.wait(t, 90*time.Second); code != 1 {
			t.Errorf("%s: exit %d, want 1; tail:\n%s", c.name, code, r35_tail(p.out.String()))
		}
		if !strings.Contains(p.out.String(), c.want) {
			t.Errorf("%s: output does not say %q", c.name, c.want)
		}
		if _, err := os.Stat(filepath.Join(n.dir, "testnet", "balances")); err == nil {
			t.Errorf("%s: the chain was opened before the refusal", c.name)
		}
	}
	// a fallback would answer on the testnet default RPC port; nothing may listen there after the refusal
	for _, held := range []string{"rpc", "getwork"} {
		n := r35_new_node(t)
		addr := n.rpc
		if held == "getwork" {
			addr = n.getwork
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		p := r35_start(t, bin, n.argv(nil))
		code := p.wait(t, 120*time.Second)
		l.Close()
		if code != 1 {
			t.Errorf("%s port in use: exit %d, want 1; tail:\n%s", held, code, r35_tail(p.out.String()))
		}
		if want := map[string]string{"rpc": "RPC server cannot start", "getwork": "GETWORK server cannot start"}[held]; !strings.Contains(p.out.String(), want) {
			t.Errorf("%s port in use: output does not say %q; tail:\n%s", held, want, r35_tail(p.out.String()))
		}
	}
}

// CMD-02: SIGHUP on a running node is an ORDERED shutdown (exit 0, the signal logged, "Exit in Progress"); before
// r35 SIGHUP's default action killed it. B367: the documented TESTNET_* recipe starts a testnet node.
func TestR35BinarySIGHUPOrderedShutdown(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) { // R36: a child inherits SIG_IGN (nohup); derod then keeps it ignored by design
		t.Skip("SIGHUP is ignored in this process (started under nohup): the child derod inherits SIG_IGN and, by design (derod_exit_signals), does not exit on it; run the suite with SIGHUP at its default")
	}
	bin := r35_derod_binary(t)
	n := r35_new_node(t)
	p := r35_start(t, bin, n.argv(nil), "TESTNET_MINIMUM_DIFFICULTY=1", "TESTNET_BOOTSTRAP_DIFFICULTY=1")
	if !r35_rpc_up(p, n.rpc, r35_cap(t, 120*time.Second)) {
		code := p.wait(t, 30*time.Second)
		t.Fatalf("testnet node with TESTNET_* did not come up (exit %d); tail:\n%s", code, r35_tail(p.out.String()))
	}
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	code := p.wait(t, 120*time.Second)
	log := r35_log(t, n.dir) + p.out.String()
	if code != 0 {
		t.Fatalf("SIGHUP: exit %d (-1 = killed by the signal), want an ordered exit 0; tail:\n%s", code, r35_tail(log))
	}
	for _, want := range []string{"received signal, shutting down", "hangup", "Exit in Progress"} {
		if !strings.Contains(log, want) {
			t.Errorf("SIGHUP: log does not show %q", want)
		}
	}
}
