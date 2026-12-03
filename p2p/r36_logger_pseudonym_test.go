package p2p

// r36 B303: connection loggers are named by a pseudonym, never by the peer's address; the address is only at V(3).

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/go-logr/logr"
)

type r36_line struct {
	level int
	err   bool
	name  string
	msg   string
	kv    []interface{}
}

type r36_store struct {
	sync.Mutex
	lines []r36_line
}

// r36_sink records every line with the full logger name it was written under (r31_sink drops names).
type r36_sink struct {
	store *r36_store
	name  string
}

func new_r36_sink() *r36_sink                              { return &r36_sink{store: &r36_store{}} }
func (s *r36_sink) Init(logr.RuntimeInfo)                  {}
func (s *r36_sink) Enabled(int) bool                       { return true }
func (s *r36_sink) WithValues(...interface{}) logr.LogSink { return s }
func (s *r36_sink) WithName(n string) logr.LogSink {
	if s.name != "" {
		n = s.name + "." + n
	}
	return &r36_sink{store: s.store, name: n}
}
func (s *r36_sink) Info(level int, msg string, kv ...interface{}) {
	s.store.Lock()
	defer s.store.Unlock()
	s.store.lines = append(s.store.lines, r36_line{level: level, name: s.name, msg: msg, kv: kv})
}
func (s *r36_sink) Error(err error, msg string, kv ...interface{}) {
	s.store.Lock()
	defer s.store.Unlock()
	s.store.lines = append(s.store.lines, r36_line{err: true, name: s.name, msg: msg + " | " + fmt.Sprint(err), kv: kv})
}
func (s *r36_sink) all() []r36_line {
	s.store.Lock()
	defer s.store.Unlock()
	return append([]r36_line(nil), s.store.lines...)
}

var r36_pseudo_rx = regexp.MustCompile(`^P2P\.(incoming|outgoing)\.peer-[0-9a-f]{8}$`)

// a line shows the address if its logger name, message or any value names the host
func r36_shows(l r36_line, host string) bool {
	if strings.Contains(l.name, host) || strings.Contains(l.msg, host) {
		return true
	}
	for _, v := range l.kv {
		if strings.Contains(fmt.Sprint(v), host) {
			return true
		}
	}
	return false
}

func TestR36ConnLoggerPseudonym(t *testing.T) {
	s := new_r36_sink()
	base := logr.New(s).WithName("P2P")
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.31"), Port: 11011}
	l := conn_logger(base, "incoming", a)
	l.Error(errors.New("invalid PoW"), "This peer should be banned and terminated")
	l.Info("peer offence", "reason", "invalid_pow")
	lines := s.all()
	if len(lines) != 3 {
		t.Fatalf("lines %+v", lines)
	}
	for _, x := range lines {
		if !r36_pseudo_rx.MatchString(x.name) {
			t.Fatalf("logger name %q is not P2P.<direction>.peer-<8 hex>", x.name)
		}
		addr_line := x.level == 3 && x.msg == "connection address"
		if r36_shows(x, "192.0.2.31") != addr_line {
			t.Fatalf("address visibility wrong on %+v (only the V(3) connection-address line may carry it)", x)
		}
	}
	// stable per host for the run (ports aside), distinct across hosts, and not the address
	p1 := conn_pseudonym(a)
	if p1 != conn_pseudonym(&net.UDPAddr{IP: net.ParseIP("192.0.2.31"), Port: 40000}) {
		t.Fatal("the pseudonym of one host changed with the port")
	}
	if p1 == conn_pseudonym(&net.UDPAddr{IP: net.ParseIP("192.0.2.32"), Port: 11011}) {
		t.Fatal("two hosts share a pseudonym")
	}
	if conn_pseudonym(nil) != "peer-unknown" {
		t.Fatal("nil address")
	}
}

// The source scan: no p2p logger is named after an address, and both connection constructors use conn_logger.
func TestR36NoAddressNamedLoggers(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	rx := regexp.MustCompile(`WithName\([^)]*(?i:addr|\.String\(\)|Address\()`)
	uses := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			code := line
			if j := strings.Index(code, "//"); j >= 0 {
				code = code[:j]
			}
			if rx.MatchString(strings.ReplaceAll(code, "WithName(conn_pseudonym(addr))", "")) {
				t.Fatalf("%s:%d names a logger by an address: %s", f, i+1, strings.TrimSpace(line))
			}
			if f == "controller.go" && strings.Contains(code, "logger = conn_logger(logger, ") {
				uses++
			}
		}
	}
	if uses != 2 {
		t.Fatalf("controller.go builds %d connection loggers with conn_logger, want 2 (incoming, outgoing)", uses)
	}
}
