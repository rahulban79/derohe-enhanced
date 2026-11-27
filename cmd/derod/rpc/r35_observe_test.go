package rpc

// r35 (dero-rft §7 B363/B364/B365; R35-P12): observe-only exports and the fail-closed RPC/getwork bind.

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/deroproject/derohe/astrobwt/astrobwtv3"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/metrics"
)

// GL35-12: sum_recovered counts every recovered_panics_total series, a level above 4 and the cron label included.
func TestR35SumRecoveredEveryLevel(t *testing.T) {
	before := sum_recovered()
	metrics.Set.GetOrCreateCounter(`recovered_panics_total{level="7"}`).Inc()
	metrics.Set.GetOrCreateCounter(globals.CRON_PANIC_SERIES).Inc()
	metrics.Set.GetOrCreateCounter(`recovered_panics_total{level="2"}`).Inc()
	if got := sum_recovered() - before; got != 3 {
		t.Fatalf("sum_recovered moved by %d, want 3 (levels 7, cron and 2)", got)
	}
}

// GL35-01 (observe-only): astrobwtv3.RecoveredPanics is exported on /metrics and in GetSyncInfo.
func TestR35PowRecoveredPanicsExported(t *testing.T) {
	atomic.AddUint64(&astrobwtv3.RecoveredPanics, 2)
	defer atomic.AddUint64(&astrobwtv3.RecoveredPanics, ^uint64(1)) // -2: leave the process counter as it was
	want := atomic.LoadUint64(&astrobwtv3.RecoveredPanics)
	var b bytes.Buffer
	metrics.Set.WritePrometheus(&b)
	line := POW_RECOVERED_PANICS + " " + strconv.FormatUint(want, 10) + "\n"
	if !strings.Contains(b.String(), "\n"+line) && !strings.HasPrefix(b.String(), line) {
		t.Fatalf("/metrics has no %q", line)
	}
	if pow_recovered_panics() != want || want < 2 {
		t.Fatalf("GetSyncInfo source %d, want %d", pow_recovered_panics(), want)
	}
	if !strings.Contains(func_body(t, "rpc_dero_getsyncinfo.go", "func GetSyncInfo("), "result.PowRecoveredPanics = pow_recovered_panics()") {
		t.Fatal("GetSyncInfo does not report pow_hash_recovered_panics_total")
	}
}

// CMD-01: the RPC and getwork bind flags fail closed: no fallback to the default port on a bad address.
func TestR35BindAddressesFailClosed(t *testing.T) {
	if a, off, err := RPCBindAddress(map[string]interface{}{"--rpc-bind": "127.0.0.1:notaport"}, false); err == nil || a != "" || off {
		t.Fatalf("invalid --rpc-bind: %q %v %v (a fallback)", a, off, err)
	}
	if a, off, err := RPCBindAddress(map[string]interface{}{"--rpc-bind": "127.0.0.1:0"}, true); err != nil || !off || a != "" {
		t.Fatalf("port 0: %q %v %v", a, off, err)
	}
	if a, _, err := RPCBindAddress(map[string]interface{}{}, false); err != nil || !strings.HasPrefix(a, "127.0.0.1:") {
		t.Fatalf("default: %q %v", a, err)
	}
	if a, _, err := RPCBindAddress(map[string]interface{}{"--rpc-bind": nil}, true); err != nil || !strings.HasPrefix(a, "127.0.0.1:") {
		t.Fatalf("nil flag: %q %v", a, err)
	}
	if a, off, err := GetworkBindAddress(map[string]interface{}{"--getwork-bind": "127.0.0.1:99999"}, 10100); err == nil || a != "" || off {
		t.Fatalf("invalid --getwork-bind: %q %v %v", a, off, err)
	}
	if a, _, err := GetworkBindAddress(map[string]interface{}{"--getwork-bind": "127.0.0.1:47600"}, 10100); err != nil || a != "127.0.0.1:47600" {
		t.Fatalf("explicit getwork: %q %v", a, err)
	}
	// RPCServer_Start binds before it returns: the listener is made there, Run only serves it
	start := func_body(t, "websocket_server.go", "func RPCServer_Start(")
	if !strings.Contains(start, `} else if ln, err = net.Listen("tcp", address); err != nil {`) || !strings.Contains(start, "go r.Run(address, ln)") {
		t.Fatal("RPCServer_Start does not bind synchronously")
	}
	if run := func_body(t, "websocket_server.go", "func (r *RPCServer) Run("); strings.Contains(run, "ListenAndServe") || !strings.Contains(run, "r.srv.Serve(ln)") {
		t.Fatal("Run must serve the listener RPCServer_Start bound")
	}
	// getwork: an invalid flag and a failed Start reach GetworkFailed
	g := func_body(t, "websocket_getwork_server.go", "func Getwork_server() {")
	if strings.Count(g, "getwork_failed(err)") != 2 {
		t.Fatal("Getwork_server does not report both start failures")
	}
	var got error
	saved := GetworkFailed
	defer func() { GetworkFailed = saved }()
	GetworkFailed = func(err error) { got = err }
	getwork_failed(net.ErrClosed)
	if got != net.ErrClosed {
		t.Fatal("getwork_failed does not call GetworkFailed")
	}
}
