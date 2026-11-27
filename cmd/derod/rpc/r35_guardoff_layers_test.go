package rpc

// R35 (run-7 S4 fix): the remote /json_rpc path has two independent layers that keep jrpc2's reserved "rpc." names
// (rpc.serverInfo leaks startTime) from remote callers when the abuse guard is off: ws_hardening's any_reserved
// refusal, and remote_bridge's DisableBuiltin (B355). Each layer masks the other in an end-to-end probe, so a
// mutation of either one alone was MISSED (gm-r23bsec-http-reserved-guardoff). These tests pin each layer on its own.

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/creachadair/jrpc2/jhttp"
)

// remote_bridge itself serves no built-ins
func TestR35RemoteBridgeHasNoBuiltins(t *testing.T) {
	if !remote_bridge_options().DisableBuiltin {
		t.Fatal("remote_bridge serves jrpc2 built-ins (rpc.serverInfo) to remote callers")
	}
}

// with the abuse guard off, ws_hardening refuses a reserved name before any bridge sees it: the bridge is swapped for
// one that DOES serve built-ins, and the control proves that bridge would leak.
func TestR35GuardOffReservedRefusedBeforeBridge(t *testing.T) {
	tb := fresh_abuse(t)
	tb.enabled = false
	const probe = `{"jsonrpc":"2.0","id":1,"method":"rpc.serverInfo"}`
	leaky := jhttp.NewBridge(d, &jhttp.BridgeOptions{Server: options})
	saved := remote_bridge
	remote_bridge = leaky
	defer func() { remote_bridge = saved; leaky.Close() }()

	// control: the swapped bridge answers rpc.serverInfo when reached directly
	req := httptest.NewRequest("POST", "/json_rpc", strings.NewReader(probe))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	leaky.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "startTime") {
		t.Fatalf("control: the built-in bridge did not leak, so this test proves nothing: %s", w.Body.String())
	}

	if b := post_from("198.51.100.123:1000", probe).Body.String(); strings.Contains(b, "startTime") {
		t.Fatalf("guard off: the reserved name reached the bridge: %s", b)
	}
}
