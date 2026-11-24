package xswd

// r34h GT-B54: an in-process fake daemon for the XSWD daemon-proxy tests. The upstream Daemon subtest dialled
// 127.0.0.1:10102 (whatever local node or wallet listened there) and fell back to two EXTERNAL endpoints; a test
// must never reach a real node or an outside host. This server answers the websocket JSON-RPC subset walletapi.Connect
// (test_connectivity: DERO.Echo, DERO.GetInfo) and the subtest (DERO.Ping, GetInfo, GetHeight, GetRandomAddress,
// GetBlock) call, on an httptest listener bound to 127.0.0.1 with an ephemeral port.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/channel"
	"github.com/creachadair/jrpc2/handler"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/glue/rwc"
	"github.com/deroproject/derohe/rpc"
	"github.com/gorilla/websocket"
)

// testFakeDaemonHeight is the height every fake answer reports.
const testFakeDaemonHeight = 1234

func testFakeDaemonMethods() handler.Map {
	return handler.Map{
		"DERO.Echo": handler.New(func(ctx context.Context, p []string) (string, error) {
			return "DERO " + strings.Join(p, " "), nil
		}),
		"DERO.Ping": handler.New(func(ctx context.Context) (string, error) { return "Pong ", nil }),
		"DERO.GetInfo": handler.New(func(ctx context.Context) (rpc.GetInfo_Result, error) {
			// the wallet refuses a daemon whose network mode differs from its own (test_connectivity)
			return rpc.GetInfo_Result{Height: testFakeDaemonHeight, TopoHeight: testFakeDaemonHeight, Testnet: !globals.IsMainnet(),
				Network: "fake", Total_Supply: 1, Version: "r34h-fake-daemon", Status: "OK"}, nil
		}),
		"DERO.GetHeight": handler.New(func(ctx context.Context) (rpc.Daemon_GetHeight_Result, error) {
			return rpc.Daemon_GetHeight_Result{Height: testFakeDaemonHeight, TopoHeight: testFakeDaemonHeight, Status: "OK"}, nil
		}),
		"DERO.GetRandomAddress": handler.New(func(ctx context.Context) (rpc.GetRandomAddress_Result, error) {
			return rpc.GetRandomAddress_Result{Address: []string{testWalletData[0].Address}, Status: "OK"}, nil
		}),
		"DERO.GetBlock": handler.New(func(ctx context.Context, p rpc.GetBlock_Params) (rpc.GetBlock_Result, error) {
			return rpc.GetBlock_Result{Status: "OK"}, nil
		}),
	}
}

// testFakeDaemon starts the fake daemon and returns its endpoint ("127.0.0.1:port", the form walletapi.Connect dials
// as ws://<endpoint>/ws). It is closed when the test ends.
func testFakeDaemon(t *testing.T) string {
	t.Helper()
	up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		io := rwc.New(c)
		srv := jrpc2.NewServer(testFakeDaemonMethods(), nil).Start(channel.RawJSON(io, io))
		srv.Wait()
	})
	ts := httptest.NewServer(mux) // httptest binds 127.0.0.1:0
	t.Cleanup(ts.Close)
	ep := strings.TrimPrefix(ts.URL, "http://")
	if !strings.HasPrefix(ep, "127.0.0.1:") {
		t.Fatalf("fake daemon is not on loopback: %s", ts.URL)
	}
	return ep
}
