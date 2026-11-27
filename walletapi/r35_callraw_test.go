package walletapi

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/channel"
	"github.com/creachadair/jrpc2/handler"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/glue/rwc"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/gorilla/websocket"
)

// r35 B359 (WA-02): a caller that saw the wallet online while a reconnect cleared the client gets errDaemonOffline
// from CallRaw (XSWD's DERO.* proxy dereferenced the nil client and panicked), and Connect marks the wallet online only
// after the client is installed.
func TestR35CallRawNilClientOffline(t *testing.T) {
	savedEndpoint := Daemon_Endpoint_Active
	t.Cleanup(func() { Daemon_Endpoint_Active = savedEndpoint })
	drop_rpc_client()
	saved := IsConnected()
	defer setConnected(saved)
	setConnected(true) // the window: flag still true, client already nil
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("CallRaw panicked on a nil client: %v", r)
		}
	}()
	if _, err := CallRaw("DERO.Ping", nil); !errors.Is(err, errDaemonOffline) {
		t.Fatalf("CallRaw on a nil client: %v, want errDaemonOffline", err)
	}
}

func TestR35ConnectFailedDialStaysOffline(t *testing.T) {
	savedEndpoint := Daemon_Endpoint_Active
	t.Cleanup(func() { Daemon_Endpoint_Active = savedEndpoint })
	saved := IsConnected()
	defer setConnected(saved)
	setConnected(true)
	Connect("127.0.0.1:1") // nothing listens on port 1
	if IsConnected() {
		t.Fatal("a failed dial left the wallet online")
	}
	rpc_client_mu.RLock()
	nilRPC := rpc_client.RPC == nil
	rpc_client_mu.RUnlock()
	if !nilRPC {
		t.Fatal("a failed dial left a client installed")
	}
}

// r35 B360 (WA-04) on the wire: a fake daemon takes DERO.SendRawTransaction into its pool and never answers (the
// accept-and-drop case): SendTransaction reports *SendAmbiguousError with the tx's own hash, and DaemonHasTransaction
// then finds that hash. A daemon that answers "rejected" is a definite error (rebuild allowed, as before).
func TestR35SendAcceptAndDropIsAmbiguous(t *testing.T) {
	savedEndpoint := Daemon_Endpoint_Active
	t.Cleanup(func() { Daemon_Endpoint_Active = savedEndpoint })
	pool := map[string]bool{}
	var mu sync.Mutex
	reject := false
	methods := handler.Map{
		"DERO.Echo": handler.New(func(ctx context.Context, p []string) (string, error) { return "DERO " + strings.Join(p, " "), nil }),
		"DERO.GetInfo": handler.New(func(ctx context.Context) (rpc.GetInfo_Result, error) {
			return rpc.GetInfo_Result{Height: 10, TopoHeight: 10, Testnet: !globals.IsMainnet(), Network: "fake", Status: "OK"}, nil
		}),
		"DERO.SendRawTransaction": handler.New(func(ctx context.Context, p rpc.SendRawTransaction_Params) (rpc.SendRawTransaction_Result, error) {
			raw, _ := hex.DecodeString(p.Tx_as_hex)
			var tx transaction.Transaction
			if err := tx.Deserialize(raw); err != nil {
				return rpc.SendRawTransaction_Result{}, err
			}
			mu.Lock()
			r := reject
			if !r {
				pool[tx.GetHash().String()] = true
			}
			mu.Unlock()
			if r {
				return rpc.SendRawTransaction_Result{}, fmt.Errorf("Transaction %s rejected by daemon err 'test'", tx.GetHash())
			}
			<-ctx.Done() // accepted; the reply is never sent
			return rpc.SendRawTransaction_Result{}, ctx.Err()
		}),
		"DERO.GetTransaction": handler.New(func(ctx context.Context, p rpc.GetTransaction_Params) (rpc.GetTransaction_Result, error) {
			mu.Lock()
			defer mu.Unlock()
			var r rpc.GetTransaction_Result
			for _, h := range p.Tx_Hashes {
				if pool[h] {
					r.Txs_as_hex = append(r.Txs_as_hex, "00")
				} else {
					r.Txs_as_hex = append(r.Txs_as_hex, "")
				}
				r.Txs = append(r.Txs, rpc.Tx_Related_Info{In_pool: pool[h]})
			}
			r.Status = "OK"
			return r, nil
		}),
	}
	up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		io := rwc.New(c)
		jrpc2.NewServer(methods, &jrpc2.ServerOptions{Concurrency: 4}).Start(channel.RawJSON(io, io)).Wait()
	}))
	defer srv.Close()
	old := daemon_call_timeout
	daemon_call_timeout = 500 * time.Millisecond
	defer func() { daemon_call_timeout = old }()
	if err := Connect(strings.TrimPrefix(srv.URL, "http://")); err != nil {
		t.Fatal(err)
	}
	defer Connect("127.0.0.1:1")

	w, err := Create_Encrypted_Wallet_Random(t.TempDir()+"/r35.db", "x")
	if err != nil {
		t.Fatal(err)
	}
	tx := w.GetRegistrationTX()
	err = w.SendTransaction(tx)
	var amb *SendAmbiguousError
	if !errors.As(err, &amb) || amb.TXID != tx.GetHash().String() {
		t.Fatalf("accept-and-drop: %v (want *SendAmbiguousError for %s)", err, tx.GetHash())
	}
	if known, kerr := w.DaemonHasTransaction(amb.TXID); kerr != nil || !known {
		t.Fatalf("DaemonHasTransaction(%s) = %v, %v; want true", amb.TXID, known, kerr)
	}
	mu.Lock()
	n := len(pool)
	reject = true
	mu.Unlock()
	if n != 1 {
		t.Fatalf("pool %d, want 1", n)
	}
	err = w.SendTransaction(w.GetRegistrationTX())
	if err == nil || errors.As(err, &amb) || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("daemon rejection: %v (want a definite error, not ambiguous)", err)
	}
	if known, _ := w.DaemonHasTransaction(strings.Repeat("00", 32)); known {
		t.Fatal("unknown txid reported as known")
	}
}
