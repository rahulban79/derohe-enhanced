package main

// r32 (dero-game-theory-rft D-GT-1/D-GT-2): the gt-wallet guards.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR32GTWalletDaemonGuard(t *testing.T) {
	for _, c := range []struct {
		d           string
		testnet, mc bool
		ok          bool
	}{
		{"", true, false, false},                 // no daemon: walletapi would default to the mainnet RPC
		{"127.0.0.1:47102", true, false, true},   // the private sim chain
		{"127.0.0.1:10102", true, false, false},  // the mainnet RPC port without the user's confirmation
		{"127.0.0.1:10102", false, true, true},   // only with --mainnet-confirm
		{"127.0.0.1:47102", false, false, false}, // a mainnet wallet without confirmation
		{"nonsense", true, false, false},
	} {
		if got := checkDaemon(c.d, c.testnet, c.mc) == nil; got != c.ok {
			t.Errorf("checkDaemon(%q, testnet=%v, mc=%v) ok=%v, want %v", c.d, c.testnet, c.mc, got, c.ok)
		}
	}
}

func TestR32GTWalletFileGuard(t *testing.T) {
	d := t.TempDir()
	open := filepath.Join(d, "open")
	priv := filepath.Join(d, "priv")
	repo := filepath.Join(d, "repo", "w")
	for _, p := range []string{open, priv, repo} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Chmod(open, 0o755)
	_ = os.Mkdir(filepath.Join(d, "repo", ".git"), 0o700)
	if checkFile(filepath.Join(priv, "a.db")) != nil {
		t.Error("a 0700 directory outside git must be accepted")
	}
	if checkFile(filepath.Join(open, "a.db")) == nil {
		t.Error("a 0755 wallet directory must be refused")
	}
	if checkFile(filepath.Join(repo, "a.db")) == nil {
		t.Error("a wallet inside a git work tree must be refused")
	}
	if checkFile("") == nil {
		t.Error("an empty --file must be refused")
	}
}

// r32 hardening (main session 2026-11-15): the ban list inside gt-wallet (fail closed on mainnet) and the registration
// check against the daemon before any grinding.
func TestR32GTWalletBanGuard(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "banned.json")
	addr := "deto1qy" + strings.Repeat("q", 58) + "fake"
	sum := sha256.Sum256([]byte(addr))
	if err := os.WriteFile(f, []byte(`{"banned_sha256": ["`+hex.EncodeToString(sum[:])+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GT_BANNED_FILE", f)
	err := checkBanned(addr, true)
	if err == nil || strings.Contains(err.Error(), addr) {
		t.Fatalf("a banned address must be refused without being echoed: %v", err)
	}
	if checkBanned("deto1other", true) != nil {
		t.Fatal("an unlisted address must pass")
	}
	t.Setenv("GT_BANNED_FILE", filepath.Join(d, "missing.json"))
	if checkBanned("deto1other", true) == nil {
		t.Fatal("mainnet must fail closed without the ban list")
	}
	if checkBanned("deto1other", false) != nil {
		t.Fatal("the simulator may run without the ban list")
	}
}

func TestR32GTWalletIsRegistered(t *testing.T) {
	known := map[string]bool{"deto1known": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Address string `json:"address"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if known[req.Params.Address] {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","result":{"status":"OK"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","error":{"code":-32098,"message":"Account Unregistered"}}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if r, err := registered(host, "deto1known"); !r || err != nil {
		t.Fatalf("known: %v %v", r, err)
	}
	if r, err := registered(host, "deto1new"); r || err != nil {
		t.Fatalf("unregistered must be (false, nil): %v %v", r, err)
	}
}

// r34 INF-G3: a daemon that does not answer is an error, not "unregistered" (which started a blind grind)
func TestR34GTWalletRegisteredDaemonDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"1","error":{"code":-32050,"message":"rate limited"}}`))
	}))
	host := strings.TrimPrefix(srv.URL, "http://")
	if r, err := registered(host, "deto1x"); r || err == nil {
		t.Fatalf("rate-limited answer read as %v %v", r, err)
	}
	srv.Close()
	if r, err := registered(host, "deto1x"); r || err == nil {
		t.Fatalf("closed daemon read as %v %v", r, err)
	}
}

// r34 INF-G3: the daemon's own GetInfo decides the network, not the port
func TestR34GTWalletDaemonNetwork(t *testing.T) {
	for _, c := range []struct {
		body    string
		testnet bool
		ok      bool
	}{
		{`{"result":{"testnet":true,"network":"Simulator"}}`, true, true},
		{`{"result":{"testnet":false,"network":"Mainnet"}}`, true, false}, // a mainnet node on a non-mainnet port
		{`{"result":{"testnet":false,"network":"Mainnet"}}`, false, true},
		{`{"result":{"testnet":true,"network":"Testnet"}}`, false, false},
		{`{"result":{"network":"?"}}`, true, false}, // no testnet field: fail closed
		{`{"error":{"code":-32601,"message":"x"}}`, true, false},
	} {
		var params bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&req)
			_, params = req["params"]
			_, _ = w.Write([]byte(c.body))
		}))
		err := checkDaemonNetwork(strings.TrimPrefix(srv.URL, "http://"), c.testnet)
		srv.Close()
		if (err == nil) != c.ok || params {
			t.Errorf("%s testnet=%v: err %v (want ok=%v), params sent %v", c.body, c.testnet, err, c.ok, params)
		}
	}
}

// r34 INF-P14: GT_WALLET_RPC_LOGIN reaches the wallet RPC server's --rpc-login; unset leaves the login off
func TestR34GTWalletRPCLoginFromEnv(t *testing.T) {
	env := map[string]string{"GT_WALLET_RPC_LOGIN": "gt:secret"}
	args := map[string]interface{}{"--rpc-login": nil}
	applyRPCLogin(args, func(k string) string { return env[k] })
	if args["--rpc-login"] != "gt:secret" {
		t.Fatalf("login from env not applied: %v", args["--rpc-login"])
	}
	args = map[string]interface{}{"--rpc-login": nil}
	applyRPCLogin(args, func(string) string { return "" })
	if args["--rpc-login"] != nil {
		t.Fatalf("unset env must leave the login off: %v", args["--rpc-login"])
	}
}

// R34 close (2026-11-22, error-paths DF-cdc3b93519): params that cannot be encoded are an error before any request
// is sent (the daemon address is never dialled: a closed port would also error, so it is unroutable on purpose).
func TestR34gDaemonCallUnencodableParams(t *testing.T) {
	_, err := daemonCall("127.0.0.1:1", "DERO.GetInfo", map[string]interface{}{"bad": make(chan int)})
	if err == nil || !strings.Contains(err.Error(), "encoding DERO.GetInfo params") {
		t.Fatalf("unencodable params: want an encoding error, got %v", err)
	}
}

// R35 GT-B154 (R35-GT29): a balance that is not known is null with a non-zero exit, never mature=0 with exit 0.
func TestR35GTWalletBalanceUnknownIsNotZero(t *testing.T) {
	syncFail := errors.New("sync: connection refused")
	for _, c := range []struct {
		name                  string
		connected, registered bool
		sync                  error
		ok                    bool
	}{
		{"connected, registered, synced", true, true, nil, true},
		{"never connected", false, true, nil, false},
		{"not registered", true, false, nil, false},
		{"sync failed", true, true, syncFail, false},
		{"never connected and sync failed", false, false, syncFail, false},
	} {
		rep, err := balanceReport("addr", c.connected, c.registered, c.sync, 12345, 7, 99)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok=%v", c.name, err, c.ok)
		}
		if rep["connected"] != c.connected || rep["synced"] != (c.sync == nil) || rep["registered"] != c.registered {
			t.Errorf("%s: connected/synced/registered %v/%v/%v", c.name, rep["connected"], rep["synced"], rep["registered"])
		}
		if c.ok {
			if rep["mature"] != uint64(12345) || rep["locked"] != uint64(7) {
				t.Errorf("%s: mature %v locked %v, want 12345 7", c.name, rep["mature"], rep["locked"])
			}
			continue
		}
		if rep["mature"] != nil || rep["locked"] != nil {
			t.Errorf("%s: mature %v locked %v, want null (unknown is never 0)", c.name, rep["mature"], rep["locked"])
		}
		b, _ := json.Marshal(rep)
		if !strings.Contains(string(b), `"mature":null`) {
			t.Errorf("%s: JSON %s does not encode mature as null", c.name, b)
		}
	}
}
