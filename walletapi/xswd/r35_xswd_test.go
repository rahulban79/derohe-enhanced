package xswd

// r35 B358 / B359 (WA-01, WA-02, WA-03, WA-08): XSWD authorization is bound to the connection, a refused registration
// keeps no permissions, no request is read before the registration is decided, the DERO.* proxy survives a reconnect,
// a pending prompt does not stall dispatch, and Stop leaves no session goroutine behind.

import (
	"context"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/handler"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/walletapi"
	"github.com/deroproject/derohe/walletapi/rpcserver"
	"github.com/ybbus/jsonrpc"
)

// r35Bare is an XSWD with no listener and no handler_loop, for the deterministic unit checks.
func r35Bare(t *testing.T, w *walletapi.Wallet_Disk) *XSWD {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	x := &XSWD{
		applications:   map[*Connection]*ApplicationData{},
		pending:        map[*Connection]*ApplicationData{},
		appHandler:     func(*ApplicationData) bool { return true },
		requestHandler: func(*ApplicationData, *jrpc2.Request) Permission { return Deny },
		logger:         globals.Logger.WithName("r35"),
		context:        rpcserver.NewWalletContext(globals.Logger, w),
		wallet:         w,
		rpcHandler:     handler.Map{},
		requests:       make(chan messageRequest),
		registers:      make(chan messageRegistration),
		forceAsk:       false,
		ctx:            ctx,
		cancel:         cancel,
	}
	x.context.Extra["xswd"] = x
	atomic.StoreUint32(&x.running, 1)
	return x
}

func r35Req(t *testing.T, method string) *jrpc2.Request {
	t.Helper()
	reqs, err := jrpc2.ParseRequests([]byte(`{"jsonrpc":"2.0","id":7,"method":"` + method + `"}`))
	if err != nil || len(reqs) != 1 {
		t.Fatalf("parse %s: %v", method, err)
	}
	return reqs[0]
}

// A connection that is not registered must reach no handler, even while another connection with the same application
// ID is registered (upstream authorized by HasApplicationId(app.Id) and used the session's own permission map).
func TestR35ConnBoundAuthorization(t *testing.T) {
	x := r35Bare(t, nil)
	var calls int32
	x.rpcHandler["transfer"] = handler.New(func(ctx context.Context) (string, error) { atomic.AddInt32(&calls, 1); return "sent", nil })
	legit, intruder := &Connection{}, &Connection{}
	id := testAppData[0].Id
	x.applications[legit] = &ApplicationData{Id: id, Name: "legit", Permissions: map[string]Permission{}, RegisteredEvents: map[rpc.EventType]bool{}}

	if r := x.handleMessage(intruder, r35Req(t, "transfer")); r != nil {
		t.Fatalf("unregistered connection was answered: %+v", r)
	}
	if n := atomic.LoadInt32(&calls); n != 0 {
		t.Fatalf("unregistered connection reached the handler %d times", n)
	}
	// positive control: the registered connection, with an AlwaysAllow it was granted, is served
	x.applications[legit].Permissions["transfer"] = AlwaysAllow
	if r, ok := x.handleMessage(legit, r35Req(t, "transfer")).(RPCResponse); !ok || r.Error != nil {
		t.Fatalf("registered connection not served: %+v", r)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("handler calls %d, want 1", n)
	}
}

// A registration refused before the permission block keeps none of the permissions it asked for.
func TestR35EarlyRefusalSanitizesPermissions(t *testing.T) {
	x := r35Bare(t, nil)
	app := &ApplicationData{Id: testAppData[0].Id, Name: "n", Description: "d", Url: "http://example.test",
		Permissions: map[string]Permission{"transfer": AlwaysAllow, "Subscribe": AlwaysAllow}}
	resp, accepted := x.addApplication(httptest.NewRequest("GET", "/xswd", nil), &Connection{}, app)
	if accepted || !strings.Contains(resp, "without signature") {
		t.Fatalf("want the unsigned-permissions refusal, got %q accepted=%v", resp, accepted)
	}
	if len(app.Permissions) != 0 {
		t.Fatalf("refused record kept permissions %v", app.Permissions)
	}
}

// WA-08: each request gets its own Extra map; the server-wide map never holds an "app_data".
func TestR35ExtraMapPerRequest(t *testing.T) {
	x := r35Bare(t, nil)
	var seen *ApplicationData
	x.rpcHandler["R35Who"] = handler.New(func(ctx context.Context) (string, error) {
		seen, _ = rpcserver.FromContext(ctx).Extra["app_data"].(*ApplicationData)
		return "", nil
	})
	c := &Connection{}
	app := &ApplicationData{Id: testAppData[0].Id, Name: "a", Permissions: map[string]Permission{"R35Who": AlwaysAllow}}
	x.applications[c] = app
	x.handleMessage(c, r35Req(t, "R35Who"))
	if seen != app {
		t.Fatalf("handler saw app_data %p, want %p", seen, app)
	}
	if _, shared := x.context.Extra["app_data"]; shared {
		t.Fatal("app_data was written into the server-wide Extra map")
	}
}

// WA-02: a flood of DERO.* calls through the proxy while the daemon connection is re-made over and over gives no panic
// (and, under -race, no data race on the connection flag or the client).
func TestR35ProxyReconnectFlood(t *testing.T) {
	w, err := walletapi.Create_Encrypted_Wallet_Random(t.TempDir()+"/r35.db", "x")
	if err != nil {
		t.Fatal(err)
	}
	savedEndpoint := walletapi.Daemon_Endpoint_Active // GetDaemon tests (TestXSWDServer Request14) expect it unset
	t.Cleanup(func() { walletapi.Daemon_Endpoint_Active = savedEndpoint })
	ep := testFakeDaemon(t)
	x := r35Bare(t, w)
	c := &Connection{}
	x.applications[c] = &ApplicationData{Id: testAppData[0].Id, Name: "a", Permissions: map[string]Permission{}}
	var panics, served int32
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				func() {
					defer func() {
						if recover() != nil {
							atomic.AddInt32(&panics, 1)
						}
					}()
					if r, ok := x.handleMessage(c, r35Req(t, "DERO.Ping")).(RPCResponse); ok && r.Error == nil {
						atomic.AddInt32(&served, 1)
					}
				}()
			}
		}()
	}
	for i := 0; i < 25; i++ {
		walletapi.Connect(ep) // drop + redial: both windows of WA-02, repeatedly
	}
	close(stop)
	wg.Wait()
	walletapi.Connect("127.0.0.1:1")
	if panics != 0 {
		t.Fatalf("%d panics in the DERO.* proxy during reconnects", panics)
	}
	t.Logf("served %d DERO.Ping during 25 reconnects, 0 panics", served)
}

// A pipelined request from a second connection that reuses the ID of an application whose prompt is pending reaches
// no handler, whether the intruder is unsigned (refused at once) or replays the dApp's public signature (refused once
// the first prompt is answered). Run with -race -count=20.
func TestR35DuplicateIDReachesNoHandler(t *testing.T) {
	for _, signed := range []bool{false, true} {
		r35DuplicateID(t, signed)
	}
}

func r35DuplicateID(t *testing.T, signed bool) {
	_, server, err := testNewXSWDServer(t, true, true, Allow)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	var calls, prompts int32
	count := handler.New(func(ctx context.Context) (bool, error) { atomic.AddInt32(&calls, 1); return true, nil })
	server.SetCustomMethod("transfer", count)
	server.SetCustomMethod("Subscribe", count)
	server.SetCustomMethod("SignData", count)
	testSetRequestHandler(server, func(*ApplicationData, *jrpc2.Request) Permission { atomic.AddInt32(&prompts, 1); return Deny })

	legitData := testAppData[0]
	if signed {
		legitData = testAppData[4] // signed, no permissions
	}
	gate, entered := make(chan struct{}), make(chan struct{}, 4)
	testSetAppHandler(server, func(a *ApplicationData) bool {
		if a.Name == legitData.Name {
			entered <- struct{}{}
			<-gate
		}
		return true // the intruder would be accepted if it ever reached the prompt; it must not
	})

	legit, err := testCreateClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer legit.Close()
	if err := legit.WriteJSON(legitData); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("legit prompt never opened")
	}

	intruderData := legitData
	intruderData.Name = "Intruder"
	intruderData.Permissions = map[string]Permission{"transfer": AlwaysAllow, "Subscribe": AlwaysAllow, "SignData": AlwaysAllow}
	intruder, err := testCreateClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer intruder.Close()
	if err := intruder.WriteJSON(intruderData); err != nil {
		t.Fatal(err)
	}
	for i, m := range []string{"transfer", "Subscribe", "SignData"} { // pipelined behind the registration
		intruder.WriteJSON(jsonrpc.RPCRequest{JSONRPC: "2.0", ID: i + 1, Method: m})
	}
	time.Sleep(sleep50)
	close(gate)
	if r := testHandleAuthResponse(t, legit); !r.Accepted {
		t.Fatalf("legit app refused: %+v", r)
	}
	// the intruder's session ends (refusal or close); nothing it sent is answered with a result
	intruder.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		_, msg, err := intruder.ReadMessage()
		if err != nil {
			break
		}
		if strings.Contains(string(msg), `"result"`) {
			t.Fatalf("intruder got a result: %s", msg)
		}
	}
	time.Sleep(sleep50)
	if n := atomic.LoadInt32(&calls); n != 0 {
		t.Fatalf("signed=%v: the intruder's requests reached a wallet handler %d times", signed, n)
	}
	if apps := server.GetApplications(); len(apps) != 1 || apps[0].Name != legitData.Name {
		t.Fatalf("signed=%v: applications %d after the intruder (want only the legit app)", signed, len(apps))
	}
}

// r35SessionGoroutines counts goroutines in a session's code (handleWebSocket, its reader, readMessageFromSession).
func r35SessionGoroutines() (sessions, prompts int) {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "xswd.(*XSWD).handleWebSocket") || strings.Contains(g, "xswd.sessionReader") {
			sessions++
		} else if strings.Contains(g, "xswd.(*XSWD).register") {
			prompts++
		}
	}
	return
}

// WA-03: with one connection prompt pending, other registrations still progress through handler_loop, and Stop ends
// every session goroutine (they used to block for ever in bare channel sends once handler_loop returned). The pending
// prompts themselves belong to the user's terminal and end when it answers.
func TestR35StopNoSessionLeak(t *testing.T) {
	_, server, err := testNewXSWDServer(t, false, true, Allow)
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	var entered int32
	testSetAppHandler(server, func(*ApplicationData) bool { atomic.AddInt32(&entered, 1); <-gate; return true })
	for i := 0; i < 5; i++ {
		c, err := testCreateClient(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.WriteJSON(testAppData[i]); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s, p := r35SessionGoroutines(); s >= 10 && p == 5 {
			break
		}
		if time.Now().After(deadline) {
			s, p := r35SessionGoroutines()
			t.Fatalf("setup: %d session goroutines, %d registrations (want 10, 5: handler_loop must not wait on a prompt)", s, p)
		}
		time.Sleep(10 * time.Millisecond)
	}
	server.Stop()
	deadline = time.Now().Add(5 * time.Second)
	for {
		s, _ := r35SessionGoroutines()
		if s == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Stop left %d session goroutines running (leak)", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(gate)
	deadline = time.Now().Add(5 * time.Second)
	for {
		if _, p := r35SessionGoroutines(); p == 0 {
			break
		}
		if time.Now().After(deadline) {
			_, p := r35SessionGoroutines()
			t.Fatalf("%d registration goroutines left after the prompts were answered", p)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(server.GetApplications()); n != 0 {
		t.Fatalf("%d applications stored after Stop", n)
	}
}

// WA-02: a panicking wallet handler is answered as an internal error (no stack) and the wallet keeps running.
func TestR35DispatchRecoversPanic(t *testing.T) {
	_, server, err := testNewXSWDServer(t, false, true, Allow)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	server.SetCustomMethod("R35Panic", handler.New(func(ctx context.Context) (bool, error) {
		var m map[string]bool
		m["boom"] = true
		return true, nil
	}))
	c, err := testCreateClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.WriteJSON(testAppData[0]); err != nil {
		t.Fatal(err)
	}
	if r := testHandleAuthResponse(t, c); !r.Accepted {
		t.Fatalf("not accepted: %+v", r)
	}
	_, jerr, err := testXSWDCall(t, c, jsonrpc.RPCRequest{JSONRPC: "2.0", ID: 1, Method: "R35Panic"})
	if err != nil || jerr == nil || !strings.Contains(jerr.Message, "internal error") || strings.Contains(jerr.Message, "goroutine") {
		t.Fatalf("want an internal-error answer without a stack, got %v / %v", jerr, err)
	}
	if !server.IsRunning() {
		t.Fatal("server stopped after a handler panic")
	}
}

func r35ErrText(r RPCResponse) string {
	if e, ok := r.Error.(*jrpc2.Error); ok && e != nil {
		return e.Message
	}
	return ""
}

// WA-03: Stop also ends the connection prompts still open (a prompt that watches OnClose, as dero-wallet-cli's does),
// so no registration goroutine outlives the server.
func TestR35StopClosesPendingPrompts(t *testing.T) {
	_, server, err := testNewXSWDServer(t, false, true, Allow)
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	defer close(gate)
	testSetAppHandler(server, func(a *ApplicationData) bool {
		select {
		case <-a.OnClose:
			return false
		case <-gate:
			return true
		}
	})
	for i := 0; i < 3; i++ {
		c, err := testCreateClient(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.WriteJSON(testAppData[i]); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, p := r35SessionGoroutines(); p == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("setup: 3 registrations never opened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	server.Stop()
	deadline = time.Now().Add(5 * time.Second)
	for {
		s, p := r35SessionGoroutines()
		if s == 0 && p == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after Stop: %d session and %d registration goroutines still running (open prompts not closed)", s, p)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
