package rpc

// r35 (dero-rft B355/B356/B357, R35-P9): RPC cost-model integrity and privacy surface. Every test here fails on the
// code before r35 (the planted reversals are in harness/intel/go_mutations.json, gm-r35-rpc-*).

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/channel"
	"github.com/creachadair/jrpc2/handler"
	"github.com/deroproject/graviton"
	"golang.org/x/time/rate"
	"net/http"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/p2p/nat"
	"github.com/deroproject/derohe/rpc"
)

func r35_remote_ctx(key string) context.Context {
	return context.WithValue(context.Background(), caller_ctx_key{}, caller{class: caller_remote, key: key})
}

// RPC35-01: a cost above the tokens held is debited (the bucket goes negative), the next call waits ~6 s, and the
// counter counts the tokens taken once.
func TestR35OverBucketDebit(t *testing.T) {
	tab := fresh_abuse(t)
	now := time.Now()
	key := "192.0.2.61"
	if v, _ := tab.admit(key, "DERO.GetSC", false, now); v != abuse_ok { // fresh key: 500 tokens, minus 2
		t.Fatal(v)
	}
	t0 := r34c_tokens(tab, key)
	if t0 > ABUSE_DEFAULT_BURST*ABUSE_FRESH_BURST_FRAC {
		t.Fatalf("fresh key holds %.0f tokens, more than its fresh burst", t0)
	}
	n := 1800 << 10 // the name service's variables:true answer (r34c header)
	due := response_cost(n)
	before := response_tokens_charged.Get()
	if v, _ := charge_response(key, n, now); v != abuse_ok {
		t.Fatalf("debit verdict %v", v)
	}
	t1 := r34c_tokens(tab, key)
	if t1 > ABUSE_DEFAULT_BURST*ABUSE_FRESH_BURST_FRAC-1700 || t0-t1 < float64(due)-0.01 {
		t.Fatalf("1.8 MB answer: tokens %.1f -> %.1f, want a debit of %d (bucket below zero)", t0, t1, due)
	}
	if got := response_tokens_charged.Get() - before; got != uint64(due) {
		t.Fatalf("rpc_response_bytes_tokens_total grew %d, want %d (the tokens taken, once)", got, due)
	}
	v, d := tab.admit(key, "DERO.GetSC", false, now)
	if v != abuse_rate_limited || d < 5500*time.Millisecond || d > 7500*time.Millisecond {
		t.Fatalf("next GetSC after the debit: %v retry %v, want rate_limited ~6 s", v, d)
	}
}

// the debit floor: one huge answer takes the bucket at most ABUSE_DEBT_FLOOR_BURSTS bursts below zero, and the
// counter counts only what was taken; a disabled guard takes and counts nothing; loopback ("") is never charged
func TestR35DebitFloorAndCountOnce(t *testing.T) {
	tab := fresh_abuse(t)
	now := time.Now()
	key := "192.0.2.62"
	tab.admit(key, "DERO.Ping", false, now)
	t0 := r34c_tokens(tab, key)
	before := response_tokens_charged.Get()
	charge_response(key, 32<<20, now)
	floor := -ABUSE_DEFAULT_BURST * ABUSE_FRESH_BURST_FRAC * ABUSE_DEBT_FLOOR_BURSTS
	if t1 := r34c_tokens(tab, key); t1 < floor-0.01 || t1 > floor+0.01 {
		t.Fatalf("32 MiB answer left %.1f tokens, want the floor %.0f", t1, floor)
	}
	if got, want := response_tokens_charged.Get()-before, uint64(t0-floor+0.999); got != want {
		t.Fatalf("counter grew %d, want %d (taken, not due %d)", got, want, response_cost(32<<20))
	}
	tab.enabled = false
	before = response_tokens_charged.Get()
	charge_response("192.0.2.63", 1800<<10, now)
	if response_tokens_charged.Get() != before {
		t.Fatal("a disabled guard counted tokens it did not take")
	}
	tab.enabled = true
	if v, took := tab.debit("", 100, now); v != abuse_ok || took != 0 {
		t.Fatal("an empty key was debited")
	}
}

// end to end on the remote /json_rpc path (through remote_bridge): a 1.8 MB answer to a fresh key makes its next
// call wait ~6 s
func TestR35RemoteLargeAnswerDebited(t *testing.T) {
	fresh_abuse(t)
	addr := "192.0.2.71:4000"
	start := time.Now()
	b, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "DERO.Echo", "params": []string{strings.Repeat("a", 1800<<10)}})
	if rec := r24_post(string(b), addr, "application/json"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "aaaa") {
		t.Fatalf("echo: %d %.200s", rec.Code, rec.Body.String())
	}
	rec := r24_post(`{"jsonrpc":"2.0","id":2,"method":"DERO.Ping"}`, addr, "application/json")
	var body struct {
		Error *struct {
			Code int64 `json:"code"`
			Data struct {
				RetryAfterMS int64 `json:"retry_after_ms"`
			} `json:"data"`
		} `json:"error"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	el := time.Since(start).Milliseconds() // the bucket refills meanwhile (slow under -race)
	if rec.Code != 429 || body.Error == nil || body.Error.Code != int64(RPC_CODE_RATE_LIMITED) ||
		body.Error.Data.RetryAfterMS < 5500-el || body.Error.Data.RetryAfterMS > 7500 {
		t.Fatalf("ping after a 1.8 MB answer: HTTP %d %s, want 429 -32029 retry ~6 s", rec.Code, rec.Body.String())
	}
}

// RPC35-03: one weight table, foreign >= remote for every method
func TestR35OneWeightTable(t *testing.T) {
	for m, r := range remote_method_cost {
		if foreign_cost(m) < r || remote_cost(m) != foreign_cost(m) {
			t.Fatalf("%s: foreign %d remote %d (table %d)", m, foreign_cost(m), remote_cost(m), r)
		}
	}
	for m, f := range foreign_method_cost {
		if foreign_cost(m) < f || remote_cost(m) != foreign_cost(m) {
			t.Fatalf("%s: foreign %d remote %d (table %d)", m, foreign_cost(m), remote_cost(m), f)
		}
	}
	if foreign_cost("DERO.GetGasEstimate") != 16 || foreign_cost("DERO.GetRandomAddress") != 8 || foreign_cost("no.such") != 1 {
		t.Fatalf("GetGasEstimate %d GetRandomAddress %d unknown %d", foreign_cost("DERO.GetGasEstimate"), foreign_cost("DERO.GetRandomAddress"), foreign_cost("no.such"))
	}
	// a cross-site socket (burst 40) affords 2 estimates at once, not 40
	l, now, n := new_foreign_limiter(), time.Now(), 0
	for allow_foreign_call(l, nil, "DERO.GetGasEstimate", now) {
		n++
	}
	if n != FOREIGN_WS_BURST/16 {
		t.Fatalf("%d GetGasEstimate calls in one foreign burst, want %d", n, FOREIGN_WS_BURST/16)
	}
}

// RPC35-03: a loopback-foreign socket's answer bytes are debited from its buckets, above their burst
func TestR35ForeignAnswerBytesDebited(t *testing.T) {
	old := foreign_node_limiter
	foreign_node_limiter = rate.NewLimiter(FOREIGN_NODE_RATE, FOREIGN_NODE_BURST)
	t.Cleanup(func() { foreign_node_limiter = old })
	now := time.Now()
	c := new_ws_client(nil, true, FOREIGN_LIMIT_KEY)
	before := response_tokens_foreign.Get()
	took := charge_foreign_response(c, 1800<<10, now)
	if took != FOREIGN_WS_BURST*(FOREIGN_DEBT_FLOOR_BURSTS+1) { // the socket bucket: its burst plus the floor
		t.Fatalf("socket debit %d, want %d", took, FOREIGN_WS_BURST*(FOREIGN_DEBT_FLOOR_BURSTS+1))
	}
	if c.limiter.AllowN(now, 1) || c.node_limiter.AllowN(now, 1) {
		t.Fatal("a foreign socket that got 1.8 MB can call again at once")
	}
	if got := limiter_tokens(c.node_limiter, now); got > -float64(FOREIGN_NODE_BURST) {
		t.Fatalf("node bucket at %.0f after a 1.7k-token answer", got)
	}
	if response_tokens_foreign.Get()-before != uint64(took) {
		t.Fatal("rpc_response_bytes_tokens_foreign_total not counted")
	}

	// end to end over /ws with a foreign Origin
	foreign_node_limiter = rate.NewLimiter(FOREIGN_NODE_RATE, FOREIGN_NODE_BURST)
	addr := guarded_test_server(t)
	ws, _, err := dial_ws_with(t, addr, http.Header{"Origin": {"https://evil.example"}})
	if err != nil {
		t.Fatal(err)
	}
	big, _ := json.Marshal([]string{strings.Repeat("b", 1800<<10)})
	if r := ws.call(t, 1, "DERO.Echo", string(big)); !strings.Contains(string(r["result"]), "bbbb") {
		t.Fatalf("foreign echo: %.200v", r)
	}
	deadline := time.Now().Add(2 * time.Second)
	for limiter_tokens(foreign_node_limiter, time.Now()) >= 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r := ws.call(t, 2, "DERO.Ping", ""); !strings.Contains(string(r["error"]), fmt.Sprint(int(RPC_CODE_RATE_LIMITED))) {
		t.Fatalf("foreign ping right after a 1.8 MB answer: %v", r)
	}
}

func r35_fake_nat() nat.Status {
	return nat.Status{Mode: "auto", Active: true, Protocol: "upnp", Gateway: "192.0.2.1", InternalPort: 18089,
		ExternalIP: "203.0.113.7", ExternalPort: 18089, Renewals: 3,
		Probe: []nat.ProbeResult{{Protocol: "pcp", Available: true, ExternalClass: "public"}},
		Error: "pcp: dial udp 192.0.2.1:5351: connection refused"}
}

// RPC35-02: GetSyncInfo answers the NAT mapping's addresses to this machine's programs only
func TestR35SyncInfoCallerClass(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	fresh_abuse(t)
	old := nat_status
	nat_status = r35_fake_nat
	t.Cleanup(func() { nat_status = old })
	leaks := []string{"192.0.2.1", "203.0.113.7", `"gateway"`, `"probe"`, `"external_ip"`}
	check := func(who, body string, want_private bool) {
		t.Helper()
		if !strings.Contains(body, `"p2p_nat"`) || !strings.Contains(body, `"mode":"auto"`) || !strings.Contains(body, `"renewals":3`) {
			t.Fatalf("%s: p2p_nat summary missing: %.400s", who, body)
		}
		for _, l := range leaks {
			if strings.Contains(body, l) != want_private {
				t.Fatalf("%s: %s present=%v, want %v: %.600s", who, l, !want_private, want_private, body)
			}
		}
	}
	req := `{"jsonrpc":"2.0","id":1,"method":"DERO.GetSyncInfo"}`
	check("remote HTTP", r24_post(req, "198.51.100.20:4000", "application/json").Body.String(), false)
	check("local HTTP", r24_post(req, "127.0.0.1:4000", "application/json").Body.String(), true)
	addr := guarded_test_server(t)
	fws, _, err := dial_ws_with(t, addr, http.Header{"Origin": {"https://evil.example"}})
	if err != nil {
		t.Fatal(err)
	}
	r := fws.call(t, 1, "DERO.GetSyncInfo", "")
	check("foreign ws", string(r["result"]), false)
	lws, _, err := dial_ws_with(t, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	r = lws.call(t, 2, "DERO.GetSyncInfo", "")
	check("local ws", string(r["result"]), true)
	if got := redact_nat(r35_fake_nat()); got.Error != "pcp: dial udp <addr>: connection refused" || got.Renewals != 3 || !got.Active {
		t.Fatalf("redact_nat: %+v", got)
	}
}

// RPC35-10: no path, address or stack in a remote caller's error text
func TestR35SanitizeRemoteText(t *testing.T) {
	for in, want := range map[string]string{
		"open /home/op/dero-data/mainnet/balances/x.dat: no such file or directory":  "open <path>: no such file or directory",
		"internal error: open C:\\Users\\op\\dero\\x: denied":                        "internal error: open <path>: denied",
		"dial udp 192.0.2.1:5351: i/o timeout":                                       "dial udp <addr>: i/o timeout",
		"peer [2001:db8::1]:11011 refused":                                           "peer <addr> refused",
		"Stack Trace goroutine 1 [running]:\n/home/op/x.go:12":                       "internal error (stack logged on the node)",
		"Incoming TX ab verification failed, err Stack Trace goroutine 7 [running]:": "Incoming TX ab verification failed, err (stack logged on the node)",
		"invalid params: limit 5 outside 0..10000":                                   "invalid params: limit 5 outside 0..10000",
		"cursor 5:abcd at 12:30:45 for /json_rpc and i/o":                            "cursor 5:abcd at 12:30:45 for /json_rpc and i/o",
		"state read failed (topo record) at topoheight 99: cannot read topo record":  "state read failed (topo record) at topoheight 99: cannot read topo record",
	} {
		if got := sanitize_remote_text(in); got != want {
			t.Fatalf("sanitize %q\n got %q\nwant %q", in, got, want)
		}
	}
}

// RPC35-10 end to end: a handler whose recovered panic names a path answers it to loopback, not to a remote caller
// (same JSON-RPC code)
func TestR35RemoteErrorSanitized(t *testing.T) {
	fresh_abuse(t)
	m := servicemux["DERO"].(handler.Map)
	m["R35PathError"] = handler.New(func(ctx context.Context) (r string, err error) {
		defer func() {
			if x := recover(); x != nil {
				err = rpc_internal_error(x)
			}
		}()
		panic(&os.PathError{Op: "open", Path: "/home/op/dero-data/mainnet/x.dat", Err: syscall.ENOENT})
	})
	t.Cleanup(func() { delete(m, "R35PathError") })
	req := `{"jsonrpc":"2.0","id":1,"method":"DERO.R35PathError"}`
	local := r24_post(req, "127.0.0.1:4000", "application/json").Body.String()
	remote := r24_post(req, "198.51.100.30:4000", "application/json").Body.String()
	var l, r struct {
		Error *jrpc2.Error `json:"error"`
	}
	json.Unmarshal([]byte(local), &l)
	json.Unmarshal([]byte(remote), &r)
	if l.Error == nil || !strings.Contains(l.Error.Message, "/home/op/dero-data") {
		t.Fatalf("local answer: %s", local)
	}
	if r.Error == nil || strings.Contains(remote, "/home/op") || !strings.Contains(r.Error.Message, "<path>") || r.Error.Code != l.Error.Code {
		t.Fatalf("remote answer: %s (local %s)", remote, local)
	}
}

// BC-07: a recovered verifier stack is cut from a SendRawTransaction reply
func TestR35SendRawStackCut(t *testing.T) {
	before := reply_stack_cut.Get()
	in := "Incoming TX ab nonce verification failed, err Stack Trace goroutine 7 [running]:\nruntime/debug.Stack()\n\t/home/op/go/src/runtime/debug/stack.go:24"
	got := reply_without_stack(in)
	if strings.Contains(got, "goroutine") || strings.Contains(got, "/home") || !strings.HasPrefix(got, "Incoming TX ab nonce verification failed") {
		t.Fatalf("reply %q", got)
	}
	if reply_stack_cut.Get() != before+1 {
		t.Fatal("rpc_reply_stack_cut_total not counted")
	}
	if reply_without_stack("TX already in pool") != "TX already in pool" || reply_stack_cut.Get() != before+1 {
		t.Fatal("a reply without a stack changed")
	}
}

func r35_estimate_limits(t *testing.T, deadline time.Duration, max int64) {
	estimate_guard_mu.Lock()
	old_d, old_max := estimate_deadline, estimate_runaway_max
	estimate_deadline, estimate_runaway_max = deadline, max
	estimate_guard_mu.Unlock()
	t.Cleanup(func() {
		estimate_guard_mu.Lock()
		estimate_deadline, estimate_runaway_max = old_d, old_max
		estimate_guard_mu.Unlock()
	})
}

func r35_wait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500 && !cond(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s", what)
	}
}

// RPC35-05: remote/cross-site estimates hold at most estimate_nonlocal_slots; the next one is answered -32029 at
// once, and a local estimate still runs
func TestR35EstimateNonlocalBusy(t *testing.T) {
	base := atomic.LoadInt64(&estimate_reserved)
	lim := estimate_nonlocal_slots()
	max := base + lim + 2 // room for every non-local slot, one more, and the local one: only the non-local cap binds
	r35_estimate_limits(t, 5*time.Second, max)
	block := make(chan struct{})
	var wg sync.WaitGroup
	rctx := r35_remote_ctx("198.51.100.40")
	for i := int64(0); i < lim; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			estimate_bounded(rctx, func() gas_estimate_out { <-block; return gas_estimate_out{} })
		}()
	}
	r35_wait(t, "non-local slots held", func() bool { return atomic.LoadInt64(&estimate_reserved_nonlocal) == lim })
	quick := func() gas_estimate_out { return gas_estimate_out{result: rpc.GasEstimate_Result{Status: "OK"}} }
	busy0 := estimate_busy_refused.Get()
	start := time.Now()
	o := estimate_bounded(rctx, quick)
	var je *jrpc2.Error
	if !errors.As(o.err, &je) || je.Code != RPC_CODE_RATE_LIMITED || time.Since(start) > time.Second || estimate_busy_refused.Get() != busy0+1 {
		t.Fatalf("remote estimate with the slots held: %v after %v", o.err, time.Since(start))
	}
	if o = estimate_bounded(context.Background(), quick); o.err != nil || o.result.Status != "OK" {
		t.Fatalf("local estimate refused while remote ones run: %v", o.err)
	}
	close(block)
	wg.Wait()
	r35_wait(t, "reservations released", func() bool { return atomic.LoadInt64(&estimate_reserved) == base })
	// one reservation left (no remote one held): a remote caller does not take it, a local one does
	r35_estimate_limits(t, 5*time.Second, base+1)
	if o = estimate_bounded(r35_remote_ctx("198.51.100.41"), quick); !errors.As(o.err, &je) || je.Code != RPC_CODE_RATE_LIMITED {
		t.Fatalf("a remote estimate took the last (local) reservation: %v", o.err)
	}
	if o = estimate_bounded(context.Background(), quick); o.err != nil {
		t.Fatalf("local estimate refused with one reservation left: %v", o.err)
	}
}

// RPC35-05: the runaway cap is a reservation (CAS), not check-then-act: 32 concurrent never-returning simulations
// leave at most estimate_runaway_max abandoned
func TestR35EstimateRunawayCapAtomic(t *testing.T) {
	base_res, base_run := atomic.LoadInt64(&estimate_reserved), atomic.LoadInt64(&estimate_runaway)
	max := base_res + 4
	r35_estimate_limits(t, 100*time.Millisecond, max)
	block := make(chan struct{})
	start := make(chan struct{})
	var wg sync.WaitGroup
	var busy int64
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			o := estimate_bounded(context.Background(), func() gas_estimate_out { <-block; return gas_estimate_out{} })
			var je *jrpc2.Error
			if errors.As(o.err, &je) && je.Code == RPC_CODE_RATE_LIMITED {
				atomic.AddInt64(&busy, 1)
			}
		}()
	}
	close(start)
	wg.Wait()
	abandoned := atomic.LoadInt64(&estimate_runaway) - base_run
	close(block)
	if abandoned > 4 || abandoned < 1 || busy != 32-abandoned {
		t.Fatalf("%d simulations abandoned with a cap of 4 (%d answered busy)", abandoned, busy)
	}
	r35_wait(t, "runaway back to base", func() bool {
		return atomic.LoadInt64(&estimate_runaway) == base_run && atomic.LoadInt64(&estimate_reserved) == base_res
	})
}

func r35_big_tree(t *testing.T, n int) *graviton.Tree {
	t.Helper()
	store, err := graviton.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	ss, err := store.LoadSnapshot(0)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := ss.GetTree("r35")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		kb, _ := dvm.Variable{Type: dvm.String, ValueString: fmt.Sprintf("k%d", i)}.MarshalBinary()
		vb, _ := dvm.Variable{Type: dvm.Uint64, ValueUint64: uint64(i)}.MarshalBinary()
		tree.Put(kb, vb)
	}
	var bal [8]byte
	binary.BigEndian.PutUint64(bal[:], 7)
	var zero crypto.Hash
	tree.Put(zero[:], bal[:])
	return tree
}

// r35_pages lists tree page by page; answers the union, the entries scanned and the pages resumed from the cache
func r35_pages(t *testing.T, tree *graviton.Tree, pp GetSC_Paged_Params, tag string) (all *rpc.GetSC_Result, scanned, resumed, pages int) {
	t.Helper()
	pp.Variables = true
	all = r34_empty_result()
	for ; ; pages++ {
		if pages > 1000 {
			t.Fatal("paging does not end")
		}
		page, err := pp.page()
		if err != nil {
			t.Fatal(err)
		}
		page.cache_tag = tag
		r := r34_empty_result()
		next, err := getsc_list_variables(tree, &page, r, 5)
		if err != nil {
			t.Fatal(err)
		}
		scanned += page.scanned
		if page.resumed {
			resumed++
		}
		for k, v := range r.VariableStringKeys {
			all.VariableStringKeys[k] = v
		}
		for k, v := range r.Balances {
			all.Balances[k] = v
		}
		if next == "" {
			return all, scanned, resumed, pages + 1
		}
		pp.Cursor = next
	}
}

// RPC35-07: with the cursor cache every page after the first resumes without a re-scan, the answers are identical
// to the uncached listing, and a resume under another prefix filter never takes a cached cursor
func TestR35GetSCCursorCacheSameAnswer(t *testing.T) {
	tree := r35_big_tree(t, 600)
	full, _, _, _ := r35_pages(t, tree, GetSC_Paged_Params{}, "")
	if len(full.VariableStringKeys) != 600 || len(full.Balances) != 1 {
		t.Fatalf("full listing %d/%d", len(full.VariableStringKeys), len(full.Balances))
	}
	plain, scanned_plain, res_plain, pages := r35_pages(t, tree, GetSC_Paged_Params{Limit: 20}, "")
	cached, scanned_cached, res_cached, pages2 := r35_pages(t, tree, GetSC_Paged_Params{Limit: 20}, "tagA")
	if !reflect.DeepEqual(plain, full) || !reflect.DeepEqual(cached, full) || pages != pages2 {
		t.Fatal("paged listings differ from the full listing")
	}
	if res_plain != 0 || res_cached != pages-1 || scanned_cached != 0 || scanned_plain < 20*(pages-1)*(pages-2)/2 {
		t.Fatalf("uncached: %d scanned %d resumed; cached: %d scanned %d resumed (%d pages)", scanned_plain, res_plain, scanned_cached, res_cached, pages)
	}
	t.Logf("601 entries, limit 20, %d pages: %d entries re-scanned without the cache, %d with it", pages, scanned_plain, scanned_cached)
	// prefix filter: the cached listing equals the filtered full listing
	want := r34_empty_result()
	for k, v := range full.VariableStringKeys {
		if strings.HasPrefix(k, "k1") {
			want.VariableStringKeys[k] = v
		}
	}
	got, _, _, _ := r35_pages(t, tree, GetSC_Paged_Params{KeysPrefix: "k1", Limit: 7}, "tagB")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("prefix k1: %d keys, want %d", len(got.VariableStringKeys), len(want.VariableStringKeys))
	}
	// a cursor of a k1 listing resumed WITHOUT the prefix must scan, not take the k1 cursor
	pp := GetSC_Paged_Params{GetSC_Params: rpc.GetSC_Params{Variables: true}, KeysPrefix: "k1", Limit: 3}
	page, _ := pp.page()
	page.cache_tag = "tagC"
	next, err := getsc_list_variables(tree, &page, r34_empty_result(), 5)
	if err != nil || next == "" {
		t.Fatal(next, err)
	}
	pp2 := GetSC_Paged_Params{GetSC_Params: rpc.GetSC_Params{Variables: true}, Limit: 3, Cursor: next}
	page2, _ := pp2.page()
	page2.cache_tag = "tagC"
	r_cached := r34_empty_result()
	if _, err = getsc_list_variables(tree, &page2, r_cached, 5); err != nil || page2.resumed {
		t.Fatalf("prefix-less resume took the k1 cursor: resumed %v err %v", page2.resumed, err)
	}
	page3, _ := pp2.page()
	r_plain := r34_empty_result()
	getsc_list_variables(tree, &page3, r_plain, 5)
	if !reflect.DeepEqual(r_cached, r_plain) {
		t.Fatal("prefix-less resume answers differ")
	}
}

// RPC35-07: the scan a GetSC page did without answering it is debited to a remote caller, never to a local one
func TestR35GetSCScanCharged(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	tab := fresh_abuse(t)
	key := "198.51.100.50"
	tab.admit(key, "DERO.Ping", false, time.Now())
	ns := strings.Repeat("00", 31) + "01"
	pp := GetSC_Paged_Params{GetSC_Params: rpc.GetSC_Params{SCID: ns, Variables: true}, KeysPrefix: "r35-no-such-prefix"}
	before := getsc_scan_tokens.Get()
	if _, err := GetSC_Paged(context.Background(), pp); err != nil {
		t.Fatal(err)
	}
	if getsc_scan_tokens.Get() != before {
		t.Fatal("a local caller paid for its scan")
	}
	t0 := r34c_tokens(tab, key)
	if _, err := GetSC_Paged(r35_remote_ctx(key), pp); err != nil {
		t.Fatal(err)
	}
	if t1 := r34c_tokens(tab, key); getsc_scan_tokens.Get() == before || t1 >= t0 { // the bucket also refills meanwhile
		t.Fatalf("remote filtered scan: tokens %.2f -> %.2f, counter %d -> %d", t0, t1, before, getsc_scan_tokens.Get())
	}
	if getsc_scan_cost(0) != 0 || getsc_scan_cost(1) != 1 || getsc_scan_cost(22688) != 355 {
		t.Fatalf("scan cost %d %d %d", getsc_scan_cost(0), getsc_scan_cost(1), getsc_scan_cost(22688))
	}
}

// r35: observe_ws now finds the socket in LogResponse's context. Before r35 jrpc2 gave LogResponse a context without
// the server, ws_client_of answered nil there, and a remote websocket's answer bytes (r34c INF-G4) and error replies
// (r23) were never charged or scored.
func TestR35RemoteWSObserved(t *testing.T) {
	tab := fresh_abuse(t)
	atomic.AddInt32(&remote_ws_sockets, 1)
	defer atomic.AddInt32(&remote_ws_sockets, -1)
	c := &ws_client{abuse_key: "198.51.100.140"}
	cli, srv := channel.Direct()
	s := jrpc2.NewServer(remote_assigner{c: c, next: d}, ws_server_options(c)).Start(srv)
	defer s.Stop()
	cl := jrpc2.NewClient(cli, nil)
	defer cl.Close()
	s0 := 0.0
	cl.Call(context.Background(), "DERO.GetBlockHeaderByTopoHeight", map[string]interface{}{"topoheight": "x"}) // -32602
	tab.mu.Lock()
	s1 := tab.m[c.abuse_key].score
	tab.mu.Unlock()
	if s1 < s0+ABUSE_PTS_BAD_REQUEST-0.01 {
		t.Fatalf("remote socket's invalid-params reply not scored: %.2f -> %.2f", s0, s1)
	}
	var out string
	start := time.Now()
	if err := cl.CallResult(context.Background(), "DERO.Echo", []string{strings.Repeat("c", 1800<<10)}, &out); err != nil {
		t.Fatal(err)
	}
	refilled := time.Since(start).Seconds() * ABUSE_DEFAULT_RATE // the bucket refills meanwhile (slow under -race)
	if got := r34c_tokens(tab, c.abuse_key); got > ABUSE_DEFAULT_BURST*ABUSE_FRESH_BURST_FRAC-1700+refilled {
		t.Fatalf("remote socket after a 1.8 MB answer holds %.0f tokens (not debited)", got)
	}
}
