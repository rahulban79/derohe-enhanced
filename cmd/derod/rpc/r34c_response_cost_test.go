package rpc

// r34c GT-B55: INF-G4 (a remote answer pays for its bytes) and INF-G6 (rpc_state_read_failed_total).

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
)

func r34c_tokens(tab *abuse_table, key string) float64 {
	tab.mu.Lock()
	defer tab.mu.Unlock()
	if e := tab.m[key]; e != nil {
		return e.tokens
	}
	return math.NaN()
}

func TestR34cResponseCostCharged(t *testing.T) {
	for n, want := range map[int]int{0: 0, RESPONSE_FREE_BYTES: 0, RESPONSE_FREE_BYTES + 1: 1, RESPONSE_FREE_BYTES + RESPONSE_BYTES_PER_TOKEN: 1,
		RESPONSE_FREE_BYTES + RESPONSE_BYTES_PER_TOKEN + 1: 2, 1800 << 10: (1800<<10 - RESPONSE_FREE_BYTES) / RESPONSE_BYTES_PER_TOKEN} {
		if got := response_cost(n); got != want {
			t.Fatalf("response_cost(%d) = %d, want %d", n, got, want)
		}
	}
	tab := fresh_abuse(t)
	now := time.Now()
	key := "192.0.2.41"
	tab.admit(key, "DERO.Ping", false, now) // creates the key's record
	t0 := r34c_tokens(tab, key)
	before := response_tokens_charged.Get()
	if v, _ := charge_response(key, 100, now); v != abuse_ok || r34c_tokens(tab, key) != t0 {
		t.Fatalf("a small answer was charged: %v %v -> %v", v, t0, r34c_tokens(tab, key))
	}
	charge_response(key, RESPONSE_FREE_BYTES+10*RESPONSE_BYTES_PER_TOKEN, now)
	if d := t0 - r34c_tokens(tab, key); d < 9.99 || d > 10.01 {
		t.Fatalf("a 74 KiB answer cost %.2f tokens, want 10", d)
	}
	if response_tokens_charged.Get() != before+10 {
		t.Fatal("rpc_response_bytes_tokens_total not counted")
	}
	if v, _ := charge_response("", 1<<30, now); v != abuse_ok {
		t.Fatal("an empty key (loopback) was charged")
	}
	// tee_writer counts every byte, also past its ABUSE_TEE_MAX buffer
	tw := &tee_writer{ResponseWriter: httptest.NewRecorder()}
	tw.Write(make([]byte, ABUSE_TEE_MAX))
	tw.Write(make([]byte, 7))
	if tw.n != ABUSE_TEE_MAX+7 || !tw.over {
		t.Fatalf("tee_writer n %d over %v", tw.n, tw.over)
	}
}

// end to end on the remote /json_rpc path: a large DERO.Echo answer costs the caller its bytes, a small one does not;
// loopback pays nothing
func TestR34cRemoteLargeAnswerPaysBytes(t *testing.T) {
	tab := fresh_abuse(t)
	echo := func(addr string, n int) {
		b, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "DERO.Echo", "params": []string{strings.Repeat("a", n)}})
		rec := r24_post(string(b), addr, "application/json")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "aaaa") {
			t.Fatalf("echo %d from %s: %d %.200s", n, addr, rec.Code, rec.Body.String())
		}
	}
	small, large := "192.0.2.51:4000", "192.0.2.52:4000"
	echo(small, 16)
	echo(large, 200<<10)
	ts, tl := r34c_tokens(tab, "192.0.2.51"), r34c_tokens(tab, "192.0.2.52")
	want := float64(response_cost(200<<10 + 64)) // the JSON envelope adds a few bytes
	if d := ts - tl; d < want-2 || d > want+2 {
		t.Fatalf("a 200 KiB answer cost %.1f tokens more than a 16-byte one, want ~%.0f", d, want)
	}
	before := response_tokens_charged.Get()
	echo("127.0.0.1:4000", 200<<10)
	if response_tokens_charged.Get() != before {
		t.Fatal("a loopback answer was charged")
	}
}

// INF-G6: a GetSC store read that fails is counted by method (TopoHeight beyond the tip has no topo record)
func TestR34cStateReadFailedCounted(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	c := metrics.Set.GetOrCreateCounter(`rpc_state_read_failed_total{method="GetSC"}`)
	before := c.Get()
	_, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: strings.Repeat("ab", 32), Code: true, TopoHeight: 1 << 40})
	if err == nil || !strings.Contains(err.Error(), "state read failed") {
		t.Fatalf("GetSC beyond the tip: %v", err)
	}
	if c.Get() != before+1 {
		t.Fatal(fmt.Sprintf("rpc_state_read_failed_total{method=\"GetSC\"} %d -> %d, want +1", before, c.Get()))
	}
}
