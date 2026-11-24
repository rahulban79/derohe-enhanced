package rpcserver

// r34 rpc-wallet (W34-6) unit tests: DVM-I11 preflight request and fee check, INF-G5 idempotency store, INF-G7
// handler panics. No chain, no network.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

func r34_call_params() rpc.Transfer_Params {
	scid := strings.Repeat("ab", 32)
	return rpc.Transfer_Params{
		SC_ID: scid,
		SC_RPC: rpc.Arguments{
			{Name: "entrypoint", DataType: rpc.DataString, Value: "Ok"},
			{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
			{Name: rpc.SCID, DataType: rpc.DataHash, Value: crypto.HashHexToHash(scid)},
		},
		Transfers: []rpc.Transfer{{Destination: "deto1-secret-destination", Amount: 5}, {Destination: "deto1-other", Burn: 9}},
	}
}

func TestR34PreflightParams(t *testing.T) {
	if _, ok := preflight_params(rpc.Transfer_Params{Transfers: []rpc.Transfer{{Destination: "x", Amount: 1}}}, 16, "self"); ok {
		t.Fatalf("a plain transfer runs no contract and needs no preflight")
	}
	p := r34_call_params()
	est, ok := preflight_params(p, 16, "self")
	if !ok || est.SC_ID != p.SC_ID || est.SC_Code != "" || est.Ringsize != 16 || est.Fees != 0 {
		t.Fatalf("call estimate %+v", est)
	}
	if est.Signer != "" {
		t.Fatalf("ring 16 sent the signer %q to the daemon", est.Signer)
	}
	b, _ := json.Marshal(est)
	if strings.Contains(string(b), "secret-destination") || strings.Contains(string(b), "deto1-other") {
		t.Fatalf("a destination left the wallet: %s", b)
	}
	if len(est.Transfers) != 1 || est.Transfers[0].Burn != 9 {
		t.Fatalf("burns %+v", est.Transfers)
	}
	if est, _ = preflight_params(p, 2, "self"); est.Signer != "self" {
		t.Fatalf("ring 2: signer %q", est.Signer)
	}
	inst := rpc.Transfer_Params{SC_Code: "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n", SC_RPC: rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: "code"}}}
	if est, ok = preflight_params(inst, 2, "self"); !ok || est.SC_Code != inst.SC_Code || est.SC_ID != "" {
		t.Fatalf("install estimate %+v", est)
	}
}

func TestR34PreflightCheckFee(t *testing.T) {
	g := &preflight_result{gasstorage: 556}
	for fees, ok := range map[uint64]bool{0: true, 228: false, 555: false, 556: true, 5000: true} {
		if err := g.check_fee(fees); (err == nil) != ok {
			t.Fatalf("fees %d: err %v, want ok=%v", fees, err, ok)
		}
	}
	huge := &preflight_result{gasstorage: config.MAX_STORAGE_GAS_ATOMIC_UNITS + 1}
	if err := huge.check_fee(1 << 40); err == nil || !strings.Contains(err.Error(), "more than any tx") {
		t.Fatalf("storage gas over the cap: %v", err)
	}
	if err := (*preflight_result)(nil).check_fee(1); err != nil {
		t.Fatalf("no preflight: %v", err)
	}
}

func TestR34Options(t *testing.T) {
	no := false
	if o := (R34_Options{}).options("transfer", 1); !o.preflight || o.key != "" {
		t.Fatalf("default options %+v", o)
	}
	if o := (R34_Options{Preflight: &no}).options("transfer", 1); o.preflight {
		t.Fatalf("preflight false ignored")
	}
	a := R34_Options{IdempotencyKey: "k"}.options("transfer", r34_call_params())
	b := R34_Options{IdempotencyKey: "k"}.options("transfer", r34_call_params())
	c := R34_Options{IdempotencyKey: "k"}.options("scinvoke", r34_call_params())
	p := r34_call_params()
	p.Fees = 1
	d := R34_Options{IdempotencyKey: "k"}.options("transfer", p)
	if a.digest != b.digest || a.digest == c.digest || a.digest == d.digest {
		t.Fatalf("digest: equal requests must match, other method or params must not")
	}
	// the JSON field names callers send
	var tp Transfer_R34_Params
	if err := json.Unmarshal([]byte(`{"scid":"x","fees":7,"preflight":false,"idempotency_key":"abc"}`), &tp); err != nil || tp.Preflight == nil || *tp.Preflight || tp.IdempotencyKey != "abc" || tp.Fees != 7 || tp.SC_ID != "x" {
		t.Fatalf("decode %+v %v", tp, err)
	}
	var sp SC_Invoke_Fees_Params
	if err := json.Unmarshal([]byte(`{"scid":"x","fees":7,"preflight":false,"idempotency_key":"abc"}`), &sp); err != nil || sp.Preflight == nil || sp.IdempotencyKey != "abc" || sp.Fees != 7 {
		t.Fatalf("scinvoke decode %+v %v", sp, err)
	}
}

func TestR34IdempotencyStore(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := &idem_store{m: map[string]idem_entry{}, now: func() time.Time { return now }}
	opt := R34_Options{IdempotencyKey: "k1"}.options("transfer", 1)
	if _, ok, err := s.lookup(opt); ok || err != nil {
		t.Fatalf("empty store answered")
	}
	s.record(opt, "tx1")
	if txid, ok, err := s.lookup(opt); !ok || err != nil || txid != "tx1" {
		t.Fatalf("repeat: %q %v %v", txid, ok, err)
	}
	other := R34_Options{IdempotencyKey: "k1"}.options("transfer", 2)
	if _, ok, err := s.lookup(other); ok || err == nil || !strings.Contains(err.Error(), "different request") {
		t.Fatalf("same key, other request: %v %v", ok, err)
	}
	now = now.Add(IDEMPOTENCY_TTL + time.Second)
	if _, ok, err := s.lookup(opt); ok || err != nil {
		t.Fatalf("expired record still answered")
	}
	if _, _, err := s.lookup(R34_Options{IdempotencyKey: strings.Repeat("x", IDEMPOTENCY_MAX_KEY_LEN+1)}.options("transfer", 1)); err == nil {
		t.Fatalf("over-long key accepted")
	}
	s.record(transfer_options{}, "tx-no-key") // no key: nothing kept
	for i := 0; i < IDEMPOTENCY_MAX_KEYS+10; i++ {
		now = now.Add(time.Millisecond)
		s.record(R34_Options{IdempotencyKey: "e" + string(rune('a'+i%26)) + strings.Repeat("z", i/26)}.options("transfer", i), "tx")
	}
	if len(s.m) > IDEMPOTENCY_MAX_KEYS {
		t.Fatalf("store holds %d records, bound %d", len(s.m), IDEMPOTENCY_MAX_KEYS)
	}
}

func TestR34HandlerPanicHasNoStack(t *testing.T) {
	var logged []byte
	old := handler_panic_log
	handler_panic_log = func(r interface{}, method, id string, stack []byte) { logged = stack }
	defer func() { handler_panic_log = old }()
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = handler_panic("GetBalance", r)
			}
		}()
		var m map[string]int
		m["x"] = 1 // nil map write
		return nil
	}()
	if err == nil || !strings.Contains(err.Error(), "internal error in GetBalance (id ") {
		t.Fatalf("err %v", err)
	}
	for _, bad := range []string{"goroutine", ".go:", "stack trace", "panic occured"} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("answer carries %q: %v", bad, err)
		}
	}
	if !strings.Contains(string(logged), "goroutine") {
		t.Fatalf("the stack was not logged")
	}
	if errors.Unwrap(err) != nil {
		t.Fatalf("the panic value must not be wrapped into the answer")
	}
}
