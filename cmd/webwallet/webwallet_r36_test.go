//go:build js && wasm
// +build js,wasm

package main

// r36 B301: DERO_JS_TX_History's body (tx_history). Runs only as GOOS=js GOARCH=wasm with the go_js_wasm_exec wrapper
// (harness/kat/test_webwallet_wasm_r36.py); a native `go test` cannot build this js-only package.

import (
	"strings"
	"syscall/js"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

type fake_lister struct {
	calls              int
	scid               crypto.Hash
	coinbase, in, out  bool
	min, max, dst, src uint64
	sender, receiver   string
}

func (f *fake_lister) Show_Transfers(scid crypto.Hash, coinbase bool, in bool, out bool, min_height, max_height uint64, sender, receiver string, dstport, srcport uint64) []rpc.Entry {
	f.calls++
	f.scid, f.coinbase, f.in, f.out = scid, coinbase, in, out
	f.min, f.max, f.sender, f.receiver, f.dst, f.src = min_height, max_height, sender, receiver, dstport, srcport
	return []rpc.Entry{{Height: 7, TopoHeight: 7, Amount: 5}}
}

func js_args(coinbase, in, out bool, min, max string) []js.Value {
	return []js.Value{js.ValueOf(coinbase), js.ValueOf(in), js.ValueOf(out), js.ValueOf(false), js.ValueOf(false),
		js.ValueOf(""), js.ValueOf(min), js.ValueOf(max)}
}

func TestR36WebwalletTxHistoryArgs(t *testing.T) {
	f := &fake_lister{}
	buf, msg := tx_history(f, js_args(true, false, true, "10", "0x20"))
	if msg != "success" || f.calls != 1 || len(buf) == 0 || !strings.Contains(string(buf), `"height":7`) {
		t.Fatalf("msg %q calls %d buf %q", msg, f.calls, buf)
	}
	if !f.scid.IsZero() || !f.coinbase || f.in || !f.out {
		t.Fatalf("scid/flags %+v", f)
	}
	if f.min != 10 || f.max != 32 || f.dst != 0 || f.src != 0 {
		t.Fatalf("heights in the wrong slots: min %d max %d dst %d src %d", f.min, f.max, f.dst, f.src)
	}
	if f.sender != "" || f.receiver != "" {
		t.Fatalf("sender %q receiver %q, want no filter", f.sender, f.receiver)
	}
}

func TestR36WebwalletTxHistoryParseErrors(t *testing.T) {
	for _, c := range []struct{ min, max, want string }{{"x", "1", "min_height"}, {"1", "-3", "max_height"}} {
		f := &fake_lister{}
		buf, msg := tx_history(f, js_args(true, true, true, c.min, c.max))
		if !strings.HasPrefix(msg, c.want+": ") || f.calls != 0 || buf != nil {
			t.Fatalf("%v: msg %q calls %d", c, msg, f.calls)
		}
	}
	if _, msg := tx_history(&fake_lister{}, nil); !strings.Contains(msg, "8 arguments") {
		t.Fatalf("short args: %q", msg)
	}
}
