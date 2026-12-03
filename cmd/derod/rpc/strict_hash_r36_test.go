package rpc

// r36 B298 / B154: the strict param check in typed_new (strict_hash_r36.go).

import (
	"errors"
	"strings"
	"testing"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"

	"github.com/deroproject/derohe/metrics"
)

func TestR36StrictHashParamsRefused(t *testing.T) {
	c, _, done := r25_sim(t, 3)
	defer done()
	loc := r26_local(t)
	h64 := strings.Repeat("0", 64)
	top := c.Get_Top_ID().String()
	refused := metrics.Set.GetOrCreateCounter(`rpc_strict_param_refused_total`)
	n0 := refused.Get()
	bad := []struct{ m, params, field string }{
		{"DERO.GetRandomAddress", `{"scid":"` + h64 + `zz"}`, "scid"},
		{"DERO.GetEncryptedBalance", `{"address":"x","scid":"` + h64 + `zz","topoheight":-1}`, "scid"},
		{"DERO.GetBlock", `{"hash":"` + top + `zz"}`, "hash"},
		{"getblock", `{"hash":"` + top + `0"}`, "hash"},
		{"DERO.GetBlockHeaderByHash", `{"hash":"` + top + `zz"}`, "hash"},
		{"DERO.GetTransaction", `{"txs_hashes":["` + h64 + `zz"]}`, "txs_hashes[0]"},
		{"DERO.GetSC", `{"scid":"` + h64 + `zz"}`, ""}, // check_scid_hex (r34) already refuses it
		{"DERO.GetGasEstimate", `{"sc_rpc":[{"name":"x","datatype":"Z","value":1}]}`, "sc_rpc[0].datatype"},
	}
	for _, b := range bad {
		_, err := r26_call(t, loc, b.m, b.params)
		var je *jrpc2.Error
		if !errors.As(err, &je) || je.Code != code.InvalidParams {
			t.Fatalf("%s %s: err %v, want -32602", b.m, b.params, err)
		}
		if b.field != "" && !strings.HasPrefix(je.Message, "invalid parameters: field "+b.field+": ") {
			t.Fatalf("%s: message %q does not name %s", b.m, je.Message, b.field)
		}
	}
	if b := bad[len(bad)-1]; true {
		_, err := r26_call(t, loc, b.m, b.params)
		if err == nil || !strings.Contains(err.Error(), `unknown data type "Z"`) {
			t.Fatalf("B154: %v does not name the letter", err)
		}
	}
	if got := refused.Get() - n0; got != uint64(len(bad)) { // GetSC is counted too: the strict check runs first
		t.Fatalf("rpc_strict_param_refused_total moved %d, want %d", got, len(bad))
	}
	// well-formed values are served as before
	for _, g := range []struct{ m, params string }{
		{"DERO.GetRandomAddress", `{"scid":"` + h64 + `"}`},
		{"DERO.GetBlock", `{"hash":"` + top + `"}`},
		{"DERO.GetBlock", `{"height":1}`},
		{"DERO.GetBlockHeaderByHash", `{"hash":"` + top + `"}`},
		{"DERO.GetTransaction", `{"txs_hashes":["` + strings.Repeat("ab", 32) + `"]}`},
	} {
		if _, err := r26_call(t, loc, g.m, g.params); err != nil {
			t.Fatalf("%s %s: %v", g.m, g.params, err)
		}
	}
}
