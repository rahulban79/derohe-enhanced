package rpcserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"
	"github.com/creachadair/jrpc2/server"
)

// r36 B298 / B154: a malformed crypto.Hash param or an unknown sc_rpc datatype is refused with -32602 before the
// handler runs; a well-formed one reaches the handler (here it has no wallet context, so it answers its recovered
// panic, which proves the check let it through).
func TestR36WalletStrictHashParams(t *testing.T) {
	loc := server.NewLocal(WalletHandler, nil)
	defer loc.Close()
	h64 := strings.Repeat("0", 64)
	call := func(m, p string) error {
		_, err := loc.Client.Call(context.Background(), m, json.RawMessage(p))
		return err
	}
	for _, c := range []struct{ m, p, field string }{
		{"GetBalance", `{"scid":"` + h64 + `zz"}`, "scid"},
		{"getbalance", `{"scid":"` + h64 + `1"}`, "scid"},
		{"GetTransferbyTXID", `{"scid":"` + h64 + `zz","txid":"` + h64 + `"}`, "scid"},
		{"transfer", `{"transfers":[{"scid":"` + h64 + `zz","destination":"x","amount":1}]}`, "transfers[0].scid"},
		{"scinvoke", `{"scid":"` + h64 + `","sc_rpc":[{"name":"x","datatype":"Z","value":1}]}`, "sc_rpc[0].datatype"},
		{"scinvoke", `{"scid":"` + h64 + `","sc_rpc":[{"name":"x","datatype":"H","value":"` + h64 + `zz"}]}`, "sc_rpc[0].value"},
	} {
		err := call(c.m, c.p)
		var je *jrpc2.Error
		if !errors.As(err, &je) || je.Code != code.InvalidParams || !strings.HasPrefix(je.Message, "invalid parameters: field "+c.field+": ") {
			t.Fatalf("%s %s: %v, want -32602 naming %s", c.m, c.p, err, c.field)
		}
	}
	if err := call("scinvoke", `{"scid":"`+h64+`","sc_rpc":[{"name":"x","datatype":"Z","value":1}]}`); !strings.Contains(err.Error(), `unknown data type "Z"`) {
		t.Fatalf("B154: %v", err)
	}
	for _, c := range []struct{ m, p string }{
		{"GetBalance", `{"scid":"` + h64 + `"}`},
		{"GetBalance", `{}`},
		{"transfer", `{"transfers":[{"scid":"` + h64 + `","destination":"x","amount":1}]}`},
	} {
		if err := call(c.m, c.p); err != nil && strings.Contains(err.Error(), "invalid parameters: field") {
			t.Fatalf("%s %s: refused %v", c.m, c.p, err)
		}
	}
}
