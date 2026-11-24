package rpc

// r34 INF-G2: GetSC says whether the SCID names an installed contract (rpc_dero_getsc.go GetSC_Installed_Result).

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/creachadair/jrpc2/server"
	"github.com/deroproject/derohe/rpc"
)

func TestR34GetSCInstalledField(t *testing.T) {
	_, _, done := r25_sim(t, 3)
	defer done()
	ns := strings.Repeat("00", 31) + "01" // the name service, installed by the chain itself
	r, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: ns})
	if err != nil || r.Status != "OK" || !r.Installed {
		t.Fatalf("name service: installed %v status %q err %v", r.Installed, r.Status, err)
	}
	u, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: strings.Repeat("ab", 32), Code: true, Variables: true})
	if err != nil || u.Status != "OK" || u.Installed || u.Balance != 0 || u.Code != "" {
		t.Fatalf("unknown SCID: %+v err %v (status OK is kept; installed must be false)", u, err)
	}
	// over the method table: the JSON carries "installed" and still decodes into the rpc package's result
	loc := server.NewLocal(d, &server.LocalOptions{Server: options})
	defer loc.Close()
	for scid, want := range map[string]bool{ns: true, strings.Repeat("ab", 32): false} {
		resp, err := loc.Client.Call(context.Background(), "DERO.GetSC", rpc.GetSC_Params{SCID: scid})
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]json.RawMessage
		var old rpc.GetSC_Result
		if err := resp.UnmarshalResult(&raw); err != nil || string(raw["installed"]) != map[bool]string{true: "true", false: "false"}[want] {
			t.Fatalf("%s: installed %s err %v", scid[:8], raw["installed"], err)
		}
		if err := resp.UnmarshalResult(&old); err != nil || old.Status != "OK" {
			t.Fatalf("%s: old client decode %+v err %v", scid[:8], old, err)
		}
	}
}
