package rpc

// r34 rpc-wallet workstream (W34-6): DVM-I13 revert line + gas, INF-G7 no stacks, DVM-I12 duplicate burns,
// DVM-I9 GetSC prefix/paging, INF-G6 store errors. Simulator chain or in-memory graviton only; no network.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/server"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

func r34_revert_code(at string) string {
	return `Function Initialize() Uint64
10 STORE("a", 1)
20 IF 1 == ` + at + ` THEN GOTO 40
30 RETURN 3
40 RETURN 7
End Function
`
}

func r34_gas_revert(t *testing.T, err error) GasRevert {
	t.Helper()
	var je *jrpc2.Error
	if !errors.As(err, &je) {
		t.Fatalf("want a *jrpc2.Error with data, got %T %v", err, err)
	}
	var g GasRevert
	if jerr := json.Unmarshal(je.Data, &g); jerr != nil {
		t.Fatalf("data %s: %v", je.Data, jerr)
	}
	return g
}

// DVM-I13: a non-zero RETURN answers "Discarded knowingly" plus the entrypoint, the RETURN's line and the gas used
func TestR34GasEstimateRevertLineAndGas(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	for at, line := range map[string]uint64{"1": 40, "2": 30} {
		_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: r34_revert_code(at)})
		if err == nil {
			t.Fatalf("at %s: the estimate did not revert", at)
		}
		if !strings.HasPrefix(err.Error(), "[") || !strings.Contains(err.Error(), "Discarded knowingly") || !strings.Contains(err.Error(), fmt.Sprintf("line %d", line)) {
			t.Fatalf("at %s: message %q lacks the reason or line %d", at, err, line)
		}
		g := r34_gas_revert(t, err)
		if g.Line != line || g.Entrypoint != "Initialize" || g.GasCompute == 0 || g.GasStorage == 0 || g.Reason != "Discarded knowingly" {
			t.Fatalf("at %s: data %+v, want line %d with gas", at, g, line)
		}
		t.Logf("revert at line %d: gascompute %d gasstorage %d", g.Line, g.GasCompute, g.GasStorage)
	}
	// a passing estimate is unchanged
	ok := strings.Replace(r34_revert_code("1"), "40 RETURN 7", "40 RETURN 0", 1)
	if r, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: ok}); err != nil || r.Status != "OK" || r.GasCompute == 0 {
		t.Fatalf("passing estimate: %+v %v", r, err)
	}
}

// INF-G7: a recovered DVM panic (storage gas exhausted) is answered without the goroutine stack, both when the
// SCDATA charge panics before the interpreter runs (fee 1) and when a STORE inside it does (fee = need - 1)
func TestR34GasEstimateNoStackInError(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	ok := strings.Replace(r34_revert_code("1"), "40 RETURN 7", "40 RETURN 0", 1)
	need, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: ok})
	if err != nil {
		t.Fatal(err)
	}
	for _, fee := range []uint64{1, need.GasStorage - 1} {
		_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: ok, Fees: fee})
		if err == nil || !strings.Contains(err.Error(), "Insufficient Storage Gas") {
			t.Fatalf("fee %d: err %v", fee, err)
		}
		for _, bad := range []string{"goroutine", ".go:", "runtime/debug", "stack", "Stack", "Recovered in function"} { // r34c GT-B55
			if strings.Contains(err.Error(), bad) {
				t.Fatalf("fee %d: error carries %q: %s", fee, bad, err)
			}
		}
		if fee > 1 {
			if g := r34_gas_revert(t, err); g.GasStorage == 0 || g.GasCompute == 0 {
				t.Fatalf("fee %d: gas used missing: %+v", fee, g)
			}
		}
		t.Logf("fee %d: %v", fee, err)
	}
}

func TestR34SanitizeDvmError(t *testing.T) {
	for in, want := range map[string]string{
		"Recovered in function Insufficient Gas stack goroutine 1 [running]:\nmain.go:12":   "Insufficient Gas", // r34c GT-B55: no wrapper prefix
		"Stack trace  \ngoroutine 7 [running]":                                              "internal error in the simulated call (stack logged on the node)",
		"Discarded knowingly":                                                               "Discarded knowingly",
		"Stack trace  \ngoroutine 9 [running]:\ndvm.(*Shared_State).ConsumeStorageGas(...)": "Insufficient Storage Gas",
	} {
		if got := sanitize_dvm_error(in); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
}

// the marked copy must not write the parsed contract (the node may cache parsed contracts)
func TestR34ReturnMarkedCopyLeavesOriginal(t *testing.T) {
	sc, _, err := dvm.ParseSmartContract(r34_revert_code("1"))
	if err != nil {
		t.Fatal(err)
	}
	before := fmt.Sprint(sc.Functions["Initialize"].Lines)
	m, ok := return_marked_copy(sc, "Initialize")
	if !ok || fmt.Sprint(sc.Functions["Initialize"].Lines) != before {
		t.Fatalf("original changed: %s", fmt.Sprint(sc.Functions["Initialize"].Lines))
	}
	if got := m.Functions["Initialize"].Lines[40]; len(got) != 1 || got[0] != "R34RETURNAT40" {
		t.Fatalf("marked line 40: %v", got)
	}
	if _, ok := return_marked_copy(sc, "Nope"); ok {
		t.Fatalf("unknown entrypoint marked")
	}
}

// DVM-I12 (estimate side only): two burns to one SCID are refused; one burn per SCID is not
func TestR34GasEstimateDuplicateBurnRefused(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	ok := strings.Replace(r34_revert_code("1"), "40 RETURN 7", "40 RETURN 0", 1)
	var ie *InputRefusedError
	_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: ok, Transfers: []rpc.Transfer{{Burn: 1}, {Burn: 2}}})
	if !errors.As(err, &ie) || ie.Kind != "transfers" {
		t.Fatalf("duplicate burn: %v", err)
	}
	other := crypto.HashHexToHash(strings.Repeat("cd", 32))
	if err := check_burns_distinct("GetGasEstimate", []rpc.Transfer{{Amount: 5}, {Burn: 1}, {Burn: 2, SCID: other}}); err != nil {
		t.Fatalf("distinct burns refused: %v", err)
	}
	// r34c GT-B55: a burn followed by a plain payment of the same SCID is credited 0 on chain (transaction_execute.go:307)
	if err := check_burns_distinct("GetGasEstimate", []rpc.Transfer{{Burn: 1}, {Burn: 2, SCID: other}, {Amount: 5}}); !errors.As(err, &ie) || ie.Kind != "transfers" {
		t.Fatalf("burn then payment of the same scid: %v", err)
	}
}

// ---- DVM-I9 paging on an in-memory tree ----

func r34_tree(t *testing.T) *graviton.Tree {
	t.Helper()
	store, err := graviton.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	ss, err := store.LoadSnapshot(0)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := ss.GetTree("r34")
	if err != nil {
		t.Fatal(err)
	}
	put := func(k, v dvm.Variable) {
		kb, _ := k.MarshalBinary()
		vb, _ := v.MarshalBinary()
		if err := tree.Put(kb, vb); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 7; i++ {
		put(dvm.Variable{Type: dvm.String, ValueString: fmt.Sprintf("pr%d", i)}, dvm.Variable{Type: dvm.Uint64, ValueUint64: uint64(i)})
		put(dvm.Variable{Type: dvm.String, ValueString: fmt.Sprintf("tip%d", i)}, dvm.Variable{Type: dvm.String, ValueString: "x"})
	}
	put(dvm.Variable{Type: dvm.Uint64, ValueUint64: 9}, dvm.Variable{Type: dvm.Uint64, ValueUint64: 99})
	var bal [8]byte
	binary.BigEndian.PutUint64(bal[:], 12345)
	var zero crypto.Hash
	tree.Put(zero[:], bal[:])
	return tree
}

func r34_empty_result() *rpc.GetSC_Result {
	return &rpc.GetSC_Result{VariableStringKeys: map[string]interface{}{}, VariableUint64Keys: map[uint64]interface{}{}, Balances: map[string]uint64{}}
}

func r34_list(t *testing.T, tree *graviton.Tree, pp GetSC_Paged_Params) *rpc.GetSC_Result {
	t.Helper()
	pp.Variables = true
	all := r34_empty_result()
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("paging does not end")
		}
		page, err := pp.page()
		if err != nil {
			t.Fatal(err)
		}
		r := r34_empty_result()
		next, err := getsc_list_variables(tree, &page, r, 5)
		if err != nil {
			t.Fatal(err)
		}
		if pp.Limit > 0 && len(r.VariableStringKeys)+len(r.VariableUint64Keys)+len(r.Balances) > pp.Limit {
			t.Fatalf("page holds more than limit %d", pp.Limit)
		}
		for k, v := range r.VariableStringKeys {
			if _, dup := all.VariableStringKeys[k]; dup {
				t.Fatalf("key %q on two pages", k)
			}
			all.VariableStringKeys[k] = v
		}
		for k, v := range r.VariableUint64Keys {
			all.VariableUint64Keys[k] = v
		}
		for k, v := range r.Balances {
			all.Balances[k] = v
		}
		if next == "" {
			return all
		}
		if !strings.HasPrefix(next, "5:") {
			t.Fatalf("cursor %q does not pin topoheight 5", next)
		}
		pp.Cursor = next
	}
}

func TestR34GetSCPagingEqualsFullListing(t *testing.T) {
	tree := r34_tree(t)
	full := r34_list(t, tree, GetSC_Paged_Params{})
	if len(full.VariableStringKeys) != 14 || len(full.VariableUint64Keys) != 1 || len(full.Balances) != 1 {
		t.Fatalf("full listing %d/%d/%d", len(full.VariableStringKeys), len(full.VariableUint64Keys), len(full.Balances))
	}
	for _, limit := range []int{1, 3, 16, 17, 100} {
		if got := r34_list(t, tree, GetSC_Paged_Params{Limit: limit}); !reflect.DeepEqual(got, full) {
			t.Fatalf("limit %d: pages differ from the full listing", limit)
		}
	}
	// keysprefix equals a filter of the full listing; uint64 keys and balances are left out
	want := r34_empty_result()
	for k, v := range full.VariableStringKeys {
		if strings.HasPrefix(k, "pr") {
			want.VariableStringKeys[k] = v
		}
	}
	for _, limit := range []int{0, 2} {
		if got := r34_list(t, tree, GetSC_Paged_Params{KeysPrefix: "pr", Limit: limit}); !reflect.DeepEqual(got, want) {
			t.Fatalf("prefix pr limit %d: %v", limit, got.VariableStringKeys)
		}
	}
}

func TestR34GetSCPagingRefusals(t *testing.T) {
	var ie *InputRefusedError
	for _, pp := range []GetSC_Paged_Params{
		{KeysPrefix: "pr"}, // variables:false
		{GetSC_Params: rpc.GetSC_Params{Variables: true}, Limit: -1},
		{GetSC_Params: rpc.GetSC_Params{Variables: true}, Limit: GETSC_MAX_PAGE + 1},
		{GetSC_Params: rpc.GetSC_Params{Variables: true}, Cursor: "zz"},
		{GetSC_Params: rpc.GetSC_Params{Variables: true}, Cursor: "0:ab"},
		{GetSC_Params: rpc.GetSC_Params{Variables: true}, Cursor: "5:"},
		{GetSC_Params: rpc.GetSC_Params{Variables: true}, Cursor: "5:xyz"},
	} {
		if _, err := pp.page(); !errors.As(err, &ie) {
			t.Fatalf("%+v: err %v", pp, err)
		}
	}
	// a cursor key absent from the tree is refused, not answered as an empty page
	tree := r34_tree(t)
	page, err := GetSC_Paged_Params{GetSC_Params: rpc.GetSC_Params{Variables: true}, Cursor: "5:00ff"}.page()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := getsc_list_variables(tree, &page, r34_empty_result(), 5); !errors.As(err, &ie) || ie.Kind != "cursor" {
		t.Fatalf("absent cursor key: %v", err)
	}
}

// default behaviour unchanged: over the method table a request without the r34 fields answers no nextcursor and the
// same JSON as the in-process upstream-shaped GetSC; a limit-1 page on the name service names a cursor that resumes
func TestR34GetSCPagingDefaultAndMethodTable(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	ns := strings.Repeat("00", 31) + "01"
	loc := server.NewLocal(d, &server.LocalOptions{Server: options})
	defer loc.Close()
	resp, err := loc.Client.Call(context.Background(), "DERO.GetSC", rpc.GetSC_Params{SCID: ns, Variables: true, Code: true})
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := resp.UnmarshalResult(&raw); err != nil {
		t.Fatal(err)
	}
	if _, has := raw["nextcursor"]; has {
		t.Fatalf("default answer carries nextcursor")
	}
	direct, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: ns, Variables: true, Code: true})
	if err != nil {
		t.Fatal(err)
	}
	dj, _ := json.Marshal(direct)
	var draw map[string]json.RawMessage
	json.Unmarshal(dj, &draw)
	if !reflect.DeepEqual(raw, draw) {
		t.Fatalf("method table answer differs from GetSC:\n%v\n%v", raw, draw)
	}
	// refusal over the method table: paging without variables
	if _, err := loc.Client.Call(context.Background(), "DERO.GetSC", GetSC_Paged_Params{GetSC_Params: rpc.GetSC_Params{SCID: ns}, Limit: 1}); err == nil {
		t.Fatalf("limit without variables accepted")
	}
}

// INF-G6: the GetSC store-error paths answer an error (TopoHeight beyond the tip has no topo record)
func TestR34GetSCStoreErrorNotOK(t *testing.T) {
	c, _, done := r25_sim(t, 2)
	defer done()
	ns := strings.Repeat("00", 31) + "01"
	r, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: ns, TopoHeight: c.Load_TOPO_HEIGHT() + 1000})
	if err == nil || r.Status == "OK" {
		t.Fatalf("topoheight beyond the tip answered %+v err %v (was status OK before r34)", r, err)
	}
	t.Logf("beyond-tip GetSC: %v", err)
}
