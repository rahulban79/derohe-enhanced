package strictparams

import (
	"reflect"
	"strings"
	"testing"

	"github.com/deroproject/derohe/rpc"
)

var h64 = strings.Repeat("ab", 32)

// B298: every crypto.Hash-typed field, however deep, is refused unless it is exactly 64 hex digits.
func TestR36StrictHashTypedFields(t *testing.T) {
	tp := reflect.TypeOf(rpc.Transfer_Params{})
	gp := reflect.TypeOf(rpc.GasEstimate_Params{})
	ep := reflect.TypeOf(rpc.GetEncryptedBalance_Params{})
	for _, c := range []struct {
		t      reflect.Type
		params string
		field  string // "" = must pass
	}{
		{ep, `{"address":"x","scid":"` + h64 + `"}`, ""},
		{ep, `{"address":"x","scid":"` + h64 + `zz"}`, "scid"},
		{ep, `{"address":"x","SCID":"` + h64 + `0"}`, "scid"}, // case-insensitive key, as encoding/json matches
		{ep, `{"address":"x","scid":"` + h64[:62] + `zz"}`, "scid"},
		{ep, `{"address":"x"}`, ""},
		{ep, `{"address":"x","scid":null}`, ""},
		{ep, `{"address":"x","scid":7}`, ""}, // a type error is jrpc2's to answer
		{tp, `{"transfers":[{"scid":"` + h64 + `"},{"scid":"` + h64 + `zz"}]}`, "transfers[1].scid"},
		{gp, `{"transfers":[{"scid":"` + h64 + `zz"}]}`, "transfers[0].scid"},
		{tp, `{"sc_rpc":[{"name":"x","datatype":"H","value":"` + h64 + `zz"}]}`, "sc_rpc[0].value"},
		{tp, `{"sc_rpc":[{"name":"x","datatype":"H","value":"` + h64 + `"}]}`, ""},
		{tp, `not json`, ""},
		{tp, `[1,2]`, ""},
	} {
		e := Check(c.t, []byte(c.params), nil)
		switch {
		case c.field == "" && e != nil:
			t.Fatalf("%s %s: refused %v", c.t, c.params, e)
		case c.field != "" && (e == nil || e.Field != c.field):
			t.Fatalf("%s %s: got %v, want a refusal of %s", c.t, c.params, e, c.field)
		}
	}
}

// B298: string-typed hash fields named in Extra get the same check when non-empty.
func TestR36StrictHashExtraStrings(t *testing.T) {
	bp := reflect.TypeOf(rpc.GetBlock_Params{})
	tx := reflect.TypeOf(rpc.GetTransaction_Params{})
	ex := Extra{bp: {"hash"}, tx: {"txs_hashes"}}
	if e := Check(bp, []byte(`{"hash":"`+h64+`zz"}`), ex); e == nil || e.Field != "hash" {
		t.Fatalf("GetBlock hash: %v", e)
	}
	if e := Check(bp, []byte(`{"hash":"","height":3}`), ex); e != nil {
		t.Fatalf("GetBlock by height refused: %v", e)
	}
	if e := Check(tx, []byte(`{"txs_hashes":["`+h64+`","`+h64+`zz"]}`), ex); e == nil || e.Field != "txs_hashes[1]" {
		t.Fatalf("GetTransaction: %v", e)
	}
	if e := Check(tx, []byte(`{"txs_hashes":["`+h64+`"]}`), ex); e != nil {
		t.Fatalf("GetTransaction valid refused: %v", e)
	}
	if e := Check(bp, []byte(`{"hash":"`+h64+`zz"}`), nil); e != nil {
		t.Fatalf("without Extra a string field is not checked: %v", e)
	}
}

// B154: an unknown rpc.Argument datatype is refused naming the caller's letter (rpc/rpc.go prints "unknown data type
// unknown data type", pinned by TestR28ArgumentUnmarshalJSON; rpc/ is consensus-listed and stays unchanged).
func TestR36StrictArgumentDatatypeNamesLetter(t *testing.T) {
	tp := reflect.TypeOf(rpc.Transfer_Params{})
	e := Check(tp, []byte(`{"sc_rpc":[{"name":"a","datatype":"S","value":"x"},{"name":"x","datatype":"Z","value":1}]}`), nil)
	if e == nil || e.Field != "sc_rpc[1].datatype" || e.Error() != `field sc_rpc[1].datatype: unknown data type "Z"` {
		t.Fatalf("got %v", e)
	}
	for _, dt := range []string{"S", "I", "U", "F", "H", "A", "T"} {
		v := `1`
		if dt == "H" {
			v = `"` + h64 + `"`
		}
		if e := Check(tp, []byte(`{"sc_rpc":[{"name":"a","datatype":"`+dt+`","value":`+v+`}]}`), nil); e != nil {
			t.Fatalf("datatype %s refused: %v", dt, e)
		}
	}
	long := strings.Repeat("Q", 100)
	if e := Check(tp, []byte(`{"sc_rpc":[{"name":"a","datatype":"`+long+`","value":1}]}`), nil); e == nil || len(e.Error()) > 80 {
		t.Fatalf("long datatype not bounded: %v", e)
	}
}
