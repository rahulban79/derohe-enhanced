package dvm

// R35 GT-B151 (dero-game-theory-rft R35-GT26; D-21: tests only, no DVM semantics, parser or gas change). Pins of four
// DVM-BASIC footguns the contract lint (harness/gametheory/sc_lint.py) now flags. They are consensus-visible
// interpreter behaviour, so they are pinned as they are, never changed locally:
//   - unary ! on a Uint64 is bitwise NOT (dvm.go eval UnaryExpr token.NOT: ^x), so !EXISTS(k) is never 0
//   - SUBSTR(s, start, length): start+length wraps for a huge length, the clamp is skipped and the slice panics
//     (dvm_functions.go substr); the panic is recovered into an SC error (the call reverts)
//   - unary minus is not evaluated (no token.SUB case in eval UnaryExpr): the call panics and reverts
//   - a token that starts with REM (or ;) drops the rest of its line in ParseSmartContract (skip_line), so a variable
//     named REMAINDER truncates its line; a string "REM..." is one token that starts with a quote and is unaffected

import (
	"reflect"
	"strings"
	"testing"

	"github.com/deroproject/derohe/rpc"
)

const r35_footgun_sc = `
Function Initialize() Uint64
10 RETURN 0
End Function

Function Not() Uint64
10 STORE("present", 1)
20 STORE("a", !EXISTS("missing"))
30 STORE("b", !EXISTS("present"))
40 IF !EXISTS("present") THEN GOTO 60
50 RETURN 1
60 STORE("taken", 1)
70 RETURN 0
End Function

Function Sub(n Uint64) Uint64
10 STORE("s", SUBSTR("abcdef", 2, n))
20 RETURN 0
End Function

Function Neg() Uint64
10 STORE("m", -1)
20 RETURN 0
End Function

Function Rem() Uint64
10 DIM REMAINDER as Uint64
20 STORE("REMARK", 1)
30 RETURN 0
End Function

Function RemString() Uint64
10 STORE("REMARK", "REM inside a string")
20 RETURN 0
End Function
`

func TestR35UnaryNotIsBitwise(t *testing.T) {
	r := r27_new_sim(t, r35_footgun_sc)
	r.must("Not", nil)
	if a, b := r.read("a"), r.read("b"); a != ^uint64(0) || b != ^uint64(1) {
		t.Fatalf("!EXISTS(missing)=%v !EXISTS(present)=%v, want %d %d (bitwise NOT)", a, b, ^uint64(0), ^uint64(1))
	}
	if r.read("taken") != uint64(1) {
		t.Fatalf("IF !EXISTS(present) was not taken: ! on a Uint64 is never 0")
	}
}

func TestR35SubstrWrapPanics(t *testing.T) {
	r := r27_new_sim(t, r35_footgun_sc)
	r.must("Sub", nil, rpc.Argument{Name: "n", DataType: rpc.DataUint64, Value: uint64(100)})
	if v := r.read("s"); v != "cdef" {
		t.Fatalf("SUBSTR(abcdef, 2, 100) = %#v, want cdef (the clamp)", v)
	}
	r = r27_new_sim(t, r35_footgun_sc)
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("panic escaped the VM: %v", p)
			}
		}()
		err = r.call("Sub", nil, rpc.Argument{Name: "n", DataType: rpc.DataUint64, Value: ^uint64(0)})
	}()
	if err == nil || !strings.Contains(err.Error(), "Recovered in function") || !strings.Contains(err.Error(), "slice bounds out of range") {
		t.Fatalf("SUBSTR(abcdef, 2, 2^64-1): err %.160q, want a recovered slice-bounds panic (start+length wrapped)", err)
	}
	if v := r.read("s"); v != nil {
		t.Fatalf("s = %#v stored, want nothing (the call reverts)", v)
	}
}

func TestR35UnaryMinusPanics(t *testing.T) {
	r := r27_new_sim(t, r35_footgun_sc)
	err := r.call("Neg", nil)
	if err == nil || !strings.Contains(err.Error(), "We should never reach here") {
		t.Fatalf("STORE(m, -1): err %.160q, want the unhandled-expression panic", err)
	}
	if v := r.read("m"); v != nil {
		t.Fatalf("m = %#v stored, want nothing", v)
	}
}

func TestR35RemTokenTruncatesLine(t *testing.T) {
	sc, _, err := ParseSmartContract(r35_footgun_sc)
	if err != nil {
		t.Fatal(err)
	}
	if got := sc.Functions["Rem"].Lines[10]; !reflect.DeepEqual(got, []string{"DIM"}) {
		t.Fatalf("Rem line 10 parsed as %q, want [DIM] (REMAINDER drops the rest of the line)", got)
	}
	if got := sc.Functions["RemString"].Lines[10]; len(got) != 6 {
		t.Fatalf("RemString line 10 parsed as %q, want 6 tokens (a string token is not REM-prefixed)", got)
	}
	r := r27_new_sim(t, r35_footgun_sc)
	if err := r.call("Rem", nil); err == nil {
		t.Fatalf("Rem: the truncated DIM line ran without an error")
	}
	if v := r.read("REMARK"); v != nil {
		t.Fatalf("Rem: REMARK = %#v stored after the truncated line, want nothing", v)
	}
	r.must("RemString", nil)
	if v := r.read("REMARK"); v != "REM inside a string" {
		t.Fatalf("RemString: REMARK = %#v", v)
	}
}
