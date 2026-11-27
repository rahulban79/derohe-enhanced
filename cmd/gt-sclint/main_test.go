package main

import (
	"reflect"
	"testing"
)

// R35 GT-B151: the parser's view of the footgun lines, pinned (REM truncation, a comment-only numbered line).
func TestR35SclintParserView(t *testing.T) {
	src := "Function F() Uint64\n10 LET REMAINDER = 1\n20 // only a comment\n30 REM a remark\n40 RETURN 0\nEnd Function\n"
	r := parse("x.bas", src)
	if r.Error != "" {
		t.Fatalf("parse error %s", r.Error)
	}
	want := map[string][]string{"10": {"LET"}, "20": {}, "30": {}, "40": {"RETURN", "0"}}
	if got := r.Funcs["F"].Toks; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines %v, want %v", got, want)
	}
	if r := parse("bad.bas", "Function F() Uint64\n10 RETURN 0\n"); r.Error == "" {
		t.Fatalf("a missing End Function must report a parse error")
	}
}
