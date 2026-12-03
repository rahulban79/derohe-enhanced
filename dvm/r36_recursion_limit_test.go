// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvm

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// R36 B384 (recursion-to-limit pin). The DVM has a recursion COUNTER but no recursion LIMIT: Shared_State.Monitor_recursion
// is incremented per internal call (dvm.go runSmartContract_internal) and decremented on RETURN, and RunSmartContract only
// requires it to be back at 0 at the end; the field comment's "64 calls are more than necessary" is not enforced anywhere.
// What stops a self-recursive function is the per-transaction line budget LIMIT_interpreted_lines (2000, dvm.go), which
// every interpreted line of every frame counts against (r34IncrementIP / incrementIP), and the eval budget LIMIT_evals.
//
// This pins the depth at which a minimal self-recursive function stops, on both interpreter paths (R34 and the legacy
// stepping), and that the stop is the line budget's panic, returned as an error (never a Go stack overflow and never a
// silent success). Defensive only: the contract is the plain recursion every DVM test suite has; nothing is changed.

const r36_recursion_sc = `Function R(n Uint64) Uint64
10 IF n == 0 THEN GOTO 30
20 RETURN R(n - 1)
30 RETURN 0
End Function
`

// each frame interprets lines 10 and 20 (2 lines), the last frame lines 10 and 30: depth d costs 2*(d+1) lines, so the
// deepest call under the 2000-line budget is d = 999 (2000 lines), and d = 1000 (2002 lines) trips the budget
const r36_max_recursion_depth = uint64(LIMIT_interpreted_lines/2 - 1)

func r36_recurse(t *testing.T, n uint64) error {
	t.Helper()
	sc, _, err := ParseSmartContract(r36_recursion_sc)
	if err != nil {
		t.Fatal(err)
	}
	state := &Shared_State{Chain_inputs: &Blockchain_Input{}}
	res, err := RunSmartContract(&sc, "R", state, map[string]interface{}{"n": fmt.Sprintf("%d", n)})
	if err == nil && (res.Type != Uint64 || res.ValueUint64 != 0) {
		t.Fatalf("R(%d) returned %+v, want Uint64 0", n, res)
	}
	return err
}

func TestR36RecursionStopsAtLineBudget(t *testing.T) {
	if LIMIT_interpreted_lines != 2000 {
		t.Fatalf("LIMIT_interpreted_lines is %d, the pin assumes 2000 (consensus constant changed?)", LIMIT_interpreted_lines)
	}
	for _, legacy := range []bool{false, true} {
		saved := r34Legacy
		r34Legacy = legacy
		func() {
			defer func() { r34Legacy = saved }()
			// the deepest recursion that completes
			if err := r36_recurse(t, r36_max_recursion_depth); err != nil {
				t.Fatalf("legacy=%v: R(%d) failed: %v", legacy, r36_max_recursion_depth, err)
			}
			// one deeper: stopped by the line budget, as an error
			err := r36_recurse(t, r36_max_recursion_depth+1)
			if err == nil {
				t.Fatalf("legacy=%v: R(%d) succeeded: the recursion is no longer bounded at %d", legacy, r36_max_recursion_depth+1, r36_max_recursion_depth)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("lines interpreted, reached limit %d", LIMIT_interpreted_lines)) {
				t.Fatalf("legacy=%v: R(%d) stopped by %q, want the line-budget panic", legacy, r36_max_recursion_depth+1, firstLine(err.Error()))
			}
			// far deeper still ends at the same budget (no Go stack growth past it)
			if err := r36_recurse(t, 1_000_000); err == nil || !strings.Contains(err.Error(), "reached limit") {
				t.Fatalf("legacy=%v: R(1e6) = %v, want the line-budget stop", legacy, err)
			}
		}()
	}
	t.Logf("B384: self-recursion stops at depth %d (frame %d) by LIMIT_interpreted_lines = %d; no recursion cap exists",
		r36_max_recursion_depth, r36_max_recursion_depth+1, LIMIT_interpreted_lines)
}

// the recursion counter is never compared with a cap in non-test dvm code (only incremented, decremented, and checked
// for 0 at the end); a cap added later would be a consensus change and must update this pin
func TestR36RecursionCounterHasNoCap(t *testing.T) {
	re := regexp.MustCompile(`Monitor_recursion\s*(>|>=)`)
	files, _ := os.ReadDir(".")
	for _, f := range files {
		n := f.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		src, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		if loc := re.FindIndex(src); loc != nil {
			t.Fatalf("%s compares Monitor_recursion with a bound (%q): a recursion cap now exists, update B384", n, src[loc[0]:loc[1]])
		}
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
