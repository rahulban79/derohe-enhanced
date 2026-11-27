// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvmscreen

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

// R35 B347 / B348 / GT-B149: the classes of the DVM resource-bound screen, on the DVM's own parse.

const r35Clean = `Function Initialize() Uint64
10 STORE("owner", SIGNER())
20 STORE("h", HEX(SIGNER()))
30 RETURN 0
End Function
Function Check(s String) Uint64
10 IF HEXDECODE(LOAD("h")) == s THEN GOTO 30
20 RETURN 1
30 RETURN 0
End Function`

var r35Cases = []struct {
	name      string
	src       string
	s1, hex   bool
	empty     int
	truncated int
}{
	{"clean", r35Clean, false, false, 0, 0},
	{"s1-goto-empty", "Function Initialize() Uint64\n10 GOTO 20\n20\n30 RETURN 0\nEnd Function", true, false, 1, 0},
	{"s1-if-else-empty", "Function Initialize() Uint64\n10 IF 1 == 1 THEN GOTO 30 ELSE GOTO 20\n20 // only a note\n30 RETURN 0\nEnd Function", true, false, 1, 1},
	{"s1-rem-truncated", "Function Initialize() Uint64\n10 GOTO 20\n20 REMAINING = 1\n30 RETURN 0\nEnd Function", true, false, 1, 1},
	{"empty-fallthrough-only", "Function Initialize() Uint64\n10 DIM x as Uint64\n20\n30 RETURN 0\nEnd Function", false, false, 1, 0},
	{"hex-nested-2-once", "Function F(s String) String\n10 RETURN HEX(HEX(s))\nEnd Function", false, false, 0, 0},
	{"hex-nested-4", "Function F(s String) String\n10 RETURN HEX(HEX(HEX(HEX(s))))\nEnd Function", false, true, 0, 0},
	{"hex-self-once", "Function F(m String) String\n3 LET m = HEX(m)\n5 RETURN m\nEnd Function", false, false, 0, 0},
	{"hex-straight-4-lines", "Function F(s String) String\n10 LET s = HEX(s)\n20 LET s = HEX(s)\n30 LET s = HEX(s)\n40 LET s = HEX(s)\n50 RETURN s\nEnd Function", false, true, 0, 0},
	{"hex-loop", "Function F(s String) String\n10 LET s = HEX(s)\n20 IF STRLEN(s) < 99 THEN GOTO 10\n30 RETURN s\nEnd Function", false, true, 0, 0},
	{"hex-loop-via-var", "Function F(s String) String\n5 DIM a as String\n10 LET a = HEX(s)\n15 LET s = a + \"x\"\n20 IF STRLEN(s) < 99 THEN GOTO 10\n30 RETURN s\nEnd Function", false, true, 0, 0},
	{"hex-loop-via-return", "Function G(s String) String\n10 RETURN HEX(s)\nEnd Function\nFunction F(s String) String\n10 LET s = HEX(G(s))\n20 IF STRLEN(s) < 99 THEN GOTO 10\n30 RETURN s\nEnd Function", false, true, 0, 0},
	{"hex-recursion", "Function F(s String) String\n10 IF STRLEN(s) > 99 THEN GOTO 30\n20 RETURN F(HEX(s))\n30 RETURN s\nEnd Function", false, true, 0, 0},
	{"hex-loop-via-mapstore", "Function A(s String) String\n10 MAPSTORE(\"k\", HEX(s))\n20 LET s = MAPGET(\"k\")\n30 IF STRLEN(s) < 99 THEN GOTO 10\n40 RETURN s\nEnd Function", false, true, 0, 0},
	{"hex-loop-fresh-input", "Function F(s String) String\n5 DIM a as String\n10 LET a = HEX(SIGNER())\n20 IF STRLEN(a) < 99 THEN GOTO 10\n30 RETURN a\nEnd Function", false, false, 0, 0},
	{"hex-hash-breaks-chain", "Function F(s String) String\n10 LET s = HEX(SHA256(HEX(s)))\n20 IF STRLEN(s) < 99 THEN GOTO 10\n30 RETURN s\nEnd Function", false, false, 0, 0},
	{"store-pays-per-byte", "Function A(s String) Uint64\n10 STORE(\"k\", HEX(s))\n20 LET s = LOAD(\"k\")\n30 IF STRLEN(s) < 99 THEN GOTO 10\n40 RETURN 0\nEnd Function", false, false, 0, 0},
	// r35 verifier: a comma inside a nested call is not an argument separator of the outer call (the MAPSTORE still has
	// two arguments, so the loop through the map is seen)
	{"hex-loop-via-mapstore-nested-commas", "Function A(s String) String\n10 MAPSTORE(\"k\", HEX(SUBSTR(s, 0, 999)))\n20 LET s = MAPGET(\"k\")\n30 IF STRLEN(s) < 99 THEN GOTO 10\n40 RETURN s\nEnd Function", false, true, 0, 0},
	{"mapstore-other-key", "Function A(s String) String\n10 MAPSTORE(\"k\", HEX(s))\n20 LET s = MAPGET(\"j\")\n30 IF STRLEN(s) < 99 THEN GOTO 10\n40 RETURN s\nEnd Function", false, false, 0, 0},
}

func TestR35DvmscreenClasses(t *testing.T) {
	for _, c := range r35Cases {
		r := Analyze(c.src)
		if !r.ParseOK {
			t.Fatalf("%s: does not parse: %s", c.name, r.ParseErr)
		}
		if (len(r.S1) > 0) != c.s1 || (len(r.HexChains) > 0) != c.hex {
			t.Errorf("%s: s1=%v hex=%v, want s1=%v hex=%v (%+v)", c.name, r.S1, r.HexChains, c.s1, c.hex, r)
		}
		if r.EmptyLines != c.empty || r.EmptyByTruncation != c.truncated {
			t.Errorf("%s: empty %d truncated %d, want %d %d", c.name, r.EmptyLines, r.EmptyByTruncation, c.empty, c.truncated)
		}
	}
	if r := Analyze("Function X(\n"); r.ParseOK || r.ParseErr == "" {
		t.Errorf("a source that does not parse must be reported as such: %+v", r)
	}
}

func r35Tx(args rpc.Arguments) *transaction.Transaction {
	tx := &transaction.Transaction{}
	tx.TransactionType, tx.SCDATA = transaction.SC_TX, args
	return tx
}

func r35Install(code string) *transaction.Transaction {
	return r35Tx(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: code}})
}

func r35Call(scid crypto.Hash) *transaction.Transaction {
	return r35Tx(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: "F"}})
}

func TestR35DvmscreenMempoolPolicy(t *testing.T) {
	defer Detach()
	src := map[string]string{}
	for _, c := range r35Cases {
		src[c.name] = c.src
	}
	s1, hx := src["s1-goto-empty"], src["hex-loop"]
	Detach()
	if err := Screen(r35Install(s1)); err != nil {
		t.Fatalf("detached screen must admit everything: %v", err)
	}
	hazard, clean := crypto.Hash{1}, crypto.Hash{2}
	Attach(func(id crypto.Hash) (string, bool) {
		switch id {
		case hazard:
			return hx, true
		case clean:
			return r35Clean, true
		}
		return "", false
	})
	b1, bh, bs := m_refused_1.Get(), m_refused_h.Get(), m_screened.Get()
	if err := Screen(r35Install(s1)); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "dvms1") {
		t.Errorf("S1 install not refused: %v", err)
	}
	if err := Screen(r35Install(hx)); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "hexchain") {
		t.Errorf("HEX-chain install not refused: %v", err)
	}
	if err := Screen(r35Install(r35Clean)); err != nil {
		t.Errorf("clean install refused: %v", err)
	}
	if err := Screen(r35Call(hazard)); !errors.Is(err, ErrHazard) {
		t.Errorf("call of a hazard contract not refused: %v", err)
	}
	if err := Screen(r35Call(clean)); err != nil {
		t.Errorf("call of a clean contract refused: %v", err)
	}
	if err := Screen(r35Call(crypto.Hash{3})); err != nil {
		t.Errorf("call of an unknown contract must be left to consensus: %v", err)
	}
	normal := &transaction.Transaction{}
	normal.TransactionType = transaction.NORMAL
	if err := Screen(normal); err != nil {
		t.Errorf("a normal tx must pass: %v", err)
	}
	if err := Screen(r35Install("Function X(\n")); err != nil {
		t.Errorf("a source that does not parse is consensus's to refuse: %v", err)
	}
	if d1, dh, ds := m_refused_1.Get()-b1, m_refused_h.Get()-bh, m_screened.Get()-bs; d1 != 1 || dh != 2 || ds != 6 {
		t.Errorf("counters: dvms1 +%d hexchain +%d screened +%d, want +1 +2 +6", d1, dh, ds)
	}
	if strings.Contains(ErrHazard.Error(), "could not be verified") {
		t.Errorf("the refusal text must not match p2p's proof-failure scoring")
	}
}

// R35 verifier (B347): Screen runs in txcanon.Admit before any proof is verified, so its cost on one tx body must be
// bounded by the body's size, not by its shape. Measured before the fix (2026-11-25, this host): 32,000 nested calls
// on one line (256 KB) took 77 s to analyze and a 20,000-line GOTO cycle 3.7 s; after it, 60 ms and 58 ms. The bound
// below is far above the linear cost and far below the quadratic one (also under -race).
func TestR35DvmscreenCostBound(t *testing.T) {
	const bound = 10 * time.Second
	nested := "Function F(s String) String\n10 RETURN " + strings.Repeat("STRLEN(", 32000) + "s" + strings.Repeat(")", 32000) + "\nEnd Function"
	var b strings.Builder
	b.WriteString("Function F(s String) String\n")
	for i := 1; i <= 60000; i++ {
		b.WriteString(strconv.Itoa(i) + " LET s = s\n")
	}
	b.WriteString("60001 GOTO 1\nEnd Function")
	for name, code := range map[string]string{"nested-32000": nested, "cycle-60000-lines": b.String()} {
		t0 := time.Now()
		r := Analyze(code)
		if el := time.Since(t0); !r.ParseOK || el > bound {
			t.Errorf("%s (%d bytes): parse_ok %v, analyzed in %v, want under %v", name, len(code), r.ParseOK, el, bound)
		}
	}
	// the call graph: a two-function recursion through HEX is still a repeated (flagged) site
	if r := Analyze("Function A(s String) String\n10 RETURN B(HEX(s))\nEnd Function\nFunction B(s String) String\n10 RETURN A(s)\nEnd Function"); len(r.HexChains) == 0 {
		t.Errorf("mutual recursion through HEX not flagged: %+v", r)
	}
}

// R35 verifier (B347): an SC_CALL is refused only when its entrypoint, or a user function it calls, holds a hazard
// site: the one mainnet S1 contract has its S1 jumps in 2 of 16 functions, and calls of the other 14 never reach them.
func TestR35DvmscreenCallEntrypoint(t *testing.T) {
	defer Detach()
	code := "Function Bad() Uint64\n10 GOTO 20\n20\n30 RETURN 0\nEnd Function\n" +
		"Function Good() Uint64\n10 RETURN 0\nEnd Function\n" +
		"Function ViaBad() Uint64\n10 RETURN Bad()\nEnd Function"
	scid := crypto.Hash{0x35, 9}
	Attach(func(id crypto.Hash) (string, bool) { return code, id == scid })
	call := func(entry string) error {
		return Screen(r35Tx(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
			{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: entry}}))
	}
	if err := call("Good"); err != nil {
		t.Errorf("a call of an entrypoint that reaches no hazard must pass: %v", err)
	}
	if err := call("Bad"); !errors.Is(err, ErrHazard) {
		t.Errorf("a call of the hazardous entrypoint must be refused: %v", err)
	}
	if err := call("ViaBad"); !errors.Is(err, ErrHazard) {
		t.Errorf("a call of an entrypoint that calls the hazardous function must be refused: %v", err)
	}
	if err := Screen(r35Install(code)); !errors.Is(err, ErrHazard) {
		t.Errorf("an install of the contract must still be refused: %v", err)
	}
}
