// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvmscreen

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// r36 (rft B10 / B306 / B292, CL-DVM-GAS): the hashwork and minmaxarg classes (r36_gas_screen.go).

// the R27 amplification shape: a loop grows a String by appending to it, a second loop hashes it
const r36Grown = `Function Initialize() Uint64
10 DIM s as String
20 DIM i as Uint64
30 LET s = "x"
40 LET s = s + s
50 IF STRLEN(s) < 1000000 THEN GOTO 40
60 LET i = i + 1
70 STORE("h", SHA256(s))
80 IF i < 400 THEN GOTO 60
90 RETURN 0
End Function`

var r36GasCases = []struct {
	name         string
	src          string
	work, minmax bool
	params       int
}{
	{"grown-hashed-in-loop", r36Grown, true, false, 0},
	{"grown-hashed-once", "Function Initialize() Uint64\n10 DIM s as String\n20 LET s = s + \"ab\"\n30 IF STRLEN(s) < 99 THEN GOTO 20\n40 STORE(\"h\", SHA256(s))\n50 RETURN 0\nEnd Function", false, false, 0},
	{"fixed-input-hashed-in-loop", "Function Initialize() Uint64\n10 DIM i as Uint64\n20 LET i = i + 1\n30 STORE(\"h\", SHA3256(SIGNER()))\n40 IF i < 400 THEN GOTO 20\n50 RETURN 0\nEnd Function", false, false, 0},
	{"counter-itoa-hashed-in-loop", "Function Initialize() Uint64\n10 DIM i as Uint64\n20 LET i = i + 1\n30 STORE(\"h\", KECCAK256(ITOA(i)))\n40 IF i < 400 THEN GOTO 20\n50 RETURN 0\nEnd Function", false, false, 0},
	{"grown-via-copy-hexdecode-in-loop", "Function Initialize() Uint64\n10 DIM s, t as String\n20 LET s = s + \"ab\"\n30 IF STRLEN(s) < 99 THEN GOTO 20\n40 LET t = s\n50 STORE(\"h\", HEXDECODE(t))\n60 GOTO 50\nEnd Function", true, false, 0},
	{"grown-via-return", "Function G() String\n10 DIM s as String\n20 LET s = s + \"ab\"\n30 IF STRLEN(s) < 99 THEN GOTO 20\n40 RETURN s\nEnd Function\nFunction Initialize() Uint64\n10 STORE(\"h\", SHA256(G()))\n20 GOTO 10\nEnd Function", true, false, 0},
	{"grown-via-param", "Function H(x String) Uint64\n10 STORE(\"h\", SHA256(x))\n20 GOTO 10\nEnd Function\nFunction Initialize() Uint64\n10 DIM s as String\n20 LET s = s + \"ab\"\n30 IF STRLEN(s) < 99 THEN GOTO 20\n40 RETURN H(s)\nEnd Function", true, false, 0},
	{"param-hashed-in-loop", "Function F(s String) Uint64\n10 STORE(\"h\", SHA256(s))\n20 GOTO 10\nEnd Function", false, false, 1},
	{"param-hashed-once", "Function F(s String) Uint64\n10 STORE(\"h\", SHA256(s))\n20 RETURN 0\nEnd Function", false, false, 0},
	{"substr-literal-length-bounds", "Function Initialize() Uint64\n10 DIM s as String\n20 LET s = s + s\n30 IF STRLEN(s) < 99 THEN GOTO 20\n40 STORE(\"h\", HEX(SUBSTR(s, 0, 16)))\n50 GOTO 40\nEnd Function", false, false, 0},
	{"substr-variable-length-grown", "Function Initialize() Uint64\n10 DIM s as String\n20 LET s = s + s\n30 IF STRLEN(s) < 99 THEN GOTO 20\n40 STORE(\"h\", SHA256(SUBSTR(s, 0, STRLEN(s))))\n50 GOTO 40\nEnd Function", true, false, 0},
	{"min-literal", "Function F() Uint64\n10 RETURN MIN(1, \"a\")\nEnd Function", false, true, 0},
	{"max-string-param", "Function F(a Uint64, s String) Uint64\n10 RETURN MAX(a, s)\nEnd Function", false, true, 0},
	{"min-string-builtin", "Function F() Uint64\n10 RETURN MIN(1, HEX(SIGNER()))\nEnd Function", false, true, 0},
	{"min-uint", "Function F(a Uint64) Uint64\n10 RETURN MIN(a, 2)\nEnd Function", false, false, 0},
	{"min-load-unknown-type", "Function F() Uint64\n10 RETURN MIN(1, LOAD(\"k\"))\nEnd Function", false, false, 0},
}

func r36Idx(name string) int {
	for i, c := range r36GasCases {
		if c.name == name {
			return i
		}
	}
	panic(name)
}

func TestR36DvmscreenGasClasses(t *testing.T) {
	for _, c := range r36GasCases {
		r := Analyze(c.src)
		if !r.ParseOK {
			t.Fatalf("%s: does not parse: %s", c.name, r.ParseErr)
		}
		if (len(r.HashWork) > 0) != c.work || (len(r.MinMax) > 0) != c.minmax || len(r.HashParams) != c.params {
			t.Errorf("%s: hashwork=%v minmax=%v params=%v, want hashwork=%v minmax=%v params=%d", c.name, r.HashWork, r.MinMax, r.HashParams, c.work, c.minmax, c.params)
		}
	}
	// the parameter-fed site is a hazard only above HASH_ARG_BOUND
	r := Analyze(r36GasCases[r36Idx("param-hashed-in-loop")].src)
	small := rpc.Arguments{{Name: "s", DataType: rpc.DataString, Value: strings.Repeat("a", HASH_ARG_BOUND)}}
	big := rpc.Arguments{{Name: "s", DataType: rpc.DataString, Value: strings.Repeat("a", HASH_ARG_BOUND+1)}}
	if h := r.WithArgs("F", small).Hazards(); len(h) != 0 {
		t.Errorf("an argument of HASH_ARG_BOUND bytes is not a hazard: %v", h)
	}
	if h := r.WithArgs("F", big).Hazards(); len(h) != 1 || h[0] != "hashwork" {
		t.Errorf("an argument above HASH_ARG_BOUND must be a hashwork hazard: %v", h)
	}
	if h := r.WithArgs("G", big).Hazards(); len(h) != 0 {
		t.Errorf("another entrypoint's argument is not this site's: %v", h)
	}
}

func TestR36DvmscreenGasMempool(t *testing.T) {
	defer Detach()
	param := r36GasCases[r36Idx("param-hashed-in-loop")].src
	scid := crypto.Hash{0x36, 1}
	Attach(func(id crypto.Hash) (string, bool) { return param, id == scid })
	bw, bm := m_refused_w.Get(), m_refused_m.Get()
	if err := Screen(r35Install(r36Grown)); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "hashwork") {
		t.Errorf("a grown-String hashing install must be refused as hashwork: %v", err)
	}
	if err := Screen(r35Install(r36GasCases[r36Idx("min-literal")].src)); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "minmaxarg") {
		t.Errorf("a MIN with a String second argument must be refused as minmaxarg: %v", err)
	}
	call := func(arg string) error {
		return Screen(r35Tx(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
			{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: "F"},
			{Name: "s", DataType: rpc.DataString, Value: arg}}))
	}
	if err := call("short"); err != nil {
		t.Errorf("a short argument must pass: %v", err)
	}
	if err := call(strings.Repeat("z", HASH_ARG_BOUND+1)); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "hashwork") {
		t.Errorf("an argument above the bound must be refused: %v", err)
	}
	if dw, dm := m_refused_w.Get()-bw, m_refused_m.Get()-bm; dw != 2 || dm != 1 {
		t.Errorf("counters hashwork +%d minmaxarg +%d, want +2 +1", dw, dm)
	}
}

// False-positive census: no contract of the repository (gametheory/contracts, the contracts this project runs on
// mainnet) is a hashwork or minmaxarg hazard.
func TestR36DvmscreenGasRepoCensus(t *testing.T) {
	n := 0
	err := filepath.WalkDir(filepath.Join("..", "..", "gametheory", "contracts"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".bas") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		r := Analyze(string(b))
		if !r.ParseOK {
			return nil
		}
		n++
		if len(r.HashWork) > 0 || len(r.MinMax) > 0 {
			t.Errorf("%s: flagged %v %v", filepath.Base(p), r.HashWork, r.MinMax)
		}
		return nil
	})
	if err != nil || n < 6 {
		t.Fatalf("repo contracts: %d parsed, err %v", n, err)
	}
	t.Logf("repo census: %d contracts, 0 hashwork / minmaxarg", n)
}
