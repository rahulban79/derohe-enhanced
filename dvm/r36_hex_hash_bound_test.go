// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvm

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// Round 36 (rft B10, R35-P7 / DVM35-10 correction; consensus pricing, report-only, test-only): the R27 census bound
// (203 SHA256 calls on a 1,048,575-byte in-contract string, 212,860,725 bytes per invocation) assumed the string ADD
// cap (dvm.go: len >= 1 MiB refused) bounds every in-contract string. HEX doubles a string with no size check
// (dvm_functions.go dvm_hex), so it does not. Re-derived here by gas accounting only, on small sizes (the largest
// string this test builds is 2 MiB): HEX and SHA256 cost the same gas whatever the length, so the hashing work one
// invocation can buy is set by memory, not by gas. dvm/ non-test code is unchanged (D-21).

const r36_hexhash_sc = `
Function Run(k Uint64, n Uint64) Uint64
10 DIM i, j as Uint64
11 DIM s as String
12 LET s = "a"
13 IF j >= k THEN GOTO 20
14 LET s = HEX(s)
15 LET j = j + 1
16 GOTO 13
20 IF i >= n THEN GOTO 60
30 SHA256(s)
40 LET i = i + 1
50 GOTO 20
60 IF STRLEN(s) != %d THEN GOTO 99
70 RETURN 0
99 RETURN 1
End Function
`

func r36_hexhash(t *testing.T, k, n int) (gas int64, ok bool) {
	t.Helper()
	sc, _, err := ParseSmartContract(fmt.Sprintf(r36_hexhash_sc, 1<<uint(k)))
	if err != nil {
		t.Fatal(err)
	}
	state := &Shared_State{Chain_inputs: &Blockchain_Input{SCID: crypto.ZEROHASH, BLID: crypto.ZEROHASH, TXID: crypto.ZEROHASH},
		RamStore: map[Variable]Variable{}, GasComputeLimit: r27_census_limit, GasComputeCheck: true}
	res, err := RunSmartContract(&sc, "Run", state, map[string]interface{}{"k": fmt.Sprint(k), "n": fmt.Sprint(n)})
	return state.GasComputeUsed, err == nil && res.Type == Uint64 && res.ValueUint64 == 0
}

func TestR36HexDoublingHashBound(t *testing.T) {
	// HEX passes the string ADD cap: 21 applications from one byte give 2,097,152 bytes (ADD refuses 1,048,576)
	if _, ok := r36_hexhash(t, 21, 0); !ok {
		t.Fatal("premise changed: HEX no longer builds a string past the 1 MiB ADD cap (DVM35-01 closed upstream?)")
	}
	// gas is affine in k (HEX applications) and n (SHA256 calls) and independent of the length (k = 4 and k = 14
	// differ by 2^10 in length): G(k, n) = base + k*hexStep + n*hashStep
	base, _ := r36_hexhash(t, 0, 0)
	g4, _ := r36_hexhash(t, 4, 0)
	g14, _ := r36_hexhash(t, 14, 0)
	hexStep := (g14 - g4) / 10
	if g4-base != 4*hexStep || hexStep != 31600 {
		t.Fatalf("HEX loop step %d gas (base %d, k=4 %d, k=14 %d), pinned 31,600 and length-independent", hexStep, base, g4, g14)
	}
	h4, _ := r36_hexhash(t, 4, 10)
	h14, _ := r36_hexhash(t, 14, 10)
	hashStep := (h4 - g4) / 10
	if h14-g14 != h4-g4 || hashStep != 46600 {
		t.Fatalf("SHA256 loop step %d gas on 16 B, %d on 16 KiB, pinned 46,600 and length-independent", hashStep, (h14-g14)/10)
	}
	// the bound: k HEX applications then n hashes fit when base + k*hexStep + n*hashStep <= limit; the work is
	// n * 2^k bytes. Gas never caps k before memory does: each doubling costs hexStep, so a 2^k-byte string costs
	// k*hexStep, and the remaining budget still buys n_max(k) hashes of it.
	limit := r27_census_limit
	nmax := func(k int64) int64 { return (limit - base - k*hexStep) / hashStep }
	r27 := new(big.Int).SetInt64(212860725)
	for k, pin := range map[int64]int64{20: 199, 24: 197, 30: 193} {
		n := nmax(k)
		work := new(big.Int).Lsh(big.NewInt(n), uint(k))
		ratio := new(big.Int).Quo(work, r27)
		t.Logf("k=%d HEX (string %d bytes, %d gas): %d SHA256 calls fit, %s bytes hashed per invocation = %sx the R27 figure",
			k, int64(1)<<uint(k), k*hexStep, n, work, ratio)
		if n != pin {
			t.Errorf("k=%d leaves %d hashes, pinned %d: a 2^k-byte string costs only k HEX steps, so gas does not bound the class", k, n, pin)
		}
	}
	// at the boundary on a small string (k = 4), checked by execution: n_max(4) completes, n_max(4)+1 runs out of gas
	if n := nmax(4); true {
		if _, ok := r36_hexhash(t, 4, int(n)); !ok {
			t.Errorf("k=4 n=%d (the derived maximum) did not complete", n)
		}
		if _, ok := r36_hexhash(t, 4, int(n)+1); ok {
			t.Errorf("k=4 n=%d (one above the derived maximum) completed", n+1)
		}
	}
}
