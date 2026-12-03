// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvm

import (
	"fmt"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// R36 B384 (cache hit/miss, test-only fallback). Observe-only counters in dvm/r34_perf.go would need a new consensus-
// guard class (the file is pinned, dvm-r34-perf-helpers), so the r34 parse caches are measured from a test instead, with
// exact counts and no change to dvm/:
//
//   parseSCCached  (ReadSC, every SC_CALL): lookups = the ReadSC calls the workload makes (sc.go ReadSC is its only
//                  caller, once per call); misses = entries the cache gained (no wholesale drop: checked below); hits =
//                  lookups - misses.
//   parseExprCached (the LET/IF/RETURN/call parse sites): each lookup is followed by r34Remember of its result into the
//                  line's slot of the shared side table, and a filled slot is never looked up again, so lookups = the
//                  filled expr slots of every cached contract; misses = entries the expression cache gained; hits =
//                  lookups - misses (two contracts sharing a line text).
//
// Workload: three contracts that share the r34 micro functions (the third differs by one extra function, so distinct
// source = distinct cache entry), each called 20 times per entrypoint through the simulator.

func r36_variant(i int) string {
	return r34MicroCode + fmt.Sprintf("\nFunction V%d() Uint64\n10 RETURN %d\nEnd Function\n", i, i)
}

func TestR36ParseCacheHitMiss(t *testing.T) {
	if r34Legacy {
		t.Skip("legacy paths do not use the caches")
	}
	r34ResetCaches()
	defer r34ResetCaches()
	w := gtNew(t, "owner")
	w.at(100)
	hexs := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	calls := []struct {
		entry string
		args  []rpc.Argument
	}{{"Arith", []rpc.Argument{gtU("n", 5)}}, {"Strs", []rpc.Argument{gtU("n", 3), gtS("s", hexs)}}, {"Store", []rpc.Argument{gtU("n", 3)}}}

	const variants, rounds = 3, 20
	var scids []crypto.Hash
	for i := 0; i < variants; i++ {
		scid, _, _, err := w.s.SCInstall(r36_variant(i), map[crypto.Hash]uint64{}, rpc.Arguments{}, w.addr["owner"], 0)
		if err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
		scids = append(scids, scid)
	}
	r34SC.Lock()
	sc0 := len(r34SC.m)
	r34SC.Unlock()
	r34Expr.Lock()
	ex0 := len(r34Expr.m)
	r34Expr.Unlock()

	sc_lookups := 0
	for r := 0; r < rounds; r++ {
		for i := range scids {
			for _, c := range calls {
				if err := w.call(scids[i], c.entry, "owner", 0, nil, c.args...); err != nil {
					t.Fatalf("call %s: %v", c.entry, err)
				}
				sc_lookups++ // RunSC -> ReadSC -> parseSCCached, once
			}
		}
	}

	r34SC.Lock()
	sc_misses, sc_bytes := len(r34SC.m)-sc0, r34SC.bytes
	var cached []SmartContract
	for _, sc := range r34SC.m {
		cached = append(cached, sc)
	}
	r34SC.Unlock()
	r34Expr.Lock()
	ex_misses, ex_bytes := len(r34Expr.m)-ex0, r34Expr.bytes
	r34Expr.Unlock()
	if len(cached) >= r34SCCacheMax || sc_bytes > r34SCCacheBytes || ex0+ex_misses >= r34ExprCacheMax || ex_bytes > r34ExprCacheBytes {
		t.Fatal("a cache was dropped wholesale during the workload: the counts would be wrong")
	}
	ex_lookups := 0
	for _, sc := range cached {
		for _, f := range sc.Functions {
			if f.r34 == nil {
				continue
			}
			for k := range f.r34.slots {
				if l, _ := f.r34.slots[k].Load().(*r34Line); l != nil && l.expr != nil {
					ex_lookups++
				}
			}
		}
	}
	if sc_misses != variants {
		t.Fatalf("SC cache: %d misses, want %d (one per distinct source)", sc_misses, variants)
	}
	sc_hits, ex_hits := sc_lookups-sc_misses, ex_lookups-ex_misses
	if ex_misses <= 0 || ex_hits <= 0 || ex_hits >= ex_lookups {
		t.Fatalf("expression cache: lookups %d misses %d: want both hits and misses", ex_lookups, ex_misses)
	}
	t.Logf("B384 parseSCCached: lookups %d hits %d misses %d (hit %.1f %%); parseExprCached: lookups %d hits %d misses %d (hit %.1f %%)",
		sc_lookups, sc_hits, sc_misses, 100*float64(sc_hits)/float64(sc_lookups),
		ex_lookups, ex_hits, ex_misses, 100*float64(ex_hits)/float64(ex_lookups))
}
