package dvm

// r34h independent pool-tooling audit, round 2, findings R34h-A2-F1 / F2 (D-21: test file only), as a regression.
//   F1: the cycle noted a Rollover height for its own Rollover(e) whenever P<e> read 0 afterwards, although a foreign
//   Rollover(e) in an earlier block may have moved the pot and ours reverted. F2: a Rollover by anyone else first seen
//   after (e + 7) L + grace left the make-whole pending for ever. The fix (R34h): the Rollover height is the height of
//   the block that FIRST stored Fo<e> (gt_pool_cycle.chain_rollover_height, a binary search over GetSC at a
//   topoheight), and a 'rolled' note is written only when our own block moved the pot (rollover_moved_by).
//   This test runs the real gt_pool_v4.bas and proves the contract facts the fix rests on: Fo<e> is absent before the
//   first successful Rollover(e) and is stored by it; that call's height fixes the spread start (e + 6 before the
//   switch); a later Rollover(e) (ours, after the switch) reverts and changes neither Fo<e> nor any pot. The tooling
//   (python3 -I: playbooks/gt_pool_cycle.py rollover_height_of with the chain height, harness/gametheory/pool_v4.py
//   rollover_target) then targets exactly the pots the real Rollover fed.

import (
	"encoding/json"
	"fmt"
	"testing"
)

const r34hA2Driver = `
import json, sys
sys.path.insert(0, sys.argv[1] + '/harness/gametheory')
sys.path.insert(0, sys.argv[1] + '/harness/kit')
sys.path.insert(0, sys.argv[1] + '/playbooks')
import importlib.util
import pool_v4 as P
inp = json.load(open(sys.argv[2]))
sp = importlib.util.spec_from_file_location('gpc', sys.argv[1] + '/playbooks/gt_pool_cycle.py')
G = importlib.util.module_from_spec(sp)
sp.loader.exec_module(G)
sv, e = inp['sv'], inp['e']
rh = G.rollover_height_of(None, sv, e, inp['h'], inp['chain_h'])
rh_unread = G.rollover_height_of(None, sv, e, inp['h'], None)
print(json.dumps({'rh': rh, 'target': P.rollover_target(e, rh, sv['epochlen'], sv['grace']),
                  'unread': rh_unread}))
`

func TestR34hAuditPoolR2RolloverHeightFromChain(t *testing.T) {
	S := uint64(100000)
	r := p4Start(t, 22, S, "o1", "x1", "y1")
	r.register("o1", plFee)
	if !r.lock4("o1", S, 128000) {
		t.Fatalf("lock refused")
	}
	r.register("x1", plFee)
	r.register("y1", plFee)
	e := r.H/plLen + 2
	r.fund("sponsor", e, 1000000)
	o, x, y := r.w.poolTag("o1"), r.w.poolTag("x1"), r.w.poolTag("y1")
	rep := func(t string, n int) []string {
		out := []string{}
		for i := 0; i < n; i++ {
			out = append(out, t)
		}
		return out
	}
	r.proveOne(e*plLen+10, append(rep(o, 5), rep(x, 4)...))
	r.proveOne(e*plLen+50, append(rep(x, 3), rep(y, 6)...))
	r.proveOne(e*plLen+90, rep(y, 2))
	r.at((e+1)*plLen + plGrace)
	for _, n := range []string{"x1", "y1", "o1"} {
		r.claim4(n, e)
	}
	fo := fmt.Sprintf("Fo%d", e)
	foreignH := (e+7)*plLen + plGrace - 5
	r.at(foreignH - 1)
	if _, ok := r.w.vOptU(r.sc, fo); ok {
		t.Fatalf("%s stored before any Rollover(e)", fo)
	}
	left := r.w.readU(r.sc, fmt.Sprintf("P%d", e))
	pots := func() []uint64 {
		out := []uint64{}
		for i := uint64(0); i < 10; i++ {
			v, _ := r.w.vOptU(r.sc, fmt.Sprintf("P%d", e+6+i))
			out = append(out, v)
		}
		return out
	}
	p0 := pots()
	r.at(foreignH)
	r.rollover("prover", e) // the foreign Rollover just before the switch: spreads into e + 6 .. e + 13
	foV, ok := r.w.vOptU(r.sc, fo)
	if !ok || foV != left || left == 0 {
		t.Fatalf("the first Rollover(e) did not store %s = left %d (got %d, %v)", fo, left, foV, ok)
	}
	p1 := pots()
	if p1[0]-p0[0] != left/8+left%8 || p1[8] != p0[8] {
		t.Fatalf("the foreign Rollover did not spread from e + 6: before %v after %v", p0, p1)
	}
	ourH := (e+7)*plLen + plGrace + 3
	r.at(ourH)
	r.rollover("o1", e) // ours, after the switch: the model expects a revert (P<e> 0, Rollover line 62)
	if v, _ := r.w.vOptU(r.sc, fo); v != foV {
		t.Fatalf("our reverted Rollover changed %s: %d -> %d", fo, foV, v)
	}
	p2 := pots()
	for i := range p1 {
		if p1[i] != p2[i] {
			t.Fatalf("our reverted Rollover changed pot e+%d: %d -> %d", 6+i, p1[i], p2[i])
		}
	}
	// the tooling, given the chain height (the block that first stored Fo<e>), targets the pots the real call fed
	sv := map[string]interface{}{"epochlen": plLen, "grace": plGrace, fo: foV, fmt.Sprintf("P%d", e): 0}
	res := r34fPy(t, r34hA2Driver, map[string]interface{}{"sv": sv, "e": e, "h": ourH + 20, "chain_h": foreignH})
	var got struct {
		Rh     *uint64 `json:"rh"`
		Target uint64  `json:"target"`
		Unread *uint64 `json:"unread"`
	}
	if json.Unmarshal([]byte(res), &got) != nil {
		t.Fatalf("driver output: %s", res)
	}
	t.Logf("tooling: %s", res)
	if got.Rh == nil || *got.Rh != foreignH || got.Target != e+6 {
		t.Fatalf("R34h-A2-F1/F2 NOT FIXED: the tooling targets %d (rh %v), the real Rollover fed e + 6 = %d", got.Target, got.Rh, e+6)
	}
	if got.Unread != nil {
		t.Fatalf("an unread chain past the switch yields a guessed Rollover height %d", *got.Unread)
	}
}
