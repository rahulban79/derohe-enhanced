package dvm

// R34i closure round 3 fix 1 (contracts/pool), independent audit R34i-A1-F1 (D-21: test file only; gt_pool_v4.bas
// unchanged): gt_pool_close.open_duties (its exit-3 predicate) now also lists pool_v4.boost_unproven, every epoch
// whose proof window is open (at depth 8) holding an UNPROVEN block of ours that a later proof would still credit with
// a boost. After Unlock (line 95 snap()) credit() reads ps_/pul_/psince_ for h <= since_, so a block mined before ul_
// keeps its boost when anyone proves it after the close run. This test runs the auditor's chain on the real contract
// and checks the tooling against the contract's own storage (p4Vars = DERO.GetSC stringkeys):
//   - at the close end boost_unproven (scan: only the anchored block carries our tag) lists epoch E, due (E+1)L+g+8
//   - credit_weight_now predicts the weight the late proof then stores, for our tag and the outsider's
//   - after the proof boost_unproven is empty and rollover_pending lists E (never in neither); at (E+1)L+g+8
//     makewhole_due lists the make-whole the proof created
// KAT harness/kat/test_gt_pool_r34i_a1.py E1..E4 (+12 planted defects) covers the same predicate on these shapes.

import (
	"encoding/json"
	"testing"
)

const r34iA1Driver = `
import json, sys
sys.path.insert(0, sys.argv[1] + '/harness/gametheory')
import pool_v4 as P
inp = json.load(open(sys.argv[2]))
sv, h, o, x, hb, scan = inp['sv'], inp['h'], inp['o'], inp['x'], inp['hb'], {inp['o']: [inp['hb']]}
print(json.dumps({'makewhole_due': P.makewhole_due(sv, [o], h), 'rollover_pending': P.rollover_pending(sv, [o], h, 8),
                  'boost_unproven': P.boost_unproven(sv, [o], h, 8, scan),
                  'boost_unproven_unscanned': P.boost_unproven(sv, [o], h, 8),
                  'cw_o': P.credit_weight_now(sv, o, hb), 'cw_x': P.credit_weight_now(sv, x, hb)}))
`

type r34iA1Out struct {
	Due     []map[string]interface{} `json:"makewhole_due"`
	Pending []map[string]interface{} `json:"rollover_pending"`
	BU      []map[string]interface{} `json:"boost_unproven"`
	BUAll   []map[string]interface{} `json:"boost_unproven_unscanned"`
	CwO     uint64                   `json:"cw_o"`
	CwX     uint64                   `json:"cw_x"`
}

func r34iEpochs(xs []map[string]interface{}) []uint64 {
	out := []uint64{}
	for _, x := range xs {
		out = append(out, uint64(x["epoch"].(float64)))
	}
	return out
}

func TestR34iPoolA1CloseListsUnprovenBoost(t *testing.T) {
	S := uint64(100000)
	r := p4Start(t, 7, S, "o1", "x1")
	r.register("o1", plFee)
	base := (r.H/plLen + 1) * plLen
	r.at(base + 5)
	if !r.lock4("o1", S, 2000) {
		t.Fatalf("lock refused")
	}
	ul := r.ul[r.w.poolTag("o1")]
	E := (ul - 1) / plLen
	r.fund("sponsor", E, 100000)
	r.at(base + 1000)
	r.register("x1", plFee) // an outsider joins after the operator Lock
	o, x := r.w.poolTag("o1"), r.w.poolTag("x1")
	hb := E*plLen + 2 // a block of epoch E mined before ul_: 7 miniblocks of ours, 2 of the outsider
	if hb >= ul {
		t.Fatalf("layout: hb %d >= ul %d", hb, ul)
	}
	r.at(hb)
	r.block(hb, []string{o, o, o, o, o, o, o, x, x})
	r.anchor("prover")
	hU := ul + 25
	r.at(hU)
	if !r.unlock4("o1") {
		t.Fatalf("unlock refused")
	}
	run := func(h uint64) r34iA1Out {
		var out r34iA1Out
		res := r34fPy(t, r34iA1Driver, map[string]interface{}{"sv": p4Vars(t, r.w, r.sc), "h": h, "o": o, "x": x, "hb": hb})
		if json.Unmarshal([]byte(res), &out) != nil {
			t.Fatalf("driver: %s", res)
		}
		return out
	}
	due := (E+1)*plLen + plGrace + 8
	atClose := run(hU)
	t.Logf("close end h %d (ul %d, epoch %d): makewhole_due %v rollover_pending %v boost_unproven %v (unscanned epochs %v)",
		hU, ul, E, atClose.Due, atClose.Pending, atClose.BU, r34iEpochs(atClose.BUAll))
	if len(atClose.BU) != 1 || uint64(atClose.BU[0]["epoch"].(float64)) != E || uint64(atClose.BU[0]["due_height"].(float64)) != due ||
		uint64(atClose.BU[0]["first"].(float64)) != hb || uint64(atClose.BU[0]["last"].(float64)) != hb {
		t.Fatalf("R34i-A1-F1: the close end does not list the unproven boosted block %d of epoch %d (due %d): %v", hb, E, due, atClose.BU)
	}
	if e := r34iEpochs(atClose.BUAll); len(e) == 0 || e[len(e)-1] != E {
		t.Fatalf("unscanned boost_unproven misses epoch %d: %v", E, e)
	}
	// an outsider proves the anchored block after the close (ProveBlock has no signer rule; its proof window is open)
	r.at(hU + 10)
	r.prove4("prover", hb, false, false, false)
	Wo, wo := r.w.readU(r.sc, "W"+plKey(E, o)), r.w.readU(r.sc, "w"+plKey(E, o))
	Wx, wx := r.w.readU(r.sc, "W"+plKey(E, x)), r.w.readU(r.sc, "w"+plKey(E, x))
	t.Logf("after the late proof: W_o %d w_o %d, W_x %d w_x %d; predicted per miniblock o %d x %d", Wo, wo, Wx, wx, atClose.CwO, atClose.CwX)
	if wo != 7 || wx != 2 || Wo != wo*atClose.CwO || Wx != wx*atClose.CwX || atClose.CwO <= 100 {
		t.Fatalf("credit_weight_now disagrees with the contract: W_o %d/%d vs %d, W_x %d/%d vs %d", Wo, wo, atClose.CwO, Wx, wx, atClose.CwX)
	}
	afterProof := run(hU + 10)
	t.Logf("after the proof: boost_unproven %v rollover_pending epochs %v", afterProof.BU, r34iEpochs(afterProof.Pending))
	if len(afterProof.BU) != 0 {
		t.Fatalf("a proven height is still listed as unproven: %v", afterProof.BU)
	}
	if e := r34iEpochs(afterProof.Pending); len(e) != 1 || e[0] != E {
		t.Fatalf("after the proof epoch %d is in neither list: pending %v", E, e)
	}
	r.at(due)
	final := run(due)
	t.Logf("at %d: makewhole_due %v boost_unproven %v", due, final.Due, final.BU)
	if len(final.Due) != 1 || uint64(final.Due[0]["epoch"].(float64)) != E || final.Due[0]["amount"].(float64) <= 0 || len(final.BU) != 0 {
		t.Fatalf("the make-whole the late proof created is not listed at %d: %v", due, final.Due)
	}
	t.Logf("R34i-A1-F1 FIXED: listed at the close end (boost_unproven epoch %d due %d), then rollover_pending, then makewhole_due %v",
		E, due, final.Due[0]["amount"])
}
