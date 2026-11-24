package dvm

// r34g independent pool-tooling audit, round 3, finding R34g-A3-F1 (D-21: test file only), now a regression.
//   pool_v4.neutrality() (the direct make-whole) covers only the outsiders' DIRECT claims of the boosted epoch e. When
//   the 30 % cap binds differently in the boosted and the unboosted world, the operator boost also changes the leftover
//   of e that Rollover spreads into e + 6 .. e + 13: the boosted run rolls LESS and the outsiders' claims in the later
//   pot e + 6 were below the unboosted run's. The fix (R34h): pool_v4.epoch_rollover_neutrality computes L_act / L_cf
//   from the same storage figures and the playbook restores need_net = max(D, M (L_cf // M - L_act // M)) to the pots
//   Rollover fed with Fund(rollover_target) of fund_gross(need_net) (net of the 20 % burn). This test runs the real
//   gt_pool_v4.bas three times (boosted without the rollover make-whole = the pre-fix tooling, boosted with it,
//   unboosted), takes the Fund amount from the tooling itself (python3 -I, harness/gametheory/pool_v4.py) and requires
//   every pot e + 6 .. e + 13 and the e + 6 outsider claims to equal the unboosted run's.

import (
	"encoding/json"
	"fmt"
	"testing"
)

const r3gDriver = `
import json, sys
sys.path.insert(0, sys.argv[1] + '/harness/gametheory')
import pool_v4 as P
inp = json.load(open(sys.argv[2]))
r = P.epoch_rollover_neutrality(inp['sv'], inp['e'], inp['ours'])
x = P.exercise_rollover(inp['sv'], inp['e'], inp['ours'], inp['rollover_h'])
print(json.dumps({'L_act': r['L_act'], 'L_cf': r['L_cf'], 'need_net': r['need_net'], 'amount': r['amount'],
                  'required': x['required'], 'fund_epoch': x['fund_epoch'], 'L_storage': r['L_storage']}))
`

type r3gMW struct {
	LAct      uint64 `json:"L_act"`
	LCf       uint64 `json:"L_cf"`
	Need      uint64 `json:"need_net"`
	Amount    uint64 `json:"amount"`
	Required  bool   `json:"required"`
	FundEpoch uint64 `json:"fund_epoch"`
	LStorage  uint64 `json:"L_storage"`
}

// mode: "boost" (the pre-fix tooling: direct make-whole only), "boost+mw" (the rollover make-whole Fund too), "plain"
func r3gRollRun(t *testing.T, mode string) (map[string]uint64, *r3gMW) {
	S := uint64(100000)
	r := p4Start(t, 21, S, "o1", "x1", "y1")
	r.register("o1", plFee)
	if mode != "plain" && !r.lock4("o1", S, 128000) {
		t.Fatalf("lock refused")
	}
	r.register("x1", plFee) // the outsiders register after the operator Lock (the R4 gate order)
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
	out := map[string]uint64{"e": e}
	for _, n := range []string{"x1", "y1", "o1"} {
		r.claim4(n, e)
	}
	out["P0"] = r.w.readU(r.sc, fmt.Sprintf("P0_%d", e))
	out["TW"] = r.w.readU(r.sc, fmt.Sprintf("TW%d", e))
	sv := map[string]interface{}{"cap": plCap, "M": r.w.readU(r.sc, "M"), "beta": r.w.readU(r.sc, "beta"),
		"epochlen": plLen, "grace": plGrace, fmt.Sprintf("P0_%d", e): out["P0"], "K": r.w.readU(r.sc, "K")}
	for n, tg := range map[string]string{"o1": o, "x1": x, "y1": y} {
		out["W_"+n] = r.w.readU(r.sc, "W"+plKey(e, tg))
		out["w_"+n] = r.w.readU(r.sc, "w"+plKey(e, tg))
		out["c_"+n] = r.w.readU(r.sc, "c"+plKey(e, tg))
		sv["W"+plKey(e, tg)], sv["w"+plKey(e, tg)], sv["c"+plKey(e, tg)] = out["W_"+n], out["w_"+n], out["c_"+n]
		sv["tag_"+tg] = "registered"
	}
	r.at((e+5)*plLen + plGrace)
	rh := r.H
	r.rollover("prover", e)
	out["rolled"] = r.w.readU(r.sc, fmt.Sprintf("Fo%d", e))
	sv[fmt.Sprintf("Fo%d", e)] = out["rolled"]
	var mw *r3gMW
	if mode != "plain" {
		mw = &r3gMW{}
		res := r34fPy(t, r3gDriver, map[string]interface{}{"sv": sv, "e": e, "ours": []string{o}, "rollover_h": rh})
		if json.Unmarshal([]byte(res), mw) != nil {
			t.Fatalf("driver output: %s", res)
		}
		if mode == "boost+mw" && mw.Required {
			r.fund("o1", mw.FundEpoch, mw.Amount) // the playbook's rollover make-whole: Fund(s) from the operator wallet
		}
	}
	e2 := e + 6
	for i := uint64(0); i < 8; i++ {
		out[fmt.Sprintf("P_e%d", 6+i)] = r.w.readU(r.sc, fmt.Sprintf("P%d", e+6+i))
	}
	r.proveOne(e2*plLen+10, append(rep(x, 4), rep(y, 5)...)) // the later pot: outsiders only, no operator credit
	r.at((e2+1)*plLen + plGrace)
	for _, n := range []string{"x1", "y1"} {
		r.claim4(n, e2)
	}
	out["c6_x1"] = r.w.readU(r.sc, "c"+plKey(e2, x))
	out["c6_y1"] = r.w.readU(r.sc, "c"+plKey(e2, y))
	if _, ok := r.w.vOptU(r.sc, "W"+plKey(e2, o)); ok {
		t.Fatalf("operator credited in e + 6")
	}
	return out, mw
}

func TestR34gAuditPoolR3RolloverMadeWhole(t *testing.T) {
	b, mwOld := r3gRollRun(t, "boost")
	f, mw := r3gRollRun(t, "boost+mw")
	u, _ := r3gRollRun(t, "plain")
	if b["P0"] != u["P0"] || b["w_o1"] != u["w_o1"] || b["W_x1"] != u["W_x1"] || b["W_y1"] != u["W_y1"] {
		t.Fatalf("runs differ outside the boost: %v / %v", b, u)
	}
	if b["W_o1"] != 2*u["W_o1"] {
		t.Fatalf("operator not at weight 200: %d vs %d", b["W_o1"], u["W_o1"])
	}
	// the direct make-whole (pool_v4.neutrality): owed_x = min(P0 W_x / (TW - B), cap) - min(P0 W_x / TW, cap)
	P0, TW := b["P0"], b["TW"]
	B := b["W_o1"] - 100*b["w_o1"]
	mx := P0 * plCap / 100
	var owedSum uint64
	for _, n := range []string{"x1", "y1"} {
		ent := vMin(P0*b["W_"+n]/TW, mx)
		cf := vMin(P0*b["W_"+n]/(TW-B), mx)
		if ent != b["c_"+n] || cf != u["c_"+n] {
			t.Fatalf("formula vs contract %s: %d/%d vs %d/%d", n, ent, cf, b["c_"+n], u["c_"+n])
		}
		owedSum += cf - ent
	}
	if b["c_x1"]+b["c_y1"]+owedSum != u["c_x1"]+u["c_y1"] {
		t.Fatalf("the direct make-whole is not exact")
	}
	// the tooling's L_act / L_cf are the contract's leftovers of the two worlds
	if mw.LAct != b["rolled"] || mw.LStorage != b["rolled"] || mw.LCf != u["rolled"] || *mwOld != *mw {
		t.Fatalf("pool_v4 L_act %d / L_storage %d / L_cf %d vs contract rolled %d (boosted) / %d (unboosted)",
			mw.LAct, mw.LStorage, mw.LCf, b["rolled"], u["rolled"])
	}
	if !mw.Required || mw.FundEpoch != b["e"]+6 || mw.Amount-mw.Amount*20/100 < mw.Need || mw.Need < mw.LCf-mw.LAct {
		t.Fatalf("rollover make-whole not required or mis-sized: %+v", *mw)
	}
	laterB, laterF, laterU := b["c6_x1"]+b["c6_y1"], f["c6_x1"]+f["c6_y1"], u["c6_x1"]+u["c6_y1"]
	t.Logf("epoch e: P0 %d, TW %d boosted / %d unboosted, B %d; claims boosted o1 %d x1 %d y1 %d, unboosted o1 %d x1 %d y1 %d",
		P0, TW, u["TW"], B, b["c_o1"], b["c_x1"], b["c_y1"], u["c_o1"], u["c_x1"], u["c_y1"])
	t.Logf("rolled from e: boosted %d vs unboosted %d; pool_v4 rollover make-whole: L_act %d L_cf %d need_net %d Fund(e+6) %d",
		b["rolled"], u["rolled"], mw.LAct, mw.LCf, mw.Need, mw.Amount)
	t.Logf("pot e+6: P %d (pre-fix tooling) / %d (with the Fund) vs %d unboosted; outsider claims %d / %d vs %d",
		b["P_e6"], f["P_e6"], u["P_e6"], laterB, laterF, laterU)
	t.Logf("operator net: claim - direct make-whole - Fund = %d vs its unboosted claim %d", f["c_o1"]-owedSum-mw.Amount, u["c_o1"])
	if !(laterB < laterU) {
		t.Fatalf("the pre-fix shape no longer shows the shortfall (boosted e+6 claims %d vs unboosted %d)", laterB, laterU)
	}
	for i := uint64(0); i < 8; i++ {
		k := fmt.Sprintf("P_e%d", 6+i)
		if f[k] < u[k] {
			t.Fatalf("pot e+%d after the rollover make-whole %d < unboosted %d", 6+i, f[k], u[k])
		}
	}
	if f["c6_x1"] != u["c6_x1"] || f["c6_y1"] != u["c6_y1"] {
		t.Fatalf("R34g-A3-F1 NOT FIXED: e+6 outsider claims x1 %d y1 %d vs unboosted %d %d", f["c6_x1"], f["c6_y1"], u["c6_x1"], u["c6_y1"])
	}
	if f["c_o1"]-owedSum-mw.Amount > u["c_o1"] {
		t.Fatalf("the operator still keeps more than its unboosted claim: %d > %d", f["c_o1"]-owedSum-mw.Amount, u["c_o1"])
	}
}
