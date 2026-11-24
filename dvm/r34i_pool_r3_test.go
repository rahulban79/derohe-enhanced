package dvm

// r34h independent pool-tooling audit, round 3 (R34i closure, D-21: test file only).
//   R34h-A3-F3 (stated limit L15, gametheory/contracts/gt_pool.md): the rollover make-whole Fund(s) of
//   fund_gross(max(D, M (L_cf // M - L_act // M))) can give pot s up to M - 1 atomic more than its counterfactual gap
//   (spread gives pot s part + net % M, every other pot part, so one Fund never gives pot s less than the others).
//   That raises pot s's prover-fee allowance (pproc 315) by at most ceil(7 x 50 / 100) = 4 atomic, so at most one
//   more 2,000-atomic fee. This test runs the real gt_pool_v4.bas (boosted + the tooling's Fund, unboosted) at a pot
//   where the remainder case bites (sponsor 1,000,003: L_act % 8 = 7 > L_cf % 8 = 0) and at the measured pot of
//   TestR34gAuditPoolR3RolloverMadeWhole (sponsor 1,000,000: exact), and requires the contract's pot counters to equal
//   pool_v4.rollover_overfill's prediction: pots e + 7 .. e + 13 exact, pot e + 6 above by excess <= M - 1, its
//   allowance (Ff + Fs + Fr) pcap / 100 above by <= 4 < pfee.
//   R34h-A3-F1: a boosted epoch nobody claimed, after the Rollover: pool_v4 must read P0 = Fo<e> (the whole pot) and
//   owe nothing; L_act == L_cf == the contract's Fo<e>.

import (
	"encoding/json"
	"fmt"
	"testing"
)

const r34iDriver = `
import json, sys
sys.path.insert(0, sys.argv[1] + '/harness/gametheory')
import pool_v4 as P
inp = json.load(open(sys.argv[2]))
sv, e = inp['sv'], inp['e']
r = P.epoch_rollover_neutrality(sv, e, inp['ours'])
x = P.exercise_rollover(sv, e, inp['ours'], inp['rollover_h'])
o = P.rollover_overfill(r, x['target_epoch'], x['fund_epoch'])
print(json.dumps({'L_act': r['L_act'], 'L_cf': r['L_cf'], 'P0': r['P0'], 'amount': r['amount'], 'required': x['required'],
                  'fund_epoch': x['fund_epoch'], 'L_storage': r['L_storage'],
                  'excess': {str(k - e): v for k, v in o['excess'].items()}, 'rise': {str(k - e): v for k, v in o['allowance_rise_max'].items()},
                  'extra_pfee_max': o['extra_pfee_max']}))
`

type r34iMW struct {
	LAct      uint64            `json:"L_act"`
	LCf       uint64            `json:"L_cf"`
	P0        uint64            `json:"P0"`
	Amount    uint64            `json:"amount"`
	Required  bool              `json:"required"`
	FundEpoch uint64            `json:"fund_epoch"`
	LStorage  uint64            `json:"L_storage"`
	Excess    map[string]uint64 `json:"excess"`
	Rise      map[string]uint64 `json:"rise"`
	ExtraFee  uint64            `json:"extra_pfee_max"`
}

// mode "boost+mw" (boosted, the tooling's rollover make-whole Fund), "plain" (unboosted); claim false = nobody claims e
func r34iRun(t *testing.T, mode string, sponsor uint64, claim bool) (map[string]uint64, *r34iMW) {
	S := uint64(100000)
	r := p4Start(t, 21, S, "o1", "x1", "y1")
	r.register("o1", plFee)
	if mode != "plain" && !r.lock4("o1", S, 128000) {
		t.Fatalf("lock refused")
	}
	r.register("x1", plFee)
	r.register("y1", plFee)
	e := r.H/plLen + 2
	r.fund("sponsor", e, sponsor)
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
	out["P_e"] = r.w.readU(r.sc, fmt.Sprintf("P%d", e))
	if claim {
		for _, n := range []string{"x1", "y1", "o1"} {
			r.claim4(n, e)
		}
	}
	sv := map[string]interface{}{"cap": plCap, "M": r.w.readU(r.sc, "M"), "beta": r.w.readU(r.sc, "beta"),
		"epochlen": plLen, "grace": plGrace, "K": r.w.readU(r.sc, "K")}
	if v, ok := r.w.vOptU(r.sc, fmt.Sprintf("P0_%d", e)); ok {
		sv[fmt.Sprintf("P0_%d", e)] = v
	}
	for _, tg := range []string{o, x, y} {
		sv["W"+plKey(e, tg)] = r.w.readU(r.sc, "W"+plKey(e, tg))
		sv["w"+plKey(e, tg)] = r.w.readU(r.sc, "w"+plKey(e, tg))
		if v, ok := r.w.vOptU(r.sc, "c"+plKey(e, tg)); ok {
			sv["c"+plKey(e, tg)] = v
		}
		sv["tag_"+tg] = "registered"
	}
	r.at((e+5)*plLen + plGrace)
	rh := r.H
	r.rollover("prover", e)
	out["rolled"] = r.w.readU(r.sc, fmt.Sprintf("Fo%d", e))
	sv[fmt.Sprintf("P%d", e)] = r.w.readU(r.sc, fmt.Sprintf("P%d", e))
	sv[fmt.Sprintf("Fo%d", e)] = out["rolled"]
	var mw *r34iMW
	if mode != "plain" {
		mw = &r34iMW{}
		res := r34fPy(t, r34iDriver, map[string]interface{}{"sv": sv, "e": e, "ours": []string{o}, "rollover_h": rh})
		if json.Unmarshal([]byte(res), mw) != nil {
			t.Fatalf("driver output: %s", res)
		}
		if mw.Required {
			r.fund("o1", mw.FundEpoch, mw.Amount)
		}
	}
	for i := uint64(0); i < 8; i++ {
		p := e + 6 + i
		out[fmt.Sprintf("P_e%d", 6+i)] = r.w.readU(r.sc, fmt.Sprintf("P%d", p))
		var in uint64
		for _, k := range []string{"Ff", "Fs", "Fr"} {
			v, _ := r.w.vOptU(r.sc, fmt.Sprintf("%s%d", k, p))
			in += v
		}
		out[fmt.Sprintf("In_e%d", 6+i)] = in
	}
	out["pcap"], out["pfee"] = r.w.readU(r.sc, "pcap"), r.w.readU(r.sc, "pfee")
	return out, mw
}

func TestR34iPoolR3FundOverfillBound(t *testing.T) {
	for _, sp := range []uint64{1000003, 1000000} {
		f, mw := r34iRun(t, "boost+mw", sp, true)
		u, _ := r34iRun(t, "plain", sp, true)
		t.Logf("sponsor %d: P0 %d L_act %d (%%8 %d) L_cf %d (%%8 %d) Fund %d; predicted excess %v rise %v extra fees <= %d",
			sp, mw.P0, mw.LAct, mw.LAct%8, mw.LCf, mw.LCf%8, mw.Amount, mw.Excess, mw.Rise, mw.ExtraFee)
		if mw.LAct != f["rolled"] || mw.LCf != u["rolled"] || !mw.Required || mw.FundEpoch != f["e"]+6 {
			t.Fatalf("tooling vs contract: %+v rolled %d / %d", *mw, f["rolled"], u["rolled"])
		}
		for i := uint64(0); i < 8; i++ {
			k, in := fmt.Sprintf("P_e%d", 6+i), fmt.Sprintf("In_e%d", 6+i)
			want := mw.Excess[fmt.Sprint(6+i)]
			if f[k] < u[k] || f[k]-u[k] != want || f[in]-u[in] != want {
				t.Fatalf("pot e+%d: boosted+Fund P %d In %d vs unboosted %d / %d: excess != predicted %d", 6+i, f[k], f[in], u[k], u[in], want)
			}
			if want > 7 {
				t.Fatalf("pot e+%d excess %d > M - 1", 6+i, want)
			}
			ra := f[in]*f["pcap"]/100 - u[in]*u["pcap"]/100
			if i == 0 {
				t.Logf("pot e+6 measured: P %d vs %d unboosted (excess %d), Ff+Fs+Fr %d vs %d, allowance rise %d (pfee %d)",
					f[k], u[k], f[k]-u[k], f[in], u[in], ra, f["pfee"])
			}
			if ra > mw.Rise[fmt.Sprint(6+i)] || ra > 4 || ra >= f["pfee"] {
				t.Fatalf("pot e+%d allowance rise %d > bound %d (pfee %d)", 6+i, ra, mw.Rise[fmt.Sprint(6+i)], f["pfee"])
			}
		}
		if sp == 1000003 && (mw.Excess["6"] != mw.LAct%8-mw.LCf%8 || mw.Excess["6"] == 0 || mw.ExtraFee != 1) {
			t.Fatalf("the remainder case did not bite as stated: %+v", *mw)
		}
		if sp == 1000000 && len(mw.Excess) != 0 {
			t.Fatalf("the measured R34g pot is no longer exact: %+v", *mw)
		}
	}
}

func TestR34iPoolR3RolledClaimlessEpoch(t *testing.T) {
	f, mw := r34iRun(t, "boost+mw", 1000000, false)
	t.Logf("nobody claimed e: P%d before the Rollover %d, Fo %d; pool_v4 P0 %d L_act %d L_cf %d L_storage %d required %v",
		f["e"], f["P_e"], f["rolled"], mw.P0, mw.LAct, mw.LCf, mw.LStorage, mw.Required)
	if f["rolled"] != f["P_e"] || f["rolled"] == 0 {
		t.Fatalf("Rollover did not move the whole pot: Fo %d vs P %d", f["rolled"], f["P_e"])
	}
	if mw.P0 != f["rolled"] || mw.LAct != f["rolled"] || mw.LCf != f["rolled"] || mw.LStorage != f["rolled"] || mw.Required {
		t.Fatalf("R34h-A3-F1 NOT FIXED: a rolled claim-less epoch reads %+v (Fo %d)", *mw, f["rolled"])
	}
}
