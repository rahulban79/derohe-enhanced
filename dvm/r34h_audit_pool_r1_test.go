package dvm

// r34h independent pool-tooling audit, round 1, finding R34h-A1-F3 (D-21: test file only), as a regression.
//   The rollover make-whole Fund(e + 6) has an inclusion window that ends at (e + 7) L - FUND_MARGIN. A first pass after
//   it (an outage, a long --cycle-gap) used to refuse Fund(e + 6) for good and send nothing, although the contract
//   still accepts Fund(e + 7) (Fund lines 20-25: cur <= e <= cur + K) and pots e + 7 .. e + 13 were still open. The fix
//   (R34h): the playbook targets f = max(the pot Rollover fed, (h + FUND_MARGIN) // L) with pool_v4.rollover_plan's
//   amount (M x the largest open gap, grossed up for the burn) and names the unreachable pots in the record. This test
//   runs the real gt_pool_v4.bas twice (boosted with the late Fund, unboosted), takes f and the amount from the
//   tooling itself (python3 -I, harness/gametheory/pool_v4.py) and requires every pot e + 7 .. e + 13 to be at least
//   the unboosted run's and pot e + 6 to be short by exactly the record's unreachable_net.

import (
	"encoding/json"
	"fmt"
	"testing"
)

const r34hDriver = `
import json, sys
sys.path.insert(0, sys.argv[1] + '/harness/gametheory')
import pool_v4 as P
inp = json.load(open(sys.argv[2]))
sv, e, h = inp['sv'], inp['e'], inp['h']
x0 = P.exercise_rollover(sv, e, inp['ours'], inp['rollover_h'])
f = max(x0['target_epoch'], (h + P.FUND_MARGIN) // sv['epochlen'])
x = P.exercise_rollover(sv, e, inp['ours'], inp['rollover_h'], 0, None, None, None, f, h)
edge = max(x0['target_epoch'], ((e + 7) * sv['epochlen'] - 21 + P.FUND_MARGIN) // sv['epochlen'])
print(json.dumps({'required': x['required'], 'target_epoch': x['target_epoch'], 'fund_epoch': x['fund_epoch'],
                  'fund_amount': x['fund_amount'], 'unreachable_net': x['unreachable_net'], 'lost_pots': x['lost_pots'],
                  'edge_epoch': edge, 'refused': P.deposit_precheck(sv, 'Fund', h, x0['target_epoch'], amount=x0['amount'])}))
`

type r34hPlan struct {
	Required   bool     `json:"required"`
	Target     uint64   `json:"target_epoch"`
	FundEpoch  uint64   `json:"fund_epoch"`
	FundAmount uint64   `json:"fund_amount"`
	Unreach    uint64   `json:"unreachable_net"`
	Lost       []uint64 `json:"lost_pots"`
	Edge       uint64   `json:"edge_epoch"`
	Refused    []string `json:"refused"`
}

// mode "late": boosted, rolled at (e + 5) L + grace, the first make-whole pass at (e + 7) L - 10; "plain": unboosted
func r34hLateRun(t *testing.T, mode string) (map[string]uint64, *r34hPlan) {
	S := uint64(100000)
	r := p4Start(t, 21, S, "o1", "x1", "y1")
	r.register("o1", plFee)
	if mode != "plain" && !r.lock4("o1", S, 128000) {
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
	out := map[string]uint64{"e": e}
	for _, n := range []string{"x1", "y1", "o1"} {
		r.claim4(n, e)
	}
	sv := map[string]interface{}{"cap": plCap, "M": r.w.readU(r.sc, "M"), "beta": r.w.readU(r.sc, "beta"),
		"epochlen": plLen, "grace": plGrace, fmt.Sprintf("P0_%d", e): r.w.readU(r.sc, fmt.Sprintf("P0_%d", e)), "K": r.w.readU(r.sc, "K")}
	for _, tg := range []string{o, x, y} {
		sv["W"+plKey(e, tg)] = r.w.readU(r.sc, "W"+plKey(e, tg))
		sv["w"+plKey(e, tg)] = r.w.readU(r.sc, "w"+plKey(e, tg))
		sv["c"+plKey(e, tg)] = r.w.readU(r.sc, "c"+plKey(e, tg))
		sv["tag_"+tg] = "registered"
	}
	r.at((e+5)*plLen + plGrace)
	rh := r.H
	r.rollover("prover", e)
	sv[fmt.Sprintf("Fo%d", e)] = r.w.readU(r.sc, fmt.Sprintf("Fo%d", e))
	var pl *r34hPlan
	if mode == "late" {
		r.at((e+7)*plLen - 10)
		for i := uint64(0); i < 16; i++ {
			if v, ok := r.w.vOptU(r.sc, fmt.Sprintf("P%d", e+6+i)); ok {
				sv[fmt.Sprintf("P%d", e+6+i)] = v
			}
		}
		pl = &r34hPlan{}
		res := r34fPy(t, r34hDriver, map[string]interface{}{"sv": sv, "e": e, "ours": []string{o}, "rollover_h": rh, "h": r.H})
		if json.Unmarshal([]byte(res), pl) != nil {
			t.Fatalf("driver output: %s", res)
		}
		if pl.Required && pl.FundAmount > 0 {
			r.fund("o1", pl.FundEpoch, pl.FundAmount) // the playbook's late rollover make-whole
		}
	}
	for i := uint64(0); i < 8; i++ {
		out[fmt.Sprintf("P_e%d", 6+i)] = r.w.readU(r.sc, fmt.Sprintf("P%d", e+6+i))
	}
	out["Fs_e7"], _ = r.w.vOptU(r.sc, fmt.Sprintf("Fs%d", e+7))
	return out, pl
}

func TestR34hAuditPoolR1LateFundReachesOpenPots(t *testing.T) {
	f, pl := r34hLateRun(t, "late")
	u, _ := r34hLateRun(t, "plain")
	e := f["e"]
	t.Logf("plan: %+v", *pl)
	if !pl.Required || pl.Target != e+6 || pl.FundEpoch != e+7 || pl.Edge != e+6 || len(pl.Refused) == 0 {
		t.Fatalf("the late pass does not target Fund(e+7) after the Fund(e+6) window: %+v", *pl)
	}
	if len(pl.Lost) != 1 || pl.Lost[0] != e+6 || pl.Unreach == 0 {
		t.Fatalf("the unreachable pot is not named: %+v", *pl)
	}
	if f["Fs_e7"] == 0 {
		t.Fatalf("Fund(e+7) did not land (Fs%d 0)", e+7)
	}
	for i := uint64(1); i < 8; i++ {
		k := fmt.Sprintf("P_e%d", 6+i)
		t.Logf("pot e+%d: %d with the late Fund vs %d unboosted", 6+i, f[k], u[k])
		if f[k] < u[k] {
			t.Fatalf("R34h-A1-F3 NOT FIXED: pot e+%d %d < unboosted %d", 6+i, f[k], u[k])
		}
	}
	if u["P_e6"]-f["P_e6"] != pl.Unreach {
		t.Fatalf("pot e+6 short %d != the record's unreachable_net %d", u["P_e6"]-f["P_e6"], pl.Unreach)
	}
}
