package main

// R36 B344: --tip-slack also moves a tx_missing of a block among the newest N topo records (a clone race: the tx's
// directory was copied before derod wrote the file). A deeper tx_missing, and every other kind at the tip, stay problems.

import "testing"

func TestR36StorecheckTipSlackTxRace(t *testing.T) {
	r := report{Records: 100, Problems: []problem{
		{Kind: "tx_missing", Topo: 99}, {Kind: "tx_missing", Topo: 40}, {Kind: "tx_mismatch", Topo: 99},
		{Kind: "block_missing", Topo: 98}, {Kind: "topo_hole", Topo: 97},
	}}
	apply_tip_slack(&r, 5)
	race := map[string]int{}
	for _, p := range r.TipRace {
		race[p.Kind]++
	}
	if race["tx_missing"] != 1 || race["block_missing"] != 1 || len(r.TipRace) != 2 {
		t.Fatalf("tip_race %+v", r.TipRace)
	}
	kinds := map[string]int{}
	for _, p := range r.Problems {
		kinds[p.Kind]++
	}
	if kinds["tx_missing"] != 1 || kinds["tx_mismatch"] != 1 || kinds["topo_hole"] != 1 || len(r.Problems) != 3 {
		t.Fatalf("problems %+v", r.Problems)
	}
	for _, p := range r.Problems {
		if p.Kind == "tx_missing" && p.Topo != 40 {
			t.Fatalf("a tip tx_missing stayed a problem: %+v", p)
		}
	}
	z := report{Records: 100, Problems: []problem{{Kind: "tx_missing", Topo: 99}}}
	apply_tip_slack(&z, 0)
	if len(z.Problems) != 1 || len(z.TipRace) != 0 {
		t.Fatalf("slack 0 moved a tx_missing: %+v", z)
	}
}
