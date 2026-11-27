package main

// R35 wave-2 verify (storage, medium): --full on an APFS clone of a store derod is still writing reported block_missing
// at the newest topo record (the file was written after cp copied bltx_store). --tip-slack N moves such a
// block_missing among the newest N records to tip_race (exit 0); deeper ones, and every other kind, stay problems.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestR35StorecheckTipSlackCloneRace(t *testing.T) {
	fx := make_store(t)
	newest := fx.ids[len(fx.ids)-1]
	ents, err := block_entries(fx.store, newest)
	if err != nil || len(ents) == 0 {
		t.Fatalf("fixture block entries: %v %v", ents, err)
	}
	for _, e := range ents {
		p := e
		if !filepath.IsAbs(p) {
			p = filepath.Join(fx.store, "bltx_store", hex2(newest[0]), hex2(newest[1]), e)
		}
		if err := os.Remove(p); err != nil {
			t.Fatalf("remove %s: %v", p, err)
		}
	}
	r := full(t, fx)
	deep := 0
	if !has(r, "block_missing") {
		t.Fatalf("no block_missing without slack: %+v", r.Problems)
	}
	r0 := r
	r0.Problems = append([]problem(nil), r.Problems...)
	apply_tip_slack(&r0, 0)
	if !has(r0, "block_missing") || len(r0.TipRace) != 0 {
		t.Fatalf("slack 0 changed the report: %+v %+v", r0.Problems, r0.TipRace)
	}
	apply_tip_slack(&r, 1)
	if has(r, "block_missing") || len(r.TipRace) != 1 || r.TipRace[0].Topo != r.Records-1 {
		t.Fatalf("slack 1: problems %+v tip_race %+v", r.Problems, r.TipRace)
	}
	// a block_missing deeper than the slack stays a problem
	r2 := report{Records: 10, Problems: []problem{{Kind: "block_missing", Topo: 3}, {Kind: "block_missing", Topo: 9}, {Kind: "topo_hole", Topo: 9}}}
	apply_tip_slack(&r2, 1)
	for _, p := range r2.Problems {
		if p.Kind == "block_missing" && p.Topo == 3 {
			deep++
		}
	}
	if deep != 1 || len(r2.Problems) != 2 || len(r2.TipRace) != 1 || r2.TipRace[0].Topo != 9 {
		t.Fatalf("deep/other kinds: problems %+v tip_race %+v", r2.Problems, r2.TipRace)
	}
	// the flag path: exit 3 without the slack, 0 with it (guard replaced: the fixture is a temp copy)
	saved := refuse_live
	defer func() { refuse_live = saved }()
	refuse_live = func(string) error { return nil }
	parent := filepath.Dir(fx.store)
	if rc := run([]string{"--full", "--data-dir", parent}); rc != 3 {
		t.Fatalf("--full without --tip-slack returned %d, want 3", rc)
	}
	if rc := run([]string{"--full", "--tip-slack", "1", "--data-dir", parent}); rc != 0 {
		t.Fatalf("--full --tip-slack 1 returned %d, want 0", rc)
	}
}

func hex2(b byte) string { const h = "0123456789abcdef"; return string([]byte{h[b>>4], h[b&15]}) }
