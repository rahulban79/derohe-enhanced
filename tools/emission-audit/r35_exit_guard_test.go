// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R35 B377: the exit rules of both modes (FX-06) and the -state store guard (FX-01), on forged summaries and a forged
// home directory only.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/glue/emission"
)

func TestR35ArchiveExitRules(t *testing.T) {
	ok := emission.Cumulative{Consistent: true}
	cases := []struct {
		name string
		sum  emission.ArchiveSummary
		want int
	}{
		{"clean", emission.ArchiveSummary{Audited: 5, Segments: []emission.Cumulative{ok}, Cumulative: ok}, 0},
		{"alert", emission.ArchiveSummary{Audited: 5, Cumulative: emission.Cumulative{Alerts: 1}}, 3},
		{"alert beats errors", emission.ArchiveSummary{Audited: 5, Errors: 2, Cumulative: emission.Cumulative{Alerts: 1}}, 3},
		{"zero audited", emission.ArchiveSummary{Unavailable: 5}, 4},
		{"errors", emission.ArchiveSummary{Audited: 5, Errors: 1, Segments: []emission.Cumulative{ok}, Cumulative: ok}, 4},
		{"inconsistent segment", emission.ArchiveSummary{Audited: 5, Unavailable: 1,
			Segments: []emission.Cumulative{ok, {Consistent: false}}}, 3},
		{"inconsistent range, no holes", emission.ArchiveSummary{Audited: 5, Cumulative: emission.Cumulative{Consistent: false}}, 3},
		{"pruned hole only", emission.ArchiveSummary{Audited: 5, Unavailable: 3, Segments: []emission.Cumulative{ok, ok},
			Cumulative: emission.Cumulative{Consistent: false, Gaps: 3}}, 0},
	}
	for _, c := range cases {
		if got, why := archiveExit(c.sum); got != c.want {
			t.Fatalf("%s: archiveExit = %d (%s), want %d", c.name, got, why, c.want)
		}
	}
}

func TestR35RangeExitRules(t *testing.T) {
	cases := []struct {
		name            string
		v               map[string]int
		audited, topoKO int
		want            int
	}{
		{"clean", map[string]int{emission.VerdictOK: 4}, 4, 0, 0},
		{"alert", map[string]int{emission.VerdictOK: 3, emission.VerdictAlert: 1}, 4, 0, 3},
		{"error verdict", map[string]int{emission.VerdictError: 1}, 1, 0, 3},
		{"sc unexplained", map[string]int{emission.VerdictSCUnexplained: 1}, 1, 0, 3},
		{"zero audited", map[string]int{}, 0, 0, 4},
		{"topo read errors", map[string]int{emission.VerdictOK: 2}, 2, 1, 4},
	}
	for _, c := range cases {
		if got, why := rangeExit(c.v, c.audited, c.topoKO); got != c.want {
			t.Fatalf("%s: rangeExit = %d (%s), want %d", c.name, got, why, c.want)
		}
	}
}

func TestR35OpenStateRefusesLiveStores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("DERO_LIVE_STORES", "")
	for _, live := range []string{filepath.Join(home, "derohe-persist", "node2", "data", "mainnet"), filepath.Join(home, "dero-data", "mainnet")} {
		if err := os.MkdirAll(filepath.Join(live, "balances"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := openState(live); err == nil || !strings.Contains(err.Error(), "inside the node's datadir") {
			t.Fatalf("-state %s (a live store) was not refused: %v", live, err)
		}
	}
	cp := filepath.Join(home, "copies", "state")
	s, err := openState(cp) // positive control: a copy outside every live store opens (graviton creates it)
	if err != nil {
		t.Fatalf("a copy outside the live stores was refused: %v", err)
	}
	s.Close()
}

func TestR35WriteJSONReportsErrors(t *testing.T) {
	if err := writeJSON(filepath.Join(t.TempDir(), "no-such-dir", "x.json"), map[string]int{"a": 1}); err == nil {
		t.Fatal("a -json write into a missing directory reported no error")
	}
	p := filepath.Join(t.TempDir(), "x.json")
	if err := writeJSON(p, map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi, err)
	}
}
