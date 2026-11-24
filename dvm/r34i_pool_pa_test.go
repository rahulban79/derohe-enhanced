package dvm

// R34i closure round 3 fix 2 (contracts/pool), independent audit R34i-PA-F1 (info; D-21: test file only;
// gt_pool_v4.bas unchanged): sidecar row L6 stated the pre-R34c-AP2-01 delayed-registration exposure as "about
// (e+1)L + grace - h <= 490 blocks"; the code bound is 499. ProveBlock line 20 needs h < BLOCK_HEIGHT and pproc
// line 150 lets a proof of h (epoch e = h / L, line 140) run up to BLOCK_HEIGHT (e+1)L + grace - 1, so the worst
// case is h = eL proven at (e+1)L + grace - 1: L + grace - 1 = 499 blocks. Without credit line 35 a tag registered
// in that block would be credited. This test measures the proof window on the real contract (accepted at
// h + L + grace - 1, refused at h + L + grace), checks that line 35 refuses a registration in the last accepted
// block, and checks that row L6 states exactly the measured number (and no longer 490).

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestR34iPoolPAF1DelayedRegistrationWindow(t *testing.T) {
	e := r33E1 + 1
	h := e * r33Len // the first block of epoch e: the longest proof window
	maxDelay := uint64(0)
	for _, c := range []struct {
		d  uint64 // proof height - h
		ok bool
	}{{r33Len + 99, true}, {r33Len + 100, false}} {
		w, sc := p4World(t, "v4")
		L, G := w.readU(sc, "epochlen"), w.readU(sc, "grace")
		if L != r33Len || c.d != L+G-1 && c.ok || c.d != L+G && !c.ok {
			t.Fatalf("epochlen %d grace %d: case %d not at the window edge", L, G, c.d)
		}
		tc := w.poolTag("carol")
		b := p4Synth10(t, h, ap1Tags(tc), 0, make([]byte, 32), 0)
		p4Anchor(t, w, sc, b, h)
		w.at(h + c.d)
		w.must(sc, "Register", "carol", 1000, nil) // registered in the proof's own block
		_, _, err := w.runAt(sc, p4Later(h+c.d, 3), h+c.d, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx))
		if c.ok {
			if err != nil {
				t.Fatalf("PA-F1: proof of h = eL at h + %d (= (e+1)L + grace - 1) refused: %v", c.d, err)
			}
			maxDelay = c.d
			if w.vExists(sc, fmt.Sprintf("W%d_%s", e, tc)) || w.vExists(sc, fmt.Sprintf("TW%d", e)) {
				t.Fatalf("PA-F1: carol registered at h + %d credited (credit line 35 must refuse rh > h + grace %d)", c.d, G)
			}
			if u, _ := w.read(sc, fmt.Sprintf("u%d", h)).(string); len(u) != 9*8 {
				t.Fatalf("PA-F1: carol's miniblocks not stored as a non-member's in u<h> (%d bytes)", len(u))
			}
		} else if err == nil {
			t.Fatalf("PA-F1: proof of h = eL at h + %d (= (e+1)L + grace) accepted: pproc line 150 window is wider", c.d)
		}
	}
	md := p4Sidecar(t)
	row := regexp.MustCompile(`(?m)^\| L6 \(PA-03\) \|.*$`).FindString(md)
	if row == "" {
		t.Fatalf("gt_pool.md has no row L6")
	}
	if strings.Contains(row, "490") {
		t.Fatalf("PA-F1 NOT FIXED: row L6 still states 490 blocks")
	}
	m := regexp.MustCompile(`= (\d+) blocks, R34i-PA-F1`).FindStringSubmatch(row)
	if m == nil || m[1] != fmt.Sprint(maxDelay) {
		t.Fatalf("PA-F1: row L6 states %v, measured pre-fix exposure L + grace - 1 = %d", m, maxDelay)
	}
	t.Logf("R34i-PA-F1 FIXED: proof window of h = eL ends at h + %d (refused at h + %d); a registration in that block is not credited; row L6 states %s", maxDelay, maxDelay+1, m[1])
}
