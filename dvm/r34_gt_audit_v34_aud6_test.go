package dvm

// r34e independent audit round 3 of gt_audit v3.4 (R3D-01..02). The auditor's PoCs, turned into regressions:
//   R3D-01 FIXED: the sidecar stated the junk-dissent burn as floor(b / nr). Settle 174 / 176 / 320 shrink the matchers'
//          pool by ceil(b / nr) and burn floor(b / nr) + (b mod nr) (restated by E2-01: the two equal only when
//          b mod nr <= 1). Measured at b 100,001 .. 100,003 nr 4, and r3dSidecar fails when the sidecar states floor again.
//   R3D-02 FIXED: the sidecar stated that the SetWork bound 3,600 needs a whole proven epoch; wcred adds epochs e and
//          e - 1, so 200 + 200 proven blocks split across the two reach it. Measured, and r3dSidecar fails on the old claim.

import (
	"fmt"
	"strings"
	"testing"
)

// r3dSidecar checks the two R3D statements of the sidecar (whitespace normalised; the md wraps).
func r3dSidecar(md string) error {
	s := strings.Join(strings.Fields(md), " ")
	for _, gone := range []string{
		"burns floor(b / nr) of the matchers' pool",
		"reachable only by proving a whole epoch",
	} {
		if strings.Contains(s, gone) {
			return fmt.Errorf("stale sentence %q still in the sidecar", gone)
		}
	}
	for _, need := range []string{
		"One junk revealer sets disp = 1 on an agreed round; the matchers' pool shrinks by ceil(b / nr) and Settle burns floor(b / nr) + (b mod nr)",
		"b 100,001 nr 4: share 25,000, 25,001 burned;",
		"reachable only with 400 proven blocks (9 credits each) inside epochs e - 1 and e of the round's start",
		"200 blocks of epoch 2 plus 200 of epoch 3 admit at pw 3,600 a round posted at 1,500",
		"| R3D-01 junk-dissent burn stated as floor(b / nr); the code burns floor(b / nr) + (b mod nr) (restated by E2-01) | FIXED",
		"| R3D-02 pw 3,600 stated as reachable only by a whole proven epoch | FIXED",
	} {
		if !strings.Contains(s, need) {
			return fmt.Errorf("sidecar lacks %q", need)
		}
	}
	return nil
}

// TestR34DAuditR3JunkBurnIsCeil (R3D-01, extended by E2-01): one junk revealer next to 3 matchers. The matchers' pool
// shrinks by ceil(b/nr) at every b; Settle burns floor(b/nr) + (b mod nr): 25,001 at b 100,001 (= ceil), 25,002 at
// 100,002 and 25,003 at 100,003 (ceil 25,001 both). The name keeps the pool-shrink half; the sidecar states both.
func TestR34DAuditR3JunkBurnIsCeil(t *testing.T) {
	good, junk := apAns("good"), apAns("junk")
	hs := []string{"H00", "H01", "H02"}
	for _, c := range [][2]uint64{{100001, 25001}, {100002, 25002}, {100003, 25003}} {
		ans := v34All(hs, good)
		ans["J"] = junk
		b := c[0]
		w, sc, a, _ := v34Round(t, v34File, 16, b, 1000, append(append([]string{}, hs...), "J"), nil, good, ans)
		nr := w.readU(sc, w.apKey(a, "nr"))
		pool, rem := w.readU(sc, w.apKey(a, "pool")), w.readU(sc, w.apKey(a, "rem"))
		if nr != 4 || w.readU(sc, w.apKey(a, "nd")) != 1 {
			t.Fatalf("premise nr %d nd %d", nr, w.readU(sc, w.apKey(a, "nd")))
		}
		floorBN, ceilBN := b/nr, (b+nr-1)/nr
		if b-pool != ceilBN || rem != floorBN+b%nr || rem != c[1] || rem == floorBN || (rem == ceilBN) != (b%nr <= 1) {
			t.Fatalf("b %d: pool %d rem %d floor %d ceil %d", b, pool, rem, floorBN, ceilBN)
		}
		t.Logf("b %d nr %d: pool %d (shrinks by %d = ceil(b/nr)), rem burned %d = floor %d + mod %d; ceil(b/nr) %d",
			b, nr, pool, b-pool, rem, floorBN, b%nr, ceilBN)
	}
	if err := r3dSidecar(r2dMD(t)); err != nil {
		t.Fatalf("R3D sidecar: %v", err)
	}
	t.Logf("R3D-01 FIXED (restated by E2-01): pool shrinks by ceil(b/nr), the burn is floor(b/nr) + (b mod nr); sidecar states both")
}

// TestR34DAuditR3PwMaxWithoutWholeEpoch (R3D-02): 200 proven blocks of epoch 2 (800..999) and 200 of epoch 3
// (1200..1399), no epoch whole, admit A at pw 3,600 (wc 3,600) to a round posted at 1,500; one fewer block refuses
// (wc 3,591 < 3,600). The sidecar states the 400-proven-blocks-in-e-1-and-e bound.
func TestR34DAuditR3PwMaxWithoutWholeEpoch(t *testing.T) {
	for _, short := range []bool{false, true} {
		w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
		base := r33LoadBlocks(t)[0]
		tg := w.poolTag("A")
		w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 3600))
		end3 := uint64(1400)
		if short {
			end3 = 1399
		}
		for _, r := range [][2]uint64{{800, 1000}, {1200, end3}} {
			for h := r[0]; h < r[1]; h++ {
				blk := v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32))
				if err := v34Prove(w, sc, blk, h, false); err != nil {
					t.Fatalf("prove %d: %v", h, err)
				}
			}
		}
		w2, w3 := w.readU(sc, "w2_"+tg), w.readU(sc, "w3_"+tg)
		if w2 != 1800 || w3 != 9*(end3-1200) {
			t.Fatalf("premise: w2 %d w3 %d", w2, w3)
		}
		a := ra1xPostAt(w, sc, 1500, apAns("g"), "s")
		w.at(1501)
		err := w.call(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
		if short {
			if err == nil || w.readU(sc, w.apKey(a, "n")) != 0 {
				t.Fatalf("399 proven blocks (wc %d) admitted at pw 3600", w2+w3)
			}
			t.Logf("R3D-02 bound: 399 proven blocks (w2 %d + w3 %d = %d) refused at pw 3600", w2, w3, w2+w3)
			continue
		}
		if err != nil {
			t.Fatalf("split 400 proven blocks refused: %v", err)
		}
		if wc := w.readU(sc, w.apKey(a, "0_wc")); wc != 3600 {
			t.Fatalf("wc %d", wc)
		}
		t.Logf("R3D-02 FIXED: 1800 credits in epoch 2 (800..999) + 1800 in epoch 3 (1200..1399), no whole epoch proven, admit A at pw 3600 (wc 3600) to a round posted at 1500")
	}
	if err := r3dSidecar(r2dMD(t)); err != nil {
		t.Fatalf("R3D sidecar: %v", err)
	}
}
