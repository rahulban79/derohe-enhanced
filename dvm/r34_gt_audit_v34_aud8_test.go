package dvm

// r34e independent audit E2 of gt_audit v3.4 (E2-01..02). The auditor's PoCs, turned into regressions:
//   E2-01 FIXED (statement): with one junk revealer (m = nr - 1 matchers) Settle 174 / 176 / 320 burn
//          rem = floor(b / nr) + (b mod nr), up to nr - 2 above ceil(b / nr); what equals ceil(b / nr) is how much the
//          matchers' pool shrinks (b - pool). The sidecar had said the burn is ceil(b / nr). e2Sidecar fails when it does
//          again; b 100,002 / 100,003 at nr 4 and b 100,004 at nr 5 (b mod nr = nr - 1) are measured.
//   E2-02 ACCEPTED (stated, DVM limit): a block with more than 280 txs is unprovable, and so is every block before it back
//          to the newest block that executed its own Anchor; no later Anchor reaches them. The keeper (an Anchor in every
//          block) is a requirement whenever pw > 0; the test shows the cut, that it is exactly above maxtx (280 passes),
//          and the keeper cure.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// e2Sidecar checks the E2 statements of the sidecar (whitespace normalised; the md wraps).
func e2Sidecar(md string) error {
	s := strings.Join(strings.Fields(md), " ")
	for _, gone := range []string{
		"and burns ceil(b / nr) of the matchers' pool",
		"25,001 burned = ceil(b / nr)",
		"its parent is then reached by anchoring a later block afresh",
		"so every block of <= 280 txs is provable",
		"Mitigation: a keeper",
	} {
		if strings.Contains(s, gone) {
			return fmt.Errorf("stale sentence %q still in the sidecar", gone)
		}
	}
	for _, need := range []string{
		"the matchers' pool shrinks by ceil(b / nr) and Settle burns floor(b / nr) + (b mod nr), up to nr - 2 atomic units above ceil(b / nr)",
		"the burn equals ceil(b / nr) only when b mod nr <= 1",
		"b 100,002 nr 4: pool 75,001 (shrinks by 25,001 = ceil), 25,002 burned; b 100,003 nr 4: pool 75,002, 25,003 burned",
		"BLOCK ABOVE maxtx CUTS THE CHAIN (E2-02, ACCEPTED, DVM limit)",
		"So a block with more than 280 txs is unprovable, and so is every block before it back to the newest block that executed its own Anchor; no later Anchor reaches them",
		"REQUIREMENT whenever pw > 0: a keeper sends `Anchor()` in every block of epochs e - 1 and e",
		"Keeper (REQUIRED whenever pw > 0, E2-02)",
		"| E2-01 junk-dissent burn stated as ceil(b / nr); Settle burns floor(b / nr) + (b mod nr), the pool shrinks by ceil(b / nr) | FIXED",
		"| E2-02 a block above maxtx was said to leave its parent reachable by a later Anchor | ACCEPTED",
		"ACCEPTED E2-02:",
	} {
		if !strings.Contains(s, need) {
			return fmt.Errorf("sidecar lacks %q", need)
		}
	}
	return nil
}

// TestR34EAuditE2JunkBurnFloorPlusMod (E2-01): one junk revealer next to nr - 1 matchers. For every b the pool shrinks
// by ceil(b/nr) and the burn rem is floor(b/nr) + (b mod nr); rem != ceil when b mod nr >= 2, and at b mod nr = nr - 1
// rem is nr - 2 above ceil (the stated bound is reached).
func TestR34EAuditE2JunkBurnFloorPlusMod(t *testing.T) {
	good, junk := apAns("good"), apAns("junk")
	type cs struct {
		h        int
		b        uint64
		rem, gap uint64 // measured burn, rem - ceil
	}
	for _, c := range []cs{{3, 100000, 25000, 0}, {3, 100001, 25001, 0}, {3, 100002, 25002, 1}, {3, 100003, 25003, 2}, {4, 100004, 20004, 3}} {
		var hs []string
		for i := 0; i < c.h; i++ {
			hs = append(hs, fmt.Sprintf("H%02d", i))
		}
		ans := v34All(hs, good)
		ans["J"] = junk
		w, sc, a, _ := v34Round(t, v34File, 16, c.b, 1000, append(append([]string{}, hs...), "J"), nil, good, ans)
		nr := w.readU(sc, w.apKey(a, "nr"))
		pool, rem, share := w.readU(sc, w.apKey(a, "pool")), w.readU(sc, w.apKey(a, "rem")), w.readU(sc, w.apKey(a, "share"))
		if nr != uint64(c.h+1) || w.readU(sc, w.apKey(a, "nd")) != 1 || w.readU(sc, w.apKey(a, "disp")) != 1 {
			t.Fatalf("premise b %d: nr %d", c.b, nr)
		}
		fl, ceil := c.b/nr, (c.b+nr-1)/nr
		if share != fl || rem != fl+c.b%nr || rem != c.rem || c.b-pool != ceil || rem-ceil != c.gap || rem-ceil > nr-2 {
			t.Fatalf("b %d nr %d: share %d pool %d rem %d; floor %d ceil %d", c.b, nr, share, pool, rem, fl, ceil)
		}
		if (c.b%nr >= 2) != (rem != ceil) {
			t.Fatalf("b %d nr %d: rem == ceil must hold exactly when b mod nr <= 1", c.b, nr)
		}
		t.Logf("b %d nr %d: share %d pool %d (shrinks by %d = ceil), rem burned %d = floor %d + mod %d; ceil %d; burn - ceil %d (<= nr - 2)",
			c.b, nr, share, pool, c.b-pool, rem, fl, c.b%nr, ceil, rem-ceil)
	}
	if err := e2Sidecar(r2dMD(t)); err != nil {
		t.Fatalf("E2 sidecar: %v", err)
	}
	t.Logf("E2-01 FIXED: the sidecar states burn = floor(b/nr) + (b mod nr) and pool shrink = ceil(b/nr)")
}

// TestR34EAuditE2OverMaxTxCutsChain (E2-02, ACCEPTED): blocks 158 (1 tx) <- 159 (281 txs) <- 160 (1 tx), 160 proven
// through its anchor. 159 is refused (ntx > maxtx), WorkParent(158) is refused (no tip159), an Anchor sent later (300)
// stores b300 only and Work(158) stays refused; 158's 9 credits are lost. Controls: the same chain with 159 at 280 txs
// proves all three (27 credits), so the cut is exactly maxtx; and a keeper Anchor executed IN 158 makes Work(158) pass
// next to the cut (18 credits: only 159's own 9 are lost).
func TestR34EAuditE2OverMaxTxCutsChain(t *testing.T) {
	base := r33LoadBlocks(t)[0]
	kh := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	fin := []bool{false, false, false, false, false, false, false, false, false, true}
	chain := func(tg string, n159 int) (*plBlock, *plBlock, *plBlock) {
		tags := v34Rep(tg, 10)
		b158 := p3Synth(t, base, 158, tags, kh, fin, make([]byte, 32), 1)
		b159 := p3Synth(t, base, 159, tags, kh, fin, b158.id[:], n159)
		b160 := p3Synth(t, base, 160, tags, kh, fin, b159.id[:], 1)
		return b158, b159, b160
	}

	// the cut
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	tg := w.poolTag("A")
	b158, b159, b160 := chain(tg, 281)
	if err := v34Prove(w, sc, b160, 160, false); err != nil || w.readU(sc, "w0_"+tg) != 9 {
		t.Fatalf("prove 160: %v, credits %d", err, w.readU(sc, "w0_"+tg))
	}
	var later crypto.Hash
	later[0] = 0xe2
	_, _, e159 := w.runAt(sc, later, 220, "WorkParent", "other", 20000, gtU("h", 159), gtS("hx", b159.hx), gtU("ntx", 281))
	_, _, e158p := w.runAt(sc, later, 221, "WorkParent", "other", 20000, gtU("h", 158), gtS("hx", b158.hx), gtU("ntx", 1))
	later[0] = 0xe3
	if _, _, err := w.runAt(sc, later, 300, "Anchor", "other", 0); err != nil || w.read(sc, "b300") == nil {
		t.Fatalf("anchor 300: %v", err)
	}
	_, _, e158w := w.runAt(sc, later, 301, "Work", "other", 20000, gtU("h", 158), gtS("hx", b158.hx), gtU("ntx", 1))
	if e159 == nil || e158p == nil || e158w == nil {
		t.Fatalf("expected refusals: 159 %v, 158 parent %v, 158 work %v", e159, e158p, e158w)
	}
	if w.read(sc, "pr158") != nil || w.read(sc, "pr159") != nil || w.read(sc, "b158") != nil || w.read(sc, "tip159") != nil || w.readU(sc, "w0_"+tg) != 9 {
		t.Fatalf("state moved")
	}
	t.Logf("E2-02 cut: 160 proven (9 credits); 159 (281 txs) refused: %v; WorkParent(158) refused: %v; after Anchor at 300, Work(158) refused: %v; credits stay 9 (158's 9 lost)", e159, e158p, e158w)

	// control 1: 159 at 280 txs (= maxtx), same chain: all three proven, so the refusal above is the maxtx bound
	w1, sc1 := v34Ready(t, v34File, 8, 1, "A", "other")
	c158, c159, c160 := chain(w1.poolTag("A"), 280)
	if err := v34Prove(w1, sc1, c160, 160, false); err != nil {
		t.Fatalf("control 280: prove 160: %v", err)
	}
	if err := v34Prove(w1, sc1, c159, 159, true); err != nil {
		t.Fatalf("control 280: WorkParent(159) refused: %v", err)
	}
	if err := v34Prove(w1, sc1, c158, 158, true); err != nil {
		t.Fatalf("control 280: WorkParent(158) refused: %v", err)
	}
	if got := w1.readU(sc1, "w0_"+w1.poolTag("A")); got != 27 {
		t.Fatalf("control 280: credits %d, want 27", got)
	}

	// control 2: keeper Anchor executed IN 158 (and 160), 159 above maxtx: 158 and 160 proven, only 159 lost
	w2, sc2 := v34Ready(t, v34File, 8, 1, "A", "other")
	tg2 := w2.poolTag("A")
	k158, k159, k160 := chain(tg2, 281)
	if err := v34Prove(w2, sc2, k158, 158, false); err != nil {
		t.Fatalf("keeper: anchored 158 refused next to the cut: %v", err)
	}
	if _, _, err := w2.runAt(sc2, k159.id, 159, "Anchor", "other", 0); err != nil {
		t.Fatalf("keeper anchor 159: %v", err)
	}
	if err := v34Prove(w2, sc2, k160, 160, false); err != nil {
		t.Fatalf("keeper: prove 160: %v", err)
	}
	var lt crypto.Hash
	lt[0] = 0xe4
	if _, _, err := w2.runAt(sc2, lt, 230, "Work", "other", 20000, gtU("h", 159), gtS("hx", k159.hx), gtU("ntx", 281)); err == nil {
		t.Fatalf("keeper: anchored 281-tx block 159 proven")
	}
	if got := w2.readU(sc2, "w0_"+tg2); got != 18 {
		t.Fatalf("keeper: credits %d, want 18", got)
	}
	t.Logf("controls: 159 at 280 txs -> 158..160 proven, 27 credits; keeper Anchor in 158 -> Work(158) passes next to the cut, 18 credits (only 159's 9 lost; an anchored 281-tx 159 is still refused)")
	if err := e2Sidecar(r2dMD(t)); err != nil {
		t.Fatalf("E2 sidecar: %v", err)
	}
	t.Logf("ACCEPTED E2-02: the sidecar states the cut and the keeper requirement")
}
