package dvm

// r34d independent audit round 2 of gt_audit v3.4 (R2D-01..03). The auditor's PoCs, turned into regressions:
//   R2D-01 FIXED: the sidecar's Work storage figures (WORK AT maxtx, PROOF COST, the AUD1-05 row) are re-measured here,
//          including the fresh-state worst case, and r2dSidecarWork fails when any stated figure differs from the run.
//   R2D-02 ACCEPTED (stated in SIZING pw): the gate reads epochs e and e-1 AS PROVEN AT THE ENTER, so work mined and
//          proven after the Post, up to start + commitw, counts; work after the commit window never admits (Enter 70).
//   R2D-03 ACCEPTED (stated in the proof bullet): wproc has no pproc 150 epoch grace, an old block stays provable;
//          bounded because wcred reads only e and e-1 of the round's start.

import (
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"golang.org/x/crypto/sha3"
)

func r2dMD(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/r34/gt_audit_v34.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// r2dWork is one run of the measurements the sidecar states.
type r2dWork struct {
	n127, n128, n280, n280h uint64 // TestR34CAuditR1WorkMaxTxGas sequence (blocks 150..153, tag keys exist from 150)
	chain, first            uint64 // TestR34CAuditR2ProofChainCost: 6 proofs, the first Work
	worst                   uint64 // fresh state, 7-digit mainnet height, ntx 280, header +63
	worst8                  uint64 // the same at an 8-digit height
}

func r2dNum(s string) (uint64, error) {
	return strconv.ParseUint(strings.ReplaceAll(s, ",", ""), 10, 64)
}

func r2dPct(v uint64) string { return fmt.Sprintf("%.1f", 100*float64(v)/float64(vStorageLimit)) }

// r2dSidecarWork checks every Work storage figure of the sidecar against m. Whitespace is normalised (the md wraps).
func r2dSidecarWork(md string, m r2dWork) error {
	s := strings.Join(strings.Fields(md), " ")
	type chk struct {
		what string
		re   string
		want []string
	}
	cs := []chk{
		{"WORK AT maxtx sequence", `ntx 127 storage ([0-9,]+), ntx 128 ([0-9,]+), ntx 280 \(maxtx\) ([0-9,]+) of 20,000 \(([0-9,]+) headroom`,
			[]string{r34Comma(m.n127), r34Comma(m.n128), r34Comma(m.n280), r34Comma(vStorageLimit - m.n280)}},
		{"WORK AT maxtx header +63", `height, coinbase version / source / dest / type\) ([0-9,]+) \(([0-9,]+) headroom\)`,
			[]string{r34Comma(m.n280h), r34Comma(vStorageLimit - m.n280h)}},
		{"WORK AT maxtx worst case", `WORST CASE \(R2D-01\) \([^)]*\): ([0-9,]+) of 20,000 \(([0-9,]+) headroom, ([0-9.]+) %\)`,
			[]string{r34Comma(m.worst), r34Comma(vStorageLimit - m.worst), r2dPct(m.worst)}},
		{"WORK AT maxtx 8-digit height", `at an 8-digit height \(12,345,678\) ([0-9,]+) \(([0-9,]+) headroom\)`,
			[]string{r34Comma(m.worst8), r34Comma(vStorageLimit - m.worst8)}},
		{"PROOF COST chain", `costs 6 proofs, ([0-9,]+) storage; each proof 1,300\.\.1,500 storage at small ntx, the first ([0-9,]+)`,
			[]string{r34Comma(m.chain), r34Comma(m.first)}},
		{"AUD1-05 row", `\| AUD1-05 Work at maxtx uses ([0-9.]+) % storage \(([0-9.]+) % worst case, R2D-01\)`,
			[]string{r2dPct(m.n280), r2dPct(m.worst)}},
	}
	for _, c := range cs {
		g := regexp.MustCompile(c.re).FindStringSubmatch(s)
		if g == nil {
			return fmt.Errorf("%s: sentence not found", c.what)
		}
		for i, w := range c.want {
			if g[i+1] != w {
				return fmt.Errorf("%s: figure %d is %s, measured %s", c.what, i, g[i+1], w)
			}
		}
	}
	return nil
}

func r2dGrow(blk *plBlock, grow int) {
	if grow == 0 {
		return
	}
	raw := append(append(append([]byte{}, blk.raw[:1]...), make([]byte, grow)...), blk.raw[1:]...)
	id := sha3.Sum256(raw)
	copy(blk.id[:], id[:])
	blk.raw, blk.hx = raw, hex.EncodeToString(raw)
}

func r2dTags(w *gtWorld) []string {
	tags := make([]string, 9)
	for i := range tags {
		tags[i] = w.poolTag("other")[:14] + []string{"10", "11", "12", "13", "14", "15", "16", "17", "18"}[i]
	}
	return tags
}

// r2dWorkAt proves a 280-tx block with 9 distinct tags at height h (header grown by grow bytes) on a fresh contract.
func r2dFresh(t *testing.T, h uint64, grow int) uint64 {
	t.Helper()
	w, sc := v34Ready(t, v34File, 8, 1, "other")
	tags := r2dTags(w)
	blk := p3Synth(t, r33LoadBlocks(t)[0], h, append(append([]string{}, tags...), tags[0]), []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		[]bool{false, false, false, false, false, false, false, false, false, true}, make([]byte, 32), 280)
	r2dGrow(blk, grow)
	if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	var later crypto.Hash
	later[0], later[1] = 0x42, 0x77
	_, gs, err := w.runAt(sc, later, h+50, "Work", "other", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", 280))
	if err != nil {
		t.Fatalf("fresh h %d grow %d: %v", h, grow, err)
	}
	for _, tg := range tags {
		if w.readU(sc, "w"+strconv.FormatUint(h/400, 10)+"_"+tg) == 0 {
			t.Fatalf("fresh h %d: tag %s not credited", h, tg)
		}
	}
	t.Logf("fresh state, h %d, header +%d, ntx 280: storage %d (headroom %d)", h, grow, gs, vStorageLimit-gs)
	return gs
}

func r2dMeasure(t *testing.T) r2dWork {
	t.Helper()
	var m r2dWork
	base := r33LoadBlocks(t)[0]
	// the TestR34CAuditR1WorkMaxTxGas sequence
	w, sc := v34Ready(t, v34File, 8, 1, "other")
	tags := r2dTags(w)
	for i, c := range []struct {
		ntx, grow int
		dst       *uint64
	}{{127, 0, &m.n127}, {128, 0, &m.n128}, {280, 0, &m.n280}, {280, 63, &m.n280h}} {
		h := uint64(150 + i)
		blk := p3Synth(t, base, h, append(append([]string{}, tags...), tags[0]), []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
			[]bool{false, false, false, false, false, false, false, false, false, true}, make([]byte, 32), c.ntx)
		r2dGrow(blk, c.grow)
		if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "other", 0); err != nil {
			t.Fatal(err)
		}
		var later crypto.Hash
		later[0], later[1] = byte(h), 0x77
		_, gs, err := w.runAt(sc, later, h+50, "Work", "other", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", uint64(c.ntx)))
		if err != nil {
			t.Fatal(err)
		}
		*c.dst = gs
	}
	// the TestR34CAuditR2ProofChainCost chain
	w2, sc2 := v34Ready(t, v34File, 8, 1, "A", "other")
	tag := w2.poolTag("A")
	blks := map[uint64]*plBlock{}
	tip := make([]byte, 32)
	for hh := uint64(150); hh <= 155; hh++ {
		mt := v34Rep(w2.poolTag("other"), 9)
		if hh == 150 {
			mt = v34Rep(tag, 9)
		}
		blks[hh] = v34Block(t, base, hh, mt, tag, tip)
		tip = blks[hh].id[:]
	}
	if _, _, err := w2.runAt(sc2, blks[155].id, 155, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	var l2 crypto.Hash
	l2[0] = 0x55
	_, first, err := w2.runAt(sc2, l2, 300, "Work", "other", 20000, gtU("h", 155), gtS("hx", blks[155].hx), gtU("ntx", blks[155].ntx))
	if err != nil {
		t.Fatal(err)
	}
	m.first, m.chain = first, first
	for hh := uint64(154); hh >= 150; hh-- {
		_, g, err := w2.runAt(sc2, l2, 300, "WorkParent", "other", 20000, gtU("h", hh), gtS("hx", blks[hh].hx), gtU("ntx", blks[hh].ntx))
		if err != nil {
			t.Fatal(err)
		}
		m.chain += g
	}
	// the fresh-state worst case: every tag key new, the longest keys (7-digit heights now, 8-digit later)
	worst := uint64(0)
	for _, c := range []struct {
		h    uint64
		grow int
	}{{152, 0}, {152, 63}, {7930647, 0}, {7930647, 63}} {
		if gs := r2dFresh(t, c.h, c.grow); gs > worst {
			worst = gs
		}
	}
	m.worst = worst
	m.worst8 = r2dFresh(t, 12345678, 63)
	return m
}

// R2D-01 FIXED. Every Work storage figure of the sidecar equals the measurement; the stale figures and the old
// (non-worst) maxtx case are refused by the same check, so the next drift fails this test.
func TestR34DAuditR2SidecarWorkFigures(t *testing.T) {
	m := r2dMeasure(t)
	t.Logf("measured: ntx 127 %d, 128 %d, 280 %d (%d headroom), 280 header +63 %d (%d); chain %d first %d; fresh worst %d (%d, %s %%); 8-digit %d",
		m.n127, m.n128, m.n280, vStorageLimit-m.n280, m.n280h, vStorageLimit-m.n280h, m.chain, m.first, m.worst, vStorageLimit-m.worst, r2dPct(m.worst), m.worst8)
	if m.worst >= vStorageLimit || m.worst8 >= vStorageLimit {
		t.Fatalf("a <= 280-tx block is not provable: worst %d, 8-digit %d", m.worst, m.worst8)
	}
	if m.worst <= m.n280h {
		t.Fatalf("premise: the fresh-state case %d is not above the sequence case %d", m.worst, m.n280h)
	}
	md := r2dMD(t)
	if err := r2dSidecarWork(md, m); err != nil {
		t.Fatalf("R2D-01: %v", err)
	}
	// the check catches the audited stale figures (planted back one at a time)
	for _, c := range [][2]string{
		{r34Comma(m.n280) + " of 20,000 (" + r34Comma(vStorageLimit-m.n280), "19,293 of 20,000 (707"},
		{"costs 6 proofs, " + r34Comma(m.chain), "costs 6 proofs, 8,632"},
		{"the first " + r34Comma(m.first), "the first 1,435"},
		{"ntx 127 storage " + r34Comma(m.n127), "ntx 127 storage 9,516"},
		{"uses " + r2dPct(m.n280) + " % storage", "uses 96.5 % storage"},
		{r34Comma(m.worst) + " of 20,000 (" + r34Comma(vStorageLimit-m.worst) + " headroom, " + r2dPct(m.worst), "19,419 of 20,000 (581 headroom, 97.1"},
	} {
		if strings.Count(md, c[0]) != 1 {
			t.Fatalf("plant anchor %q not found once", c[0])
		}
		if r2dSidecarWork(strings.Replace(md, c[0], c[1], 1), m) == nil {
			t.Fatalf("R2D-01: the check accepts the stale %q", c[1])
		}
	}
	if strings.Contains(md, "19,293") || strings.Contains(md, "8,632") || strings.Contains(md, "96.5 %") {
		t.Fatalf("R2D-01: a stale figure is still in the sidecar")
	}
	t.Logf("R2D-01 FIXED: sidecar states ntx-280 %s (%d headroom), header +63 %s, fresh worst %s (%d headroom, %s %%), chain %s / first %s; stale sentences refused",
		r34Comma(m.n280), vStorageLimit-m.n280, r34Comma(m.n280h), r34Comma(m.worst), vStorageLimit-m.worst, r2dPct(m.worst), r34Comma(m.chain), r34Comma(m.first))
}

// R2D-02 ACCEPTED (stated, SIZING pw). The gate counts credits of epochs e and e-1 as proven at the Enter: work mined
// and proven after the Post inside the commit window admits a tag that had none at the Post. Bound: Enter 70 closes
// at start + commitw, so work after the commit window admits nobody; the sidecar states the window as read at Enter.
func TestR34DAuditR2GateCountsCommitWindowWork(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "B", "other")
	base := r33LoadBlocks(t)[0]
	tg, tb := w.poolTag("A"), w.poolTag("B")
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 9))
	a := ra1xPostAt(w, sc, 810, apAns("g"), "s") // epoch 2 (810 / 400), commit window 810..830
	if w.read(sc, "w2_"+tg) != nil || w.read(sc, "w1_"+tg) != nil {
		t.Fatalf("premise: A has credits at Post")
	}
	w.at(811)
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, "no credits yet", gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	prove := func(h uint64, tag string, x byte) {
		t.Helper()
		blk := v34Block(t, base, h, v34Rep(tag, 9), tag, make([]byte, 32))
		if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "other", 0); err != nil {
			t.Fatal(err)
		}
		var later crypto.Hash
		later[0], later[1] = x, 0x6d
		if _, _, err := w.runAt(sc, later, h+1, "Work", "other", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", blk.ntx)); err != nil {
			t.Fatal(err)
		}
	}
	prove(815, tg, 0x81) // A's 9 miniblocks of block 815, mined after the Post, proven at 816
	w.at(820)
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	if w.readU(sc, w.apKey(a, "0_wc")) != 9 {
		t.Fatalf("wc %d", w.readU(sc, w.apKey(a, "0_wc")))
	}
	// bound: B's work proven after the commit window (block 832, proven at 833, epoch 2) admits B to nothing
	prove(832, tb, 0x83)
	if w.readU(sc, "w2_"+tb) != 9 {
		t.Fatalf("premise: B credits %d", w.readU(sc, "w2_"+tb))
	}
	w.at(833)
	w.mustFail(sc, "Enter", "B", apBond+w.r3pE(sc, a), nil, "commit window closed (Enter 70)", gtU("a", a), ra1xCommit(w, "B", apAns("g"), a))
	if w.readU(sc, w.apKey(a, "n")) != 1 {
		t.Fatalf("round entrants %d", w.readU(sc, w.apKey(a, "n")))
	}
	s := strings.Join(strings.Fields(r2dMD(t)), " ")
	if strings.Contains(s, "work from the last (s mod pwin) + pwin blocks") {
		t.Fatalf("R2D-02: the sidecar still states the window as work before the Post")
	}
	for _, need := range []string{"read AT THE ENTER, not at the Post", "ACCEPTED R2D-02", "TestR34DAuditR2GateCountsCommitWindowWork",
		"work can be bought after the round is public"} {
		if !strings.Contains(s, need) {
			t.Fatalf("R2D-02: sidecar lacks %q", need)
		}
	}
	t.Logf("R2D-02 ACCEPTED: posted at 810 with A at 0; A's block 815 proven at 816 admits A at 820 (wc 9); B's block 832 proven at 833 (9 credits) is refused at 833 (Enter 70); sidecar states the Enter-time window")
}

// R2D-03 ACCEPTED (stated, proof bullet). wproc has no pproc 150 epoch grace: an epoch-0 block is provable at height
// 1,000,000. Bound: those credits are epoch 0, and a round posted at any later epoch >= 2 reads only e and e-1, so the
// late proof admits nobody (the same key passes the same gate with credits of the round's own epoch).
func TestR34DAuditR2LateProofBounded(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	blk := v34Block(t, base, 150, v34Rep(tg, 9), tg, make([]byte, 32))
	if _, _, err := w.runAt(sc, blk.id, 150, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	var later crypto.Hash
	later[0], later[1] = 0x99, 0x01
	if _, _, err := w.runAt(sc, later, 1000000, "Work", "other", 20000, gtU("h", 150), gtS("hx", blk.hx), gtU("ntx", blk.ntx)); err != nil {
		t.Fatalf("late proof refused: %v", err)
	}
	if w.readU(sc, "w0_"+tg) != 9 {
		t.Fatalf("credits %d", w.readU(sc, "w0_"+tg))
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 9))
	a := ra1xPostAt(w, sc, 1000001, apAns("g"), "s") // epoch 2500: reads w2500_ and w2499_
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, "epoch-0 credits are stale", gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	nb := v34Block(t, base, 1000002, v34Rep(tg, 9), tg, make([]byte, 32))
	if _, _, err := w.runAt(sc, nb.id, 1000002, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	later[0] = 0x9a
	if _, _, err := w.runAt(sc, later, 1000003, "Work", "other", 20000, gtU("h", 1000002), gtS("hx", nb.hx), gtU("ntx", nb.ntx)); err != nil {
		t.Fatal(err)
	}
	w.at(1000004)
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	pool, err := os.ReadFile("../gametheory/contracts/r34/gt_pool_v3.bas")
	if err != nil {
		t.Fatal(err)
	}
	grace := `150 IF BLOCK_HEIGHT() >= (e + 1) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900`
	if !strings.Contains(string(pool), grace) {
		t.Fatalf("premise: gt_pool v3 grace line not found")
	}
	if src := gtCodeV3(t, v34File); strings.Contains(src, `LOAD("grace")`) {
		t.Fatalf("premise: v3.4 has a grace check")
	}
	s := strings.Join(strings.Fields(r2dMD(t)), " ")
	if strings.Contains(s, "ported verbatim apart from storage:") {
		t.Fatalf("R2D-03: the sidecar still says verbatim apart from storage")
	}
	for _, need := range []string{"pproc 150 (the epoch grace, ACCEPTED R2D-03)", "TestR34DAuditR2LateProofBounded"} {
		if !strings.Contains(s, need) {
			t.Fatalf("R2D-03: sidecar lacks %q", need)
		}
	}
	t.Logf("R2D-03 ACCEPTED: epoch-0 block 150 proven at 1,000,000 (w0_ 9) does not admit A to a round posted at 1,000,001; a block of epoch 2500 does")
}
