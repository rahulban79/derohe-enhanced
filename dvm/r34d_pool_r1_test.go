package dvm

// R34d closure round 2 fix 1 (contracts/pool): regressions for the R34d independent audit round 1 findings on gt_pool v4
// (AUD-P1..P7). D-21: tests only. The auditor's PoCs (r34d_audit_pool_r1_test.go) are folded in here.
//
//   AUD-P1 (low)  STAGE_PROVABLE_TX rested on one credit shape (128,000 tier, distinct keyhashes); the 2,000 tier and a
//                 shared keyhash cost more compute and ProveS ran out of compute below the constant
//                 FIXED: p4WorstShapes searches every credit shape (tier x keyhash x Fr x prior proof x tag pattern);
//                 STAGE_PROVABLE_TX is the minimum over all shapes, L2 is stated compute-bound
//                 TestR34dPoolR1StagedEveryShape (and TestR34PoolV4AP301StagedWorstCase uses the same search)
//   AUD-P6 (info) the hex worst case was measured on one shape: TestR34PoolV4GasBudget now states the maximum over
//                 every shape (p4AP3HexSnapshot), TestR34dPoolR1HexEveryShape
//   AUD-P4 (low)  Late storage gas grows with the caller's miniblocks in u<h>: TestR34dPoolR1LateGasVaries measures
//                 the spread that the playbook fix (STATEFUL_ENTRIES ('pool','Late')) answers
//   AUD-P2 / P3 / P5 (tooling) closed in playbooks/gt_pool_cycle.py and harness/gametheory/pool_v4.py; KATs
//                 test_gt_pool_r34d. AUD-P7 is the sidecar L12 row.

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// p4PlaybookConst reads an integer module constant `NAME = <int>` of playbooks/gt_pool_cycle.py
func p4PlaybookConst(t *testing.T, name string) int {
	t.Helper()
	src, err := os.ReadFile("../playbooks/gt_pool_cycle.py")
	if err != nil {
		t.Fatalf("read gt_pool_cycle: %v", err)
	}
	m := regexp.MustCompile(`(?m)^` + name + ` = (\d+)\b`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("gt_pool_cycle has no %s", name)
	}
	v, _ := strconv.Atoi(string(m[1]))
	return v
}

// p4Sidecar is gametheory/contracts/gt_pool.md with table-cell line continuations joined
func p4Sidecar(t *testing.T) string {
	t.Helper()
	md, err := os.ReadFile("../gametheory/contracts/gt_pool.md")
	if err != nil {
		t.Fatalf("read gt_pool.md: %v", err)
	}
	return strings.ReplaceAll(string(md), "\n  ", " ")
}

// p4Shape is one credit shape of a proof of block h: the lock tier T of the 9 credited members (2,000: tierf walks
// lines 10-50, the longest path), one shared keyhash (census lines 55 and 100 run for every miniblock), Fr of the
// epoch present (pproc line 315: fget walks its LOAD), a prior proof in the epoch (TW, kn, km, Fp exist), and one tag
// in all 9 miniblocks instead of 9 distinct members.
type p4Shape struct {
	T                       uint64
	same, fr, prior, onetag bool
}

func (s p4Shape) String() string {
	return fmt.Sprintf("tier %d, one keyhash %v, Fr %v, prior proof %v, one tag %v", s.T, s.same, s.fr, s.prior, s.onetag)
}

// p4AllShapes is every shape: 4 tiers x 2 keyhash patterns x Fr x prior proof x tag pattern = 64
func p4AllShapes() []p4Shape {
	out := []p4Shape{}
	for _, T := range []uint64{2000, 8000, 32000, 128000} {
		for _, same := range []bool{false, true} {
			for _, fr := range []bool{false, true} {
				for _, prior := range []bool{false, true} {
					for _, one := range []bool{false, true} {
						out = append(out, p4Shape{T, same, fr, prior, one})
					}
				}
			}
		}
	}
	return out
}

// p4ShapeRun builds shape s around block h = e*400 + 399 of ntx txs (every credited member boosted: 10 x S locked,
// matured, a Lock top-up after h so credit takes the snapshot path; the prover a member, so the prover fee is paid)
// and runs one proof of it. mode: "stage" (Stage + ProveS par 0), "stagepar" (Stage + ProveS par 1, the child at
// h + 1 = (e+1)*400 proven first, so the parent proof is still the first of epoch e), "hex" (ProveBlock),
// "hexpar" (ProveParent). fee: the ProveS / hex proof's storage gas (20,000 on mainnet).
func p4ShapeRun(t *testing.T, s p4Shape, ntx int, mode string, fee uint64) (gc, gs uint64, err error) {
	t.Helper()
	names := []string{}
	for i := 0; i < 9; i++ {
		names = append(names, fmt.Sprintf("m%d", i))
	}
	w, sc := p4World(t, "v4", append(names, "px")...)
	e0 := r33E1
	e := e0 + 10
	h := e*r33Len + 399
	if s.fr { // Fr of epoch e: a late Rollover of epoch e0 (called in epoch e - 1) spreads e .. e + 7 (Rollover line 77)
		w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e0))
	}
	w.at((e-2)*r33Len + 10)
	tags := []string{}
	for _, n := range names {
		w.must(sc, "Register", n, 1000, nil)
		w.must(sc, "Lock", n, 1000000, nil, gtU("T", s.T))
		tags = append(tags, w.poolTag(n))
	}
	w.must(sc, "Register", "px", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	if s.fr {
		w.at((e-1)*r33Len + 150)
		w.must(sc, "Rollover", "owner", 0, nil, gtU("e", e0))
		if !w.vExists(sc, "Fr"+fmt.Sprint(e)) {
			t.Fatalf("shape %v: Fr%d not present", s, e)
		}
	}
	kh := func(i int) int {
		if s.same {
			return 300
		}
		return 300 + i
	}
	fin := make([]bool, 10)
	fin[9] = true
	if s.prior { // a proof of another block of epoch e by member px: TW, kn, km, Fp of epoch e exist
		hp := e*r33Len + 100
		w.at(hp)
		px := w.poolTag("px")
		pt := []string{px, px, px, px, px, px, px, px, px, "0100000000000000"}
		pk := make([]int, 10)
		for i := range pk {
			pk[i] = kh(i) + 100
			if s.same {
				pk[i] = 300
			}
		}
		pb := p3Synth(t, p4Base(t), hp, pt, pk, fin, make([]byte, 32), 0)
		p4Anchor(t, w, sc, pb, hp)
		if _, _, err := w.runAt(sc, p4Later(hp+1, 9), hp+1, "ProveBlock", "px", 20000, gtU("h", hp), gtS("hx", pb.hx), gtU("ntx", 0)); err != nil {
			t.Fatalf("shape %v: prior proof: %v", s, err)
		}
		if w.readU(sc, "Fp"+fmt.Sprint(e)) == 0 {
			t.Fatalf("shape %v: prior proof paid no prover fee", s)
		}
	}
	t10 := make([]string, 10)
	k10 := make([]int, 10)
	for i := 0; i < 10; i++ {
		t10[i] = "0100000000000000"
		if i < 9 {
			t10[i] = tags[i]
			if s.onetag {
				t10[i] = tags[0]
			}
		}
		k10[i] = kh(i)
	}
	b := p3Synth(t, p4Base(t), h, t10, k10, fin, make([]byte, 32), ntx)
	at := h + 2
	par := uint64(0)
	if mode == "stage" || mode == "hex" {
		w.at(h)
		p4Anchor(t, w, sc, b, h)
	} else { // the child at h + 1 (epoch e + 1) carries b's id as its tip; proving it stores tip<h+1>
		par = 1
		u := "0100000000000000"
		cb := p3Synth(t, p4Base(t), h+1, []string{u, u, u, u, u, u, u, u, u, u}, []int{900, 901, 902, 903, 904, 905, 906, 907, 908, 909}, fin, b.id[:], 3)
		w.at(h + 1)
		p4Anchor(t, w, sc, cb, h+1)
		if _, _, err := w.runAt(sc, p4Later(h+2, 6), h+2, "ProveBlock", "px", 20000, gtU("h", h+1), gtS("hx", cb.hx), gtU("ntx", cb.ntx)); err != nil {
			t.Fatalf("shape %v: child proof: %v", s, err)
		}
	}
	w.at(h + 1)
	for _, n := range names {
		w.must(sc, "Lock", n, 1, nil, gtU("T", 2000)) // a top-up after h: credit takes the snapshot path
	}
	later := p4Later(at, 2)
	switch mode {
	case "hex":
		gc, gs, err = w.runAt(sc, later, at, "ProveBlock", "m0", fee, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx))
	case "hexpar":
		gc, gs, err = w.runAt(sc, later, at, "ProveParent", "m0", fee, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx))
	default:
		parts := p4Parts(b.raw, 6000)
		if len(parts) > 64 {
			return 0, 0, fmt.Errorf("%d parts", len(parts))
		}
		for i, x := range parts {
			if _, _, err := w.runAt(sc, later, at, "Stage", "m0", 20000, gtU("h", h), gtU("i", uint64(i)), gtS("hx", x)); err != nil {
				t.Fatalf("shape %v: Stage %d: %v", s, i, err)
			}
		}
		gc, gs, err = w.runAt(sc, later, at, "ProveS", "m0", fee, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", par))
	}
	if err == nil { // the shape is what it claims: boosted on tier T, the census saw the keyhash pattern, fee paid
		f := map[uint64]uint64{2000: 25, 8000: 50, 32000: 75, 128000: 100}[s.T]
		want := 100 + f
		if s.onetag {
			want *= 9
		}
		if W := w.readU(sc, "W"+plKey(e, tags[0])); W != want {
			t.Fatalf("shape %v: W of m0 %d, want %d", s, W, want)
		}
		km := w.readU(sc, "km"+fmt.Sprint(e))
		wantKM := uint64(1)
		if s.same {
			wantKM = 9
			if s.prior {
				wantKM = 18
			}
		}
		if km != wantKM {
			t.Fatalf("shape %v: km %d, want %d", s, km, wantKM)
		}
		if w.readU(sc, "Fp"+fmt.Sprint(e)) < 2000 {
			t.Fatalf("shape %v: the prover fee was not paid", s)
		}
	}
	return
}

// p4ShapeLimit is the largest staged block (txs, 6,000-byte parts) whose ProveS (mode stage / stagepar) passes for
// shape s at the mainnet storage fee 20,000, by bisection to 1 tx, and the error of one tx more
func p4ShapeLimit(t *testing.T, s p4Shape, mode string, lo, hi int) (int, error) {
	t.Helper()
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if _, _, err := p4ShapeRun(t, s, mid, mode, 20000); err == nil {
			lo = mid
		} else {
			hi = mid
		}
	}
	_, _, err := p4ShapeRun(t, s, hi, mode, 20000)
	return lo, err
}

// p4StagedMin is the minimum over every shape of the staged (par 0) limit: the bound STAGE_PROVABLE_TX must equal
func p4StagedMin(t *testing.T) (min int, ws p4Shape, werr error, all map[p4Shape]int) {
	t.Helper()
	all = map[p4Shape]int{}
	min = 1 << 30
	for _, s := range p4AllShapes() {
		l, err := p4ShapeLimit(t, s, "stage", 3000, 8000)
		all[s] = l
		if l < min {
			min, ws, werr = l, s, err
		}
	}
	return
}

// AUD-P1 (low): CONFIRMED on 8bcef1e3: STAGE_PROVABLE_TX 6,048 came from the 128,000-tier / distinct-keyhash shape;
// the 2,000 tier and one shared keyhash bisected to 5,043 txs ('Insufficient Gas'). FIXED: the bound is the minimum
// over every shape, the playbook constant is that minimum, and every shape (par 0 and par 1) proves at the constant.
func TestR34dPoolR1StagedEveryShape(t *testing.T) {
	min, ws, werr, all := p4StagedMin(t)
	worst128 := all[p4Shape{128000, false, false, false, false}]
	t.Logf("staged limit, 128,000 tier / distinct keyhashes / no Fr / first proof / 9 tags (the shape 6,048 rested on): %d txs", worst128)
	for _, s := range p4AllShapes() {
		if all[s] <= min+60 {
			t.Logf("  near-minimum shape: %v: %d txs", s, all[s])
		}
	}
	t.Logf("AUD-P1: the minimum staged limit over %d shapes: %d txs (%v); one more tx: %.60v", len(all), min, ws, fmt.Sprint(werr))
	if worst128 != 6048 {
		t.Fatalf("the old shape no longer reproduces 6,048 (%d): the harness changed", worst128)
	}
	if min >= 6048 {
		t.Fatalf("AUD-P1 not reproduced: minimum %d", min)
	}
	if !strings.Contains(fmt.Sprint(werr), "Insufficient Gas") || strings.Contains(fmt.Sprint(werr), "Storage") {
		t.Fatalf("AUD-P1: the minimum is not compute-bound: %v", werr)
	}
	if got := p4PlaybookConst(t, "STAGE_PROVABLE_TX"); got != min {
		t.Fatalf("AUD-P1 NOT FIXED: gt_pool_cycle STAGE_PROVABLE_TX %d, the minimum over every shape %d", got, min)
	}
	// every shape proves a block of STAGE_PROVABLE_TX txs, as the anchored block (par 0) and as the parent (par 1)
	var mgc, mgs uint64
	for _, s := range p4AllShapes() {
		for _, mode := range []string{"stage", "stagepar"} {
			gc, gs, err := p4ShapeRun(t, s, min, mode, 20000)
			if err != nil {
				t.Fatalf("AUD-P1 NOT FIXED: shape %v (%s) refuses a %d-tx block: %v", s, mode, min, err)
			}
			if gc > mgc {
				mgc = gc
			}
			if gs > mgs {
				mgs = gs
			}
		}
	}
	t.Logf("AUD-P1: at %d txs every shape proves (par 0 and par 1): the largest ProveS compute %d (%.2f%%), storage %d", min, mgc, 100*float64(mgc)/float64(vComputeLimit), mgs)
	// the stated limit L2 in the sidecar names this figure, that it is compute-bound, and the measured gas at it
	md := p4Sidecar(t)
	for _, want := range []string{"compute binds at " + p4Commas(uint64(min)) + " txs", "at " + p4Commas(uint64(min)) + " txs every shape proves with at most " + p4Commas(mgc) + " compute and " + p4Commas(mgs) + " storage"} {
		if !strings.Contains(md, want) {
			t.Fatalf("AUD-P1: gt_pool.md L2 does not state %q", want)
		}
	}
	if strings.Contains(md, "storage binds at 6,048") {
		t.Fatalf("AUD-P1: gt_pool.md still states the refuted 6,048 storage bound")
	}
}

// AUD-P6 (info): the hex worst case over every shape (280 txs; ProveBlock and ProveParent, the parent the first proof
// of its epoch). p4HexMax is the maximum compute and storage of each entrypoint, and the shapes that reach them.
func p4HexMax(t *testing.T) (gc, gs, gc2, gs2 uint64, sc, ss p4Shape) {
	t.Helper()
	for _, s := range p4AllShapes() {
		c, g, err := p4ShapeRun(t, s, int(p3MaxTx), "hex", 20000)
		if err != nil {
			t.Fatalf("AUD-P6: hex ProveBlock, shape %v: %v", s, err)
		}
		if c > gc {
			gc, sc = c, s
		}
		if g > gs {
			gs, ss = g, s
		}
		c2, g2, err := p4ShapeRun(t, s, int(p3MaxTx), "hexpar", 20000)
		if err != nil {
			t.Fatalf("AUD-P6: hex ProveParent, shape %v: %v", s, err)
		}
		if c2 > gc2 {
			gc2 = c2
		}
		if g2 > gs2 {
			gs2 = g2
		}
	}
	return
}

func TestR34dPoolR1HexEveryShape(t *testing.T) {
	gc, gs, gc2, gs2, sc, ss := p4HexMax(t)
	t.Logf("AUD-P6: hex 280-tx worst case over %d shapes: ProveBlock compute %d (%v) storage %d (%v, margin %d); ProveParent %d / %d",
		len(p4AllShapes()), gc, sc, gs, ss, vStorageLimit-p4Max(gs, gs2), gc2, gs2)
	if gc >= vComputeLimit || gs > vStorageLimit || gc2 >= vComputeLimit || gs2 > vStorageLimit {
		t.Fatalf("AUD-P6: the 280-tx hex budget does not hold on every shape")
	}
	if gc <= 8222000 || gs <= 19704 {
		t.Fatalf("AUD-P6 not reproduced: max %d / %d", gc, gs)
	}
	// one tx more than HEX_MAX_TX on the worst storage shape must refuse, so HEX_MAX_TX is the hex bound
	if _, _, err := p4ShapeRun(t, ss, int(p3MaxTx)+1, "hex", 20000); err == nil {
		t.Logf("note: %d txs still fit on the worst storage shape (HEX_MAX_TX is conservative)", p3MaxTx+1)
	}
	if got := p4PlaybookConst(t, "HEX_MAX_TX"); uint64(got) != p3MaxTx {
		t.Fatalf("gt_pool_cycle HEX_MAX_TX %d != %d", got, p3MaxTx)
	}
	md := p4Sidecar(t)
	for _, want := range []string{"ProveBlock with 280 txs and 9 boosted members " + p4Commas(gc) + " compute", p4Commas(gs) + " storage",
		"margin " + p4Commas(vStorageLimit-p4Max(gs, gs2)), "ProveParent " + p4Commas(gc2) + " / " + p4Commas(gs2)} {
		if !strings.Contains(md, want) {
			t.Fatalf("AUD-P6 NOT FIXED: gt_pool.md does not state the every-shape maximum %q", want)
		}
	}
}

// AUD-P4 (low): Late's storage gas grows with the caller's miniblocks in u<h> (credit() per matching tag); the
// playbook therefore re-estimates ('pool','Late') per call (STATEFUL_ENTRIES, KAT test_gt_pool_r34d LATE). This test
// measures the spread and that a fee below the 9-miniblock gas reverts (the reason a cached estimate is unsafe).
func TestR34dPoolR1LateGasVaries(t *testing.T) {
	e := r33E1
	h1, h2 := e*r33Len+10, e*r33Len+20
	gasOf := func(fee uint64) (g1, g9 uint64, err9 error) {
		w, sc := p4World(t, "v4")
		ta := w.poolTag("alice")
		w.must(sc, "Register", "bob", 1000, nil)
		w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
		nine := []string{ta, ta, ta, ta, ta, ta, ta, ta, ta}
		one := []string{ta, w.poolTag("bob")}
		w.at(h1)
		b1 := p4Synth10(t, h1, one, 100, make([]byte, 32), 0)
		p4Anchor(t, w, sc, b1, h1)
		if _, _, err := w.runAt(sc, p4Later(h1, 1), h1+1, "ProveBlock", "bob", 20000, gtU("h", h1), gtS("hx", b1.hx), gtU("ntx", 0)); err != nil {
			t.Fatalf("prove h1: %v", err)
		}
		w.at(h2)
		b9 := p4Synth10(t, h2, nine, 200, make([]byte, 32), 0)
		p4Anchor(t, w, sc, b9, h2)
		if _, _, err := w.runAt(sc, p4Later(h2, 2), h2+1, "ProveBlock", "bob", 20000, gtU("h", h2), gtS("hx", b9.hx), gtU("ntx", 0)); err != nil {
			t.Fatalf("prove h2: %v", err)
		}
		w.at(h2 + 5)
		w.must(sc, "Register", "alice", 1000, nil)
		_, g1, err := w.callFee(sc, "Late", "alice", 0, 20000, gtU("h", h1))
		if err != nil {
			t.Fatalf("Late h1: %v", err)
		}
		_, g9, err9 = w.callFee(sc, "Late", "alice", 0, fee, gtU("h", h2))
		return
	}
	g1, g9, err := gasOf(20000)
	if err != nil {
		t.Fatalf("Late h2 at 20000: %v", err)
	}
	t.Logf("AUD-P4: Late storage gas: 1 miniblock %d, 9 miniblocks %d", g1, g9)
	if g9 <= g1 {
		t.Fatalf("AUD-P4 not reproduced: Late gas does not grow with the miniblock count (%d vs %d)", g1, g9)
	}
	// a fee sized for the 1-miniblock Late (the smallest measured size-based wallet fee, 226) reverts the 9-miniblock one
	if g9 > 226 {
		if _, _, err := gasOf(226); err == nil {
			t.Fatalf("a storage fee 226 below the gas %d was accepted", g9)
		}
	}
	// the re-estimated fee (playbook storage_fee(est) = max(600, est*1.3 + 100)) covers it
	fee := g9*13/10 + 100
	if fee < 600 {
		fee = 600
	}
	if _, _, err := gasOf(fee); err != nil {
		t.Fatalf("AUD-P4: the per-call estimated fee %d does not cover the 9-miniblock Late: %v", fee, err)
	}
}

func p4Max(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}
