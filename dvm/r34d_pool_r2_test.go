package dvm

// R34d closure round 2 fix 2 (contracts/pool): regressions and bounds for the R34d independent audit round 2 findings on
// gt_pool v4. D-21: tests only. The auditor's PoCs (r34d_audit_pool_r2_test.go, not committed) are folded in here.
//
//   R2-A (low)  L4 said "the honest prover loses only its reverted call"; for a staged proof the race loser has paid
//               every Stage part and pays a DropStage per part. No contract change can refund a Stage that was valid
//               when it executed (Stage refuses a proven h, line 40, so a part sent after the proof reverts and costs
//               only its own fee). FIXED in the sidecar (L4 restated with the staged bound) and in the tooling
//               (gt_pool_cycle.stage_stop: pr<h> and the proof window re-read before every Stage and the ProveS).
//               TestR34dPoolR2StagedRaceLossBound measures the bound and checks the sidecar states it.
//   R2-B (info) the hex worst case was measured with small epoch values; STORE gas is the value's uvarint length
//               (dvm_store.go:133). TestR34dPoolR2HexSaturatedValues measures the auditor's mainnet-sized shapes
//               and a storage-saturated shape (every value the proof STOREs at the largest length it can reach) and
//               checks the sidecar and the HEX_MAX_TX comment state both figures.
//   R2-C / R2-D / R2-E (tooling) closed in playbooks/gt_pool_cycle.py, playbooks/gt_pool_close.py and
//               harness/gametheory/pool_v4.py; KATs test_gt_pool_r34d PD7..PD11.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// p4Poke writes the uint64 value v under the string key k of the pool's storage tree (test only: it sets the
// state a long-lived mainnet pool reaches, without replaying the calls that would reach it)
func p4Poke(t *testing.T, w *gtWorld, sc crypto.Hash, k string, v uint64) {
	t.Helper()
	tr := w.s.cache[sc]
	if tr == nil {
		t.Fatalf("no SC tree for the pool")
	}
	key := DataKey{Key: Variable{Type: String, ValueString: k}}.MarshalBinaryPanic()
	if err := tr.Put(key, Variable{Type: Uint64, ValueUint64: v}.MarshalBinaryPanic()); err != nil {
		t.Fatalf("poke %s: %v", k, err)
	}
}

// p4StageFee is gt_cycle.storage_fee: the fee the playbook sets for a call of storage gas g (min(20000, max(600,
// g*13/10+100))), or 0 when g <= STORAGE_GAS_FREE 150 (the wallet's size-based fee, <= 417 measured, is used)
func p4StageFee(g uint64) uint64 {
	if g <= 150 {
		return 0
	}
	f := g*13/10 + 100
	if f < 600 {
		f = 600
	}
	if f > 20000 {
		f = 20000
	}
	return f
}

// R2-A: two members stage the same 1,000-tx block; alice proves first. bob (the race loser) has paid every Stage, his
// ProveS reverts (proven h), and his parts stay until he pays one DropStage per part. A Stage sent after the proof
// reverts (line 40), so a prover that re-reads pr<h> before each part stops paying at the first part after the proof.
func TestR34dPoolR2StagedRaceLossBound(t *testing.T) {
	w, sc := p4World(t, "v4")
	for _, n := range []string{"alice", "bob", "carol"} {
		w.must(sc, "Register", n, 1000, nil)
	}
	e := r33E1 + 2
	w.must(sc, "Fund", "sponsor", 8000000, nil, gtU("e", e))
	h := e*r33Len + 30
	b := p4Synth10(t, h, ap1Tags(w.poolTag("carol")), 0, make([]byte, 32), 1000) // 1,000 txs: above HEX_MAX_TX 280
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	parts := p4Parts(b.raw, 6000)
	at := h + 2
	var bobStage, bobStageMax uint64
	for _, who := range []string{"alice", "bob"} {
		for i, x := range parts {
			_, gs, err := w.runAt(sc, p4Later(at, byte(i)), at, "Stage", who, 20000, gtU("h", h), gtU("i", uint64(i)), gtS("hx", x))
			if err != nil {
				t.Fatalf("Stage %s %d: %v", who, i, err)
			}
			if who == "bob" {
				bobStage += gs
				bobStageMax = p4Max(bobStageMax, gs)
			}
		}
	}
	if _, _, err := w.runAt(sc, p4Later(at+1, 1), at+1, "ProveS", "alice", 20000, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", 0)); err != nil {
		t.Fatalf("alice ProveS: %v", err)
	}
	pfee := w.readU(sc, "pfee")
	_, gsB, errB := w.runAt(sc, p4Later(at+1, 2), at+1, "ProveS", "bob", 20000, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", 0))
	if errB == nil {
		t.Fatalf("bob's ProveS of a proven height passed")
	}
	// a part sent after the proof reverts (Stage line 40): the playbook's per-part pr<h> re-read stops here
	if _, _, err := w.runAt(sc, p4Later(at+2, 7), at+2, "Stage", "carol", 20000, gtU("h", h), gtU("i", 0), gtS("hx", parts[0])); err == nil {
		t.Fatalf("R2-A: a Stage of a proven height passed")
	}
	left := 0
	for i := range parts {
		if w.vExists(sc, fmt.Sprintf("x%d_%s_%d", h, w.poolTag("bob"), i)) {
			left++
		}
	}
	if left != len(parts) || bobStage < uint64(len(parts)-1)*18000 {
		t.Fatalf("R2-A not reproduced: %d parts left, Stage storage %d", left, bobStage)
	}
	var dropMax uint64
	for i := range parts {
		_, gs, err := w.runAt(sc, p4Later(at+3, byte(i)), at+3, "DropStage", "bob", 20000, gtU("h", h), gtU("i", uint64(i)))
		if err != nil {
			t.Fatalf("DropStage %d: %v", i, err)
		}
		dropMax = p4Max(dropMax, gs)
	}
	for i := range parts {
		if w.vExists(sc, fmt.Sprintf("x%d_%s_%d", h, w.poolTag("bob"), i)) {
			t.Fatalf("R2-A: part %d of the loser stays after its DropStage", i)
		}
	}
	// the bound at STAGE_PROVABLE_TX: the parts a block of that many txs needs
	nmax := len(p4Parts(p4Synth10(t, h, ap1Tags(w.poolTag("carol")), 0, make([]byte, 32), p4PlaybookConst(t, "STAGE_PROVABLE_TX")).raw, 6000))
	if nmax != 27 {
		t.Fatalf("R2-A: a %d-tx block needs %d parts (the sidecar states 27)", p4PlaybookConst(t, "STAGE_PROVABLE_TX"), nmax)
	}
	stageFee, dropFee := p4StageFee(bobStageMax), p4StageFee(dropMax)
	if stageFee != 20000 || dropFee != 994 {
		t.Fatalf("R2-A: Stage fee %d (storage %d), DropStage fee %d (storage %d): the sidecar bound states 20,000 and 994", stageFee, bobStageMax, dropFee, dropMax)
	}
	bound := uint64(nmax)*stageFee + uint64(nmax)*dropFee + 20000
	t.Logf("R2-A: %d-tx block, %d parts: the loser paid %d Stage calls (storage %d, max %d = fee %d each) + 1 reverted ProveS (storage %d) + %d DropStage (storage <= %d, fee %d each); winner's prover fee %d. At STAGE_PROVABLE_TX %d: %d parts, loss <= %d x %d + %d x %d + 1 ProveS <= 20,000 = %s atomic",
		b.ntx, len(parts), len(parts), bobStage, bobStageMax, stageFee, gsB, len(parts), dropMax, dropFee, pfee, p4PlaybookConst(t, "STAGE_PROVABLE_TX"), nmax, nmax, stageFee, nmax, dropFee, p4Commas(bound))
	md := p4Sidecar(t)
	for _, want := range []string{"the honest prover loses only its reverted call (hex and chunk proofs)",
		"a staged proof's loser pays at most n Stage fees + n DropStage fees + 1 ProveS, n <= 27 at STAGE_PROVABLE_TX",
		p4Commas(bound) + " atomic", "TestR34dPoolR2StagedRaceLossBound"} {
		if !strings.Contains(md, want) {
			t.Fatalf("R2-A NOT FIXED: gt_pool.md L4 does not state %q", want)
		}
	}
	if strings.Contains(md, "per proof at most pfee to the copier, the honest prover loses only its reverted call; per epoch") {
		t.Fatalf("R2-A NOT FIXED: gt_pool.md L4 still states the unqualified bound")
	}
}

// p2ShapeInflated is the auditor's R2-B shape: 9 locked members of tier T, `prior` earlier proofs of epoch e by other
// members on the same keyhash, a pot of `fund`; then the 280-tx hex proof (mode "hex": ProveBlock, else ProveParent),
// every member topping its lock up in the block after h (the snapshot path). sat: before the proof, every value the
// proof STOREs is set to the largest uvarint length it can reach (p4Saturate).
func p2ShapeInflated(t *testing.T, T uint64, prior int, fund uint64, mode string, sat, satW bool) (uint64, uint64, error) {
	t.Helper()
	names := []string{}
	for i := 0; i < 9; i++ {
		names = append(names, fmt.Sprintf("m%d", i))
	}
	fill := []string{}
	for i := 0; i < 9; i++ {
		fill = append(fill, fmt.Sprintf("f%d", i))
	}
	w, sc := p4World(t, "v4", append(append(names, fill...), "px")...)
	e0 := r33E1
	e := e0 + 10
	h := e*r33Len + 399
	w.must(sc, "Fund", "sponsor", fund, nil, gtU("e", e0))
	w.at((e-2)*r33Len + 10)
	tags := []string{}
	for _, n := range names {
		w.must(sc, "Register", n, 1000, nil)
		w.must(sc, "Lock", n, 1000000, nil, gtU("T", T))
		tags = append(tags, w.poolTag(n))
	}
	ftags := []string{}
	for _, n := range fill {
		w.must(sc, "Register", n, 1000, nil)
		ftags = append(ftags, w.poolTag(n))
	}
	w.must(sc, "Register", "px", 1000, nil)
	w.must(sc, "Fund", "sponsor", fund, nil, gtU("e", e))
	w.at((e-1)*r33Len + 150)
	w.must(sc, "Rollover", "owner", 0, nil, gtU("e", e0))
	fin := make([]bool, 10)
	fin[9] = true
	kh := []int{300, 300, 300, 300, 300, 300, 300, 300, 300, 300}
	for k := 0; k < prior; k++ { // earlier blocks of epoch e, mined by OTHER members, same keyhash
		hp := e*r33Len + 1 + uint64(k)
		w.at(hp)
		pb := p3Synth(t, p4Base(t), hp, append(append([]string{}, ftags...), "0100000000000000"), kh, fin, make([]byte, 32), 0)
		p4Anchor(t, w, sc, pb, hp)
		if _, _, err := w.runAt(sc, p4Later(hp+1, byte(k)), hp+1, "ProveBlock", "px", 20000, gtU("h", hp), gtS("hx", pb.hx), gtU("ntx", 0)); err != nil {
			t.Fatalf("prior proof %d: %v", k, err)
		}
	}
	t10 := append(append([]string{}, tags...), "0100000000000000")
	b := p3Synth(t, p4Base(t), h, t10, kh, fin, make([]byte, 32), int(p3MaxTx))
	if mode == "hex" {
		w.at(h)
		p4Anchor(t, w, sc, b, h)
	} else {
		u := "0100000000000000"
		cb := p3Synth(t, p4Base(t), h+1, []string{u, u, u, u, u, u, u, u, u, u}, []int{900, 901, 902, 903, 904, 905, 906, 907, 908, 909}, fin, b.id[:], 3)
		w.at(h + 1)
		p4Anchor(t, w, sc, cb, h+1)
		if _, _, err := w.runAt(sc, p4Later(h+2, 6), h+2, "ProveBlock", "px", 20000, gtU("h", h+1), gtS("hx", cb.hx), gtU("ntx", cb.ntx)); err != nil {
			t.Fatalf("child proof: %v", err)
		}
	}
	w.at(h + 1)
	for _, n := range names {
		w.must(sc, "Lock", n, 1, nil, gtU("T", 2000))
	}
	if sat {
		p4Saturate(t, w, sc, e, tags, satW)
	}
	entry := "ProveBlock"
	if mode != "hex" {
		entry = "ProveParent"
	}
	gc, gs, err := w.runAt(sc, p4Later(h+2, 2), h+2, entry, "m0", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx))
	if err == nil {
		t.Logf("  %s tier %d, %d prior blocks, fund %d, saturated %v (W %v): TW %d kn %d km %d P %d Fp %d outP %d -> compute %d storage %d",
			entry, T, prior, fund, sat, satW, w.readU(sc, fmt.Sprintf("TW%d", e)), w.readU(sc, fmt.Sprintf("kn%d", e)), w.readU(sc, fmt.Sprintf("km%d", e)),
			w.readU(sc, fmt.Sprintf("P%d", e)), w.readU(sc, fmt.Sprintf("Fp%d", e)), w.readU(sc, "outP"), gc, gs)
		if w.readU(sc, "pr"+fmt.Sprint(h)) != 1 {
			t.Fatalf("the proof did not record pr<h>")
		}
	}
	return gc, gs, err
}

// p4Saturate sets every value a proof of epoch e STOREs to the largest uvarint length it can reach in a real pool:
//
//	TW<e> (and W<e>_<tag> when satW): <= 400 blocks x 9 credited miniblocks x weight 200 = 720,000 < 2^21: 3 bytes
//	kn<e>, km<e>, k<e>_<kh> (and w<e>_<tag>): <= 3,600 credits per epoch < 2^14: 2 bytes
//	P<e>: <= 10^13 (spread line 90, the only line that raises a pot): 7 bytes
//	Fp<e>: <= pcap % of Ff + Fs + Fr, and (Ff + Fs + Fr) x pcap must not wrap uint64 (line 315): < 2^58, 9 bytes
//	outP: cumulative, any uint64: 10 bytes (set so outP + pfee is still below 2^64)
//
// The values are set just below each length's maximum, so the adds of this proof keep the length.
func p4Saturate(t *testing.T, w *gtWorld, sc crypto.Hash, e uint64, tags []string, satW bool) {
	t.Helper()
	E := fmt.Sprint(e)
	p4Poke(t, w, sc, "TW"+E, (1<<21)-1-9*200)
	p4Poke(t, w, sc, "kn"+E, (1<<14)-1-9)
	p4Poke(t, w, sc, "km"+E, (1<<14)-1-9)
	for k := range p4Vars(t, w, sc) {
		if strings.HasPrefix(k, "k"+E+"_") {
			p4Poke(t, w, sc, k, (1<<14)-1-9)
		}
	}
	if satW {
		for _, x := range tags {
			p4Poke(t, w, sc, "W"+E+"_"+x, (1<<21)-1-200)
			p4Poke(t, w, sc, "w"+E+"_"+x, (1<<14)-2)
		}
	}
	p4Poke(t, w, sc, "P"+E, 10000000000000)
	opt := func(k string) uint64 { v, _ := w.vOptU(sc, k); return v }
	pcap, pfee := w.readU(sc, "pcap"), w.readU(sc, "pfee")
	inflow := (^uint64(0)) / pcap
	ff := inflow - opt("Fs"+E) - opt("Fr"+E)
	p4Poke(t, w, sc, "Ff"+E, ff)
	p4Poke(t, w, sc, "Fp"+E, inflow*pcap/100-pfee)
	p4Poke(t, w, sc, "outP", ^uint64(0)-pfee)
}

func TestR34dPoolR2HexSaturatedValues(t *testing.T) {
	var base, worst, sat, satC uint64
	for _, mode := range []string{"hex", "hexpar"} {
		for _, T := range []uint64{2000, 8000, 32000, 128000} {
			_, g0, err := p2ShapeInflated(t, T, 0, 1000000, mode, false, false)
			if err != nil {
				t.Fatalf("base: %v", err)
			}
			base = p4Max(base, g0)
			for _, c := range []struct {
				prior int
				fund  uint64
			}{{20, 1000000}, {40, 1000000}, {40, 100000000000}} {
				_, g, err := p2ShapeInflated(t, T, c.prior, c.fund, mode, false, false)
				if err != nil {
					t.Fatalf("R2-B: %s tier %d prior %d fund %d reverts: %v", mode, T, c.prior, c.fund, err)
				}
				worst = p4Max(worst, g)
			}
			for _, sw := range []bool{false, true} {
				gc, g, err := p2ShapeInflated(t, T, 1, 1000000, mode, true, sw)
				if err != nil {
					t.Fatalf("R2-B: saturated %s tier %d (W %v) reverts: %v", mode, T, sw, err)
				}
				sat, satC = p4Max(sat, g), p4Max(satC, gc)
			}
		}
	}
	t.Logf("R2-B: 280-tx hex proof storage: small epoch values %d; mainnet-sized (20/40 earlier proofs, fund 10^11) %d (margin %d); saturated values %d (margin %d, compute <= %d)",
		base, worst, vStorageLimit-worst, sat, vStorageLimit-sat, satC)
	if worst <= 19730 {
		t.Fatalf("R2-B not reproduced: mainnet-sized worst %d <= stated 19,730", worst)
	}
	if sat > vStorageLimit || satC >= vComputeLimit || sat < worst {
		t.Fatalf("R2-B: the saturated bound %d / %d breaks the 280-tx hex budget (or is below the measured %d)", sat, satC, worst)
	}
	md := p4Sidecar(t)
	for _, want := range []string{"mainnet-sized epoch values", p4Commas(worst) + " storage (margin " + p4Commas(vStorageLimit-worst) + ")",
		"every stored value at its largest length " + p4Commas(sat) + " storage (margin " + p4Commas(vStorageLimit-sat) + ")",
		"TestR34dPoolR2HexSaturatedValues"} {
		if !strings.Contains(md, want) {
			t.Fatalf("R2-B NOT FIXED: gt_pool.md does not state %q", want)
		}
	}
	if strings.Contains(md, "ProveParent 8,598,200 / 19,730 (margin 270)") {
		t.Fatalf("R2-B NOT FIXED: gt_pool.md still states margin 270 as the worst case")
	}
	pc := p4PlaybookSrc(t)
	if !strings.Contains(pc, fmt.Sprintf("saturated %s of 20,000", p4Commas(sat))) || strings.Contains(pc, "margin 270") {
		t.Fatalf("R2-B NOT FIXED: the HEX_MAX_TX comment of gt_pool_cycle.py does not state the saturated %s", p4Commas(sat))
	}
}

// p4PlaybookSrc is playbooks/gt_pool_cycle.py
func p4PlaybookSrc(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../playbooks/gt_pool_cycle.py")
	if err != nil {
		t.Fatalf("read gt_pool_cycle: %v", err)
	}
	return string(src)
}
