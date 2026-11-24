package dvm

// R34 GT-B4 (dero-game-theory-rft §7): juror bribery (P+epsilon) in gt_attest v3, measured in the DVM and compared with
// harness/gametheory/econsim.py m1_bribe_cost. D-21 NON-CONSENSUS: tests only; no contract, DVM semantics or gas change.
// gt_attest Finalize decides a challenged claim on the revealed stake-weighted majority (yes > no upholds), so a bribed
// majority flips an inflated claim. R33 W4 (r33_wb_test.go) measured gt_audit v2, where a split reveal only disputes.
// Helpers: at3Ready / atsvInstall (r34_v3_attest_service_test.go), gtWorld (r32_gametheory_test.go).

import (
	"math"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// econsimM1BribeCostSeed32 is econsim.m1_bribe_cost(M1_DEFAULTS, [300000, 200000, 100000], 200000) as recorded by the
// seed-32 run (scratchpad r34/reports/backlog-sim_econsim.json "m1_bribe"; re-run in W34-4: 216666.67).
const econsimM1BribeCostSeed32 = 216666.67

// wbBribeFormula mirrors econsim m1_bribe_cost for a GIVEN bribed set: sum ceil(w*slash/100) + pool*w/total
func wbBribeFormula(set []uint64, total, pool, slash uint64) float64 {
	c := 0.0
	for _, w := range set {
		c += float64((w*slash+99)/100) + float64(pool)*float64(w)/float64(total)
	}
	return c
}

type wbOut struct {
	status, minted uint64
	pay, cut       map[string]uint64 // per juror: DERO the SC paid; stake slashed
	claimant       uint64            // DERO the SC sent the claimant
}

// wbDispute: one inflated claim (k = 4 miniblocks the miner did not mine, b = 400000), one honest challenger, jurors
// j1 = 300000, j2 = 200000, j3 = 100000. votes[j] = 1 (yes, the bribed vote) or 0 (no, the truth); reveal[j] = false
// leaves the commit unrevealed (the failed-bribe branch: the bribed juror is slashed like an incoherent one).
func wbDispute(t *testing.T, votes map[string]uint64, reveal map[string]bool) wbOut {
	t.Helper()
	w, scid := at3Ready(t)
	stakes := map[string]uint64{"j1": 300000, "j2": 200000, "j3": 100000}
	for _, j := range []string{"j1", "j2", "j3"} {
		w.must(scid, "Stake", j, stakes[j], nil)
	}
	b := 4 * gtBond
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 996), gtU("upto", 999), gtU("k", 4))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	for _, j := range []string{"j1", "j2", "j3"} {
		w.vote(scid, 0, j, votes[j], "s"+j)
	}
	w.at(1000 + at3Window + at3Commitw + 1)
	for _, j := range []string{"j1", "j2", "j3"} {
		if reveal[j] {
			w.must(scid, "RevealVote", j, 0, nil, gtU("i", 0), gtU("vote", votes[j]), gtS("salt", "s"+j))
		}
	}
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	o := wbOut{status: w.readU(scid, "c0s"), minted: w.readU(scid, "minted"), pay: map[string]uint64{}, cut: map[string]uint64{}}
	for _, j := range []string{"j1", "j2", "j3"} {
		before := w.held(scid, crypto.ZEROHASH)
		w.must(scid, "ClaimJuror", j, 0, nil, gtU("i", 0))
		o.pay[j] = before - w.held(scid, crypto.ZEROHASH) // ClaimJuror sends only the pot share; the stake stays
		o.cut[j] = stakes[j] - w.stakeOf(scid, j)
		w.deroIs(j, o.pay[j])
	}
	for _, p := range []uint64{0, b, b + b/2} {
		if wbIs(w, "miner", p) {
			o.claimant = p
		}
	}
	at3Conserve(w, scid, "j1", "j2", "j3")
	return o
}

// wbIs reports whether name's DERO balance is exactly v (non-fatal variant of deroIs)
func wbIs(w *gtWorld, name string, v uint64) bool {
	got := r27_balance(w.t, w.s.balance_tree, w.addr[name].Compressed())
	return string(got) == string(r27_expect(w.addr[name], v+w.refund[name]))
}

// TestR34AttestJurorBriberyPE: the minimal bribed stake majority flips an inflated claim in gt_attest v3.
//
//	H  honest world: every juror votes no -> rejected, the coherent shares of pool 200000 are 100000/66666/33333.
//	G  econsim's set (largest-first, {j1, j2} = 500000 of 600000) votes yes -> upheld, 400 MAT minted.
//	M  the minimal-stake strict majority ({j1, j3} = 400000 > 300000) votes yes -> upheld, 400 MAT minted.
//	F  the failed-bribe branch: the bribed jurors commit but do not reveal -> rejected, each loses ceil(w*slash/100).
//
// Credible-commitment cost of a bribed set S = sum over S of (slash loss in F + coherent share in H): the DVM
// measurement for {j1, j2} equals econsim m1_bribe_cost (216666.67) to within the integer floor; {j1, j3} costs less.
// P+epsilon: in G and M every bribed juror EARNS more than in H (the upheld pot pays the majority), so a briber who
// only promises to cover a loss pays nothing on success.
func TestR34AttestJurorBriberyPE(t *testing.T) {
	all := map[string]bool{"j1": true, "j2": true, "j3": true}
	H := wbDispute(t, map[string]uint64{"j1": 0, "j2": 0, "j3": 0}, all)
	G := wbDispute(t, map[string]uint64{"j1": 1, "j2": 1, "j3": 0}, all)
	M := wbDispute(t, map[string]uint64{"j1": 1, "j2": 0, "j3": 1}, all)
	FG := wbDispute(t, map[string]uint64{"j1": 1, "j2": 1, "j3": 0}, map[string]bool{"j3": true})
	FM := wbDispute(t, map[string]uint64{"j1": 1, "j2": 0, "j3": 1}, map[string]bool{"j2": true})
	if H.status != 3 || H.minted != 0 || FG.status != 3 || FM.status != 3 {
		t.Fatalf("honest / failed-bribe worlds must reject: %d %d %d", H.status, FG.status, FM.status)
	}
	if G.status != 2 || G.minted != 400 || M.status != 2 || M.minted != 400 {
		t.Fatalf("bribed majorities must flip the inflated claim: G %d/%d M %d/%d", G.status, G.minted, M.status, M.minted)
	}
	if H.pay["j1"] != 100000 || H.pay["j2"] != 66666 || H.pay["j3"] != 33333 {
		t.Fatalf("honest shares %v", H.pay)
	}
	cost := func(F wbOut, set ...string) uint64 {
		var c uint64
		for _, j := range set {
			c += F.cut[j] + H.pay[j]
		}
		return c
	}
	cG, cM := cost(FG, "j1", "j2"), cost(FM, "j1", "j3")
	fG := wbBribeFormula([]uint64{300000, 200000}, 600000, 200000, 10)
	fM := wbBribeFormula([]uint64{300000, 100000}, 600000, 200000, 10)
	if math.Abs(float64(cG)-econsimM1BribeCostSeed32) >= 1 || math.Abs(float64(cG)-fG) >= 1 {
		t.Fatalf("DVM cost of econsim's set %d vs econsim %.2f / formula %.2f", cG, econsimM1BribeCostSeed32, fG)
	}
	if math.Abs(float64(cM)-fM) >= 1 || cM >= cG {
		t.Fatalf("minimal set cost %d (formula %.2f) must be below econsim's %d", cM, fM, cG)
	}
	// P+epsilon: on success each bribed juror is better off than honest, so the promised compensation is never due
	for _, c := range []struct {
		o   wbOut
		set []string
	}{{G, []string{"j1", "j2"}}, {M, []string{"j1", "j3"}}} {
		for _, j := range c.set {
			if c.o.pay[j] <= H.pay[j] || c.o.cut[j] != 0 {
				t.Fatalf("bribed %s: paid %d (honest %d), cut %d", j, c.o.pay[j], H.pay[j], c.o.cut[j])
			}
		}
	}
	// the briber's (claimant's) swing: rejected -> the SC sends the claimant 0; upheld -> b + n*b/2 and 400 MAT
	b := 4 * gtBond
	if H.claimant != 0 || G.claimant != b+b/2 || M.claimant != b+b/2 {
		t.Fatalf("claimant receipts H %d G %d M %d", H.claimant, G.claimant, M.claimant)
	}
	swing := G.claimant - H.claimant
	if swing <= cG {
		t.Fatalf("swing %d not above the paid bribe %d", swing, cG)
	}
	t.Logf("GT-B4: flip by {j1,j2} (econsim's largest-first set) costs %d if paid (econsim %.2f); by the minimal-stake majority {j1,j3} %d; P+epsilon cost 0 (bribed jurors earn G %d/%d, M %d/%d vs honest %d/%d/%d)",
		cG, econsimM1BribeCostSeed32, cM, G.pay["j1"], G.pay["j2"], M.pay["j1"], M.pay["j3"], H.pay["j1"], H.pay["j2"], H.pay["j3"])
	t.Logf("GT-B4: the claimant's swing is %d DERO + 400 MAT > every bribe price; design rule: a stake-majority override with a coherence reward is not bribery-resistant (the upheld pot pays the bribed majority), so no value may rest on a gt_attest juror override alone; new juror-style contracts use the gt_audit pattern (split reveal -> dispute -> refund, never override); econsim m1_bribe_cost (largest-first) over-states the minimal bribe by %d (%.1f%%)",
		swing, cG-cM, 100*float64(cG-cM)/float64(cG))
}
