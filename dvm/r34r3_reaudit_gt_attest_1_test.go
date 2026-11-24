package dvm

// R34 re-audit loop 3, independent auditor RA1, of gametheory/contracts/gt_attest.bas at r34r3-attest3 (D-GT-41).
// Tests only, D-21 NON-CONSENSUS. Every test installs the CURRENT source (gtCodeV3 via at3Ready / atsvInstall).
//   RA1-01 (low): a revealed tie on an HONEST claim costs the griefer tf(cb) but the honest claimant tf((g+1)cb);
//                 the D-GT-41 restart makes the cycle repeatable, so the griefer can keep the range un-minted for
//                 as long as it pays, at a 36:8 = 4.5:1 loss ratio against the honest miner (not 1:1).
//   RA1-02 (low, RR2-02 residual still open): 32 claimant Sybils fill every challenger slot; a rejection then costs
//                 the claimant group b/2, the honest challenger is locked out.
//   RA1-03 (info, RR2-04 residual still open): the juror commit is not bound to SCID(); a salt and index reused on two
//                 deployments discloses the vote on the second one as soon as the first is revealed.
// Simulator artefact (as in r32/r33/r34): a deposit is credited to the SC without being debited from the sender, so
// deroIs(name, v) means "the SC sent name exactly v"; a party's net is (sent to it) - (deposited by it).

import (
	"fmt"
	"testing"
)

// RA1-01: two full escalation cycles (16 revealed ties) against an HONEST claim, with the restart in between.
func TestR34R3ReauditAttest1TieGriefRatioUnbounded(t *testing.T) {
	w, scid := at3Ready(t, "syb")
	b := 10 * gtBond // cb = b = 1,000,000
	tx := at3TieForfeit(b, 10)
	Y := uint64(500000)
	w.must(scid, "Stake", "j1", Y, nil)  // the honest miner's juror
	w.must(scid, "Stake", "syb", Y, nil) // the griefer's juror, equal (public) weight
	h := uint64(1000)
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // honest claim
	var minerDep, minerGot, chalDep, chalGot uint64
	minerDep = b
	for i := uint64(0); i < 16; i++ {
		g := i % 8
		bg := (g + 1) * b
		if w.readU(scid, fmt.Sprintf("c%dg", i)) != g || w.readU(scid, fmt.Sprintf("c%db", i)) != bg {
			t.Fatalf("claim %d: g %d b %d, want %d %d", i, w.readU(scid, fmt.Sprintf("c%dg", i)), w.readU(scid, fmt.Sprintf("c%db", i)), g, bg)
		}
		chalDep += b
		at3r3Tie(t, w, scid, i, h, b, "j1", "syb", 1)
		if w.readU(scid, fmt.Sprintf("c%ds", i)) != 4 {
			t.Fatalf("claim %d not undecided", i)
		}
		chalGot += b - tx
		minerGot += bg - at3TieForfeit(bg, 10)
		w.deroIs("chal", chalGot)
		w.deroIs("miner", minerGot)
		if w.stakeOf(scid, "syb") != Y {
			t.Fatalf("griefer juror stake not returned in full")
		}
		h = w.s.height + 1
		w.at(h)
		if g < 7 {
			w.must(scid, "ReClaim", "miner", bg+b, nil, gtU("i", i))
			minerDep += bg + b
		} else {
			w.must(scid, "ReClaim", "miner", b, nil, gtU("i", i)) // D-GT-41 restart
			minerDep += b
		}
	}
	griefLoss := chalDep - chalGot
	minerLoss := minerDep - minerGot - b // b = the restart deposit of claim 16, still held (open claim)
	if griefLoss != 16*tx {
		t.Fatalf("griefer loss %d want %d", griefLoss, 16*tx)
	}
	if minerLoss != 2*36*tx {
		t.Fatalf("miner loss %d want %d", minerLoss, 72*tx)
	}
	if w.readU(scid, "minted") != 0 || w.readU(scid, "c16s") != 0 || w.readU(scid, "c16g") != 0 {
		t.Fatalf("after 16 ties: minted %d, claim 16 status %d g %d", w.readU(scid, "minted"), w.readU(scid, "c16s"), w.readU(scid, "c16g"))
	}
	if w.readU(scid, "burned") != griefLoss+minerLoss {
		t.Fatalf("burned %d want %d", w.readU(scid, "burned"), griefLoss+minerLoss)
	}
	// broken 1:1: per escalation cycle the honest miner burns 36 tf(cb), the griefer 8 tf(cb)
	if minerLoss*2 != griefLoss*9 {
		t.Fatalf("ratio miner:griefer = %d:%d, expected 9:2", minerLoss, griefLoss)
	}
	w.tokenIs(scid, "miner", 0)
	t.Logf("RA1-01: 16 revealed ties on an HONEST claim: griefer burned %d (16 x tf(cb)), honest miner burned %d (2 x 36 x tf(cb)), "+
		"ratio %.2f:1; minted 0; claim 16 (g = 0) is open, so the cycle repeats as long as the griefer pays", griefLoss, minerLoss,
		float64(minerLoss)/float64(griefLoss))
}

// RA1-02 (RR2-02 residual): 32 Sybils of the claimant take every challenger slot; the honest challenger is refused;
// the honest juror still rejects, but the claimant group loses only b/2 (its Sybils get cb + b/64 each).
func TestR34R3ReauditAttest1SlotFillResidual(t *testing.T) {
	syb := r33Names("s", 32)
	w, scid := at3Ready(t, syb...)
	b := 10 * gtBond
	w.must(scid, "Stake", "j1", 500000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	for _, s := range syb {
		w.must(scid, "Challenge", s, b, nil, gtU("i", 0))
	}
	w.mustFail(scid, "Challenge", "chal", b, nil, "all 32 slots taken by claimant Sybils", gtU("i", 0))
	w.vote(scid, 0, "j1", 0, "n")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "n"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 3 {
		t.Fatalf("not rejected")
	}
	each := b / 2 / 32
	var groupGot uint64
	for _, s := range syb {
		w.deroIs(s, b+each)
		groupGot += b + each
	}
	w.deroIs("miner", 0)
	w.deroIs("chal", 0)
	groupDep := b + 32*b
	groupLoss := groupDep - groupGot
	if groupLoss != b-32*each || groupLoss != b/2 {
		t.Fatalf("claimant group loss %d, want b/2 = %d", groupLoss, b/2)
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	at3Conserve(w, scid, "j1")
	t.Logf("RA1-02 (RR2-02 still open): 32 Sybils filled every slot, the honest challenger was refused; a rejected false claim cost the claimant group %d = b/2 instead of b", groupLoss)
}

// RA1-03 (RR2-04 residual): the commit preimage has no SCID; the same index + salt on two deployments gives the same
// hash, so revealing on deployment A discloses the still-hidden vote on deployment B.
func TestR34R3ReauditAttest1CommitNotBoundToSCID(t *testing.T) {
	w, a := at3Ready(t)
	bsc := w.atsvInstall("gt_attest.bas", "owner")
	w.must(bsc, "Freeze", "owner", 0, nil)
	b := gtBond
	for _, sc := range [][32]byte{a, bsc} {
		w.must(sc, "Stake", "j1", 500000, nil)
	}
	w.at(1000)
	for _, sc := range [][32]byte{a, bsc} {
		w.must(sc, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
		w.must(sc, "Challenge", "chal", b, nil, gtU("i", 0))
		w.vote(sc, 0, "j1", 1, "reused")
	}
	key := "c0v" + w.raw("j1")
	if w.read(a, key) != w.read(bsc, key) {
		t.Fatalf("commits differ across deployments")
	}
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(a, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "reused"))
	// an observer now has the salt from A's reveal and tests both votes against B's stored commit
	hidden := w.read(bsc, key)
	var learned = uint64(9)
	for v := uint64(0); v <= 1; v++ {
		if gtCommitVote(0, v, "reused", w.gtAuditAddr("j1")) == hidden {
			learned = v
		}
	}
	if learned != 1 {
		t.Fatalf("vote on B not disclosed (learned %d)", learned)
	}
	if _, ok := w.vOptU(bsc, "c0r"+w.raw("j1")); ok {
		t.Fatalf("B vote already revealed")
	}
	t.Logf("RA1-03 (RR2-04 still open): j1's hidden vote on deployment B was recovered (%d) from its reveal on deployment A", learned)
}
