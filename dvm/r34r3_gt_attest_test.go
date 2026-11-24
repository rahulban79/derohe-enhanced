package dvm

// R34 re-audit loop 3 fix (D-GT-41) of gametheory/contracts/gt_attest.bas. Tests only, D-21 NON-CONSENSUS: no DVM
// semantics, gas table or chain code is changed. Every test installs the CURRENT source (gtCodeV3 via atsvInstall).
//   RR2-01: a revealed tie charges BOTH sides 1:1 (claimant tf(b), every challenger tf(cb)), so a veto is never free.
//   RR2-01/RR2-03: ReClaim at g == maxrc restarts the range (deposit cb, b = cb, g = 0, rz = 1), so the cap never
//   turns an honest range into a permanent loss.
// Simulator artefact (as in r32/r33/r34): a deposit is credited to the SC without being debited from the sender, so
// deroIs(name, v) means "the SC sent name exactly v"; a party's net is (sent to it) - (deposited by it).

import (
	"fmt"
	"testing"
)

// at3r3Tie runs one revealed tie on claim g: chal challenges, j1 (yes) and the griefer's juror syb (no) commit and
// reveal the same weight; Finalize; both jurors claim. Returns the block after the reveal window.
func at3r3Tie(t *testing.T, w *gtWorld, scid [32]byte, g, h, cb uint64, honest, liar string, honestVote uint64) {
	t.Helper()
	w.must(scid, "Challenge", "chal", cb, nil, gtU("i", g))
	w.vote(scid, g, honest, honestVote, fmt.Sprintf("h%d", g))
	w.at(h + at3Window + at3Commitw) // last commit block: the liar reads c<g>w<honest> and matches it
	if w.readU(scid, fmt.Sprintf("c%dw", g)+w.raw(honest)) != w.stakeOf(scid, liar) {
		t.Fatalf("gen %d: liar stake %d does not match honest weight", g, w.stakeOf(scid, liar))
	}
	w.vote(scid, g, liar, 1-honestVote, fmt.Sprintf("l%d", g))
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", honest, 0, nil, gtU("i", g), gtU("vote", honestVote), gtS("salt", fmt.Sprintf("h%d", g)))
	w.must(scid, "RevealVote", liar, 0, nil, gtU("i", g), gtU("vote", 1-honestVote), gtS("salt", fmt.Sprintf("l%d", g)))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", g))
	w.must(scid, "ClaimJuror", honest, 0, nil, gtU("i", g))
	w.must(scid, "ClaimJuror", liar, 0, nil, gtU("i", g))
}

// RR2-01 flipped (PoC TestR34ReauditAttestTieVetoFreeForGriefer @ r34r-gt_attest-2): the griefer now pays tf(cb) on
// every revealed tie of an HONEST claim, and after generation 7 the range restarts and is minted after an unopposed
// window, so the honest miner's 1000 MAT are delayed, never lost.
func TestR34R3AttestTieVetoCostsGriefer(t *testing.T) {
	w, scid := at3Ready(t, "syb")
	b := 10 * gtBond // cb = b
	tx := at3TieForfeit(b, 10)
	Y := uint64(500000)
	w.must(scid, "Stake", "j1", Y, nil)
	w.must(scid, "Stake", "syb", Y, nil)
	h := uint64(1000)
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // honest claim
	var minerDep, minerGot, minerLoss, chalDep, chalGot uint64
	minerDep = b
	for g := uint64(0); g <= 7; g++ {
		bg := (g + 1) * b
		if w.readU(scid, fmt.Sprintf("c%db", g)) != bg || w.readU(scid, fmt.Sprintf("c%dcb", g)) != b || w.readU(scid, fmt.Sprintf("c%dg", g)) != g {
			t.Fatalf("gen %d record", g)
		}
		chalDep += b
		at3r3Tie(t, w, scid, g, h, b, "j1", "syb", 1)
		tf := at3TieForfeit(bg, 10)
		if w.readU(scid, fmt.Sprintf("c%ds", g)) != 4 || w.readU(scid, fmt.Sprintf("c%dtf", g)) != tf || w.readU(scid, fmt.Sprintf("c%dtx", g)) != tx {
			t.Fatalf("gen %d: status %d tf %d tx %d, want 4 %d %d", g, w.readU(scid, fmt.Sprintf("c%ds", g)),
				w.readU(scid, fmt.Sprintf("c%dtf", g)), w.readU(scid, fmt.Sprintf("c%dtx", g)), tf, tx)
		}
		if w.stakeOf(scid, "syb") != Y || w.stakeOf(scid, "j1") != Y {
			t.Fatalf("gen %d: juror stakes syb %d j1 %d", g, w.stakeOf(scid, "syb"), w.stakeOf(scid, "j1"))
		}
		chalGot += b - tx
		minerGot += bg - tf
		minerLoss += tf
		w.deroIs("chal", chalGot) // FIX: the griefer forfeits tf(cb) on this tie (PoC: full refund)
		w.deroIs("miner", minerGot)
		h = w.s.height + 1
		w.at(h)
		if g < 7 {
			w.must(scid, "ReClaim", "miner", bg+b, nil, gtU("i", g))
			minerDep += bg + b
		}
	}
	griefLoss := chalDep - chalGot
	if griefLoss != 8*tx || griefLoss < 8*at3TieForfeit(b, 10) {
		t.Fatalf("griefer loss %d, want 8 x tf(cb) = %d", griefLoss, 8*tx)
	}
	if got := w.readU(scid, "burned"); got != minerLoss+griefLoss {
		t.Fatalf("burned %d want %d", got, minerLoss+griefLoss)
	}
	// generation 7 is the last escalation; the range restarts instead of being lost
	w.mustFail(scid, "ReClaim", "miner", 9*b, nil, "no ninth escalation", gtU("i", 7))
	w.mustFail(scid, "Claim", "miner", b, nil, "lc still blocks a fresh Claim (no other range reopens)", gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	w.must(scid, "ReClaim", "miner", b, nil, gtU("i", 7)) // FIX: restart with b = cb (PoC: refused, MAT lost)
	minerDep += b
	if w.readU(scid, "c7rz") != 1 || w.readU(scid, "c7rc") != 8 || w.readU(scid, "c8g") != 0 || w.readU(scid, "c8b") != b ||
		w.readU(scid, "c8cb") != b || w.readU(scid, "c8f") != 990 || w.readU(scid, "c8u") != 999 || w.readU(scid, "c8k") != 10 {
		t.Fatalf("restart record wrong")
	}
	// the griefer stops (each tie costs it tf(cb)); an unopposed window mints the honest range
	w.at(h + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 8))
	minerGot += b
	w.tokenIs(scid, "miner", 1000)
	w.deroIs("miner", minerGot)
	if w.readU(scid, "minted") != 1000 || minerDep-minerGot != minerLoss {
		t.Fatalf("minted %d miner dep %d got %d loss %d", w.readU(scid, "minted"), minerDep, minerGot, minerLoss)
	}
	at3Conserve(w, scid, "j1", "syb")
	t.Logf("RR2-01 fixed: 8 revealed ties on an HONEST claim cost the griefer %d (8 x tf(cb) = %d each, burned), the miner %d; "+
		"after generation 7 ReClaim restarted the range (b = cb, g = 0) and the unopposed window minted %d MAT", griefLoss, tx, minerLoss, 1000)
}

// RA1 TieEscapeClosed kept under D-GT-41: a FALSE claimant who forces revealed ties with an equal-weight Sybil juror
// pays tf((g+1)cb) per tie, the honest challenger tf(cb): equal at g = 0, strictly more for the cheater from g = 1;
// the cheater's cumulative loss always exceeds the challenger's, and the final rejection costs it the escalated b.
func TestR34R3AttestTieEscapeClosed(t *testing.T) {
	w, scid := at3Ready(t, "syb")
	b := 10 * gtBond
	tx := at3TieForfeit(b, 10)
	W := uint64(500000)
	w.must(scid, "Stake", "j1", W, nil) // honest juror
	w.must(scid, "Stake", "syb", W, nil)
	h := uint64(1000)
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	var cheatLoss, chalLoss, minerGot, chalGot uint64
	for g := uint64(0); g <= 2; g++ {
		bg := (g + 1) * b
		at3r3Tie(t, w, scid, g, h, b, "j1", "syb", 0)
		tf := w.readU(scid, fmt.Sprintf("c%dtf", g))
		if tf != at3TieForfeit(bg, 10) || w.readU(scid, fmt.Sprintf("c%dtx", g)) != tx {
			t.Fatalf("gen %d tf %d tx %d", g, tf, w.readU(scid, fmt.Sprintf("c%dtx", g)))
		}
		if tf < tx || (g >= 1 && tf <= tx) {
			t.Fatalf("gen %d: cheater tie forfeit %d not above challenger's %d", g, tf, tx)
		}
		cheatLoss += tf
		chalLoss += tx
		minerGot += bg - tf
		chalGot += b - tx
		w.deroIs("miner", minerGot)
		w.deroIs("chal", chalGot)
		h = w.s.height + 1
		w.at(h)
		w.mustFail(scid, "ReClaim", "miner", bg, nil, "escalated bond b + cb", gtU("i", g))
		w.must(scid, "ReClaim", "miner", bg+b, nil, gtU("i", g))
	}
	if cheatLoss <= chalLoss {
		t.Fatalf("cheater lost %d <= challenger %d", cheatLoss, chalLoss)
	}
	// generation 3 (4b): the cheater stops tying -> rejected; it loses 4b, the challenger earns 2b
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 3))
	w.vote(scid, 3, "j1", 0, "r3")
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 3), gtU("vote", 0), gtS("salt", "r3"))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 3))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 3))
	w.mustFail(scid, "ClaimJuror", "syb", 0, nil, "syb did not vote on claim 3", gtU("i", 3))
	if w.readU(scid, "c3s") != 3 || w.readU(scid, "minted") != 0 {
		t.Fatalf("gen 3: status %d minted %d", w.readU(scid, "c3s"), w.readU(scid, "minted"))
	}
	chalGot += b + 4*b/2
	w.deroIs("miner", minerGot)
	w.deroIs("chal", chalGot)
	w.tokenIs(scid, "miner", 0)
	if got := w.readU(scid, "burned"); got != cheatLoss+chalLoss {
		t.Fatalf("burned %d want %d", got, cheatLoss+chalLoss)
	}
	at3Conserve(w, scid, "j1", "syb")
	t.Logf("TieEscapeClosed kept: 3 forced ties cost the cheater %d (tf(b), tf(2b), tf(3b)) vs the challenger %d (3 x tf(cb)); "+
		"the 4b rejection paid the challenger %d net; minted 0", cheatLoss, chalLoss, 4*b/2-chalLoss)
}

// RR2-03 fixed: a griefer vetoes an honest claim with no juror on every generation (zero-reveal: tf(cb) from both
// sides, 1:1). After generation 7 the range restarts; the restarted claim escalates again from 2*cb; an unopposed
// window mints. The juror-less veto chain is now a delay that the griefer pays 1:1, never a permanent loss.
func TestR34R3AttestJurorlessChainRestarts(t *testing.T) {
	w, scid := at3Ready(t)
	b := 10 * gtBond
	tf := at3TieForfeit(b, 10)
	h := uint64(1000)
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	var minerGot uint64
	for g := uint64(0); g <= 8; g++ { // 0..7 escalations, 8 = first claim after the restart
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", g))
		h += at3Window + at3Commitw + at3Revealw + 1
		w.at(h)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", g))
		if w.readU(scid, fmt.Sprintf("c%ds", g)) != 4 || w.readU(scid, fmt.Sprintf("c%dtf", g)) != tf || w.readU(scid, fmt.Sprintf("c%dtx", g)) != tf {
			t.Fatalf("gen %d: zero-reveal forfeit must be tf(cb) on both sides", g)
		}
		minerGot += w.readU(scid, fmt.Sprintf("c%db", g)) - tf
		switch {
		case g < 7:
			w.must(scid, "ReClaim", "miner", (g+2)*b, nil, gtU("i", g))
		case g == 7:
			w.mustFail(scid, "ReClaim", "miner", 9*b, nil, "cap: no ninth escalation", gtU("i", 7))
			w.mustFail(scid, "ReClaim", "miner", b-1, nil, "restart needs exactly cb", gtU("i", 7))
			w.mustFail(scid, "ReClaim", "miner", b+1, nil, "restart needs exactly cb", gtU("i", 7))
			w.mustFail(scid, "ReClaim", "other", b, nil, "restart is the claimant's only", gtU("i", 7))
			w.must(scid, "ReClaim", "miner", b, nil, gtU("i", 7))
			w.mustFail(scid, "ReClaim", "miner", b, nil, "restart once per undecided claim", gtU("i", 7))
			if w.readU(scid, "c8g") != 0 || w.readU(scid, "c8b") != b || w.readU(scid, "c7rz") != 1 {
				t.Fatalf("restart record")
			}
		case g == 8:
			w.mustFail(scid, "ReClaim", "miner", b, nil, "restarted claim escalates again (b + cb)", gtU("i", 8))
			w.must(scid, "ReClaim", "miner", 2*b, nil, gtU("i", 8))
			if w.readU(scid, "c9g") != 1 || w.readU(scid, "c9b") != 2*b {
				t.Fatalf("post-restart escalation record")
			}
			if _, ok := w.vOptU(scid, "c8rz"); ok {
				t.Fatalf("rz set on an escalation")
			}
		}
	}
	w.at(h + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 9))
	minerGot += 2 * b
	w.tokenIs(scid, "miner", 1000)
	w.deroIs("miner", minerGot)
	w.deroIs("chal", 9*(b-tf))
	if got := w.readU(scid, "burned"); got != 18*tf {
		t.Fatalf("burned %d want %d", got, 18*tf)
	}
	at3Conserve(w, scid)
	t.Logf("RR2-03 fixed: 9 juror-less vetoes burned %d from each side (1:1); generation 7 restarted the range; an unopposed window minted 1000 MAT", 9*tf)
}

// Restart guards: only an undecided claim at the cap restarts; an upheld, rejected, open or un-capped claim does not.
func TestR34R3AttestRestartGuards(t *testing.T) {
	w, scid := at3Ready(t)
	b := gtBond
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	w.mustFail(scid, "ReClaim", "miner", b, nil, "open claim", gtU("i", 0))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	w.mustFail(scid, "ReClaim", "miner", b, nil, "g = 0 < maxrc: restart deposit refused (needs b + cb)", gtU("i", 0))
	w.at(2000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 1500), gtU("upto", 1500), gtU("k", 1))
	w.at(2000 + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	w.mustFail(scid, "ReClaim", "miner", b, nil, "upheld claim", gtU("i", 1))
	if _, ok := w.vOptU(scid, "c0rz"); ok {
		t.Fatalf("rz set without a restart")
	}
	at3Conserve(w, scid)
}

// RR2-01 multi-challenger: on a revealed tie every challenger forfeits tf(cb); burned = tf(b) + n * tf(cb).
func TestR34R3AttestTieEveryChallengerPays(t *testing.T) {
	w, scid := at3Ready(t, "c2", "c3", "syb")
	b := 10 * gtBond
	tf := at3TieForfeit(b, 10)
	w.must(scid, "Stake", "j1", 400000, nil)
	w.must(scid, "Stake", "syb", 400000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	w.must(scid, "Challenge", "c2", b, nil, gtU("i", 0))
	w.must(scid, "Challenge", "c3", b, nil, gtU("i", 0))
	at3r3Tie(t, w, scid, 0, 1000, b, "j1", "syb", 1)
	for _, c := range []string{"chal", "c2", "c3"} {
		w.deroIs(c, b-tf)
	}
	w.deroIs("miner", b-tf)
	if got := w.readU(scid, "burned"); got != 4*tf {
		t.Fatalf("burned %d want %d", got, 4*tf)
	}
	at3Conserve(w, scid, "j1", "syb")
}

// Gas on the revealed-tie path at maxch = 32 (the largest loop), mainnet storage cap 20,000, with the 1:1 forfeit.
func TestR34R3AttestTieGas32(t *testing.T) {
	syb := r33Names("s", 32)
	w, scid := at3Ready(t, syb...)
	w.must(scid, "Stake", "j1", 500000000, nil)
	w.must(scid, "Stake", "j2", 500000000, nil)
	bb := 1000 * gtBond
	tf := at3TieForfeit(bb, 10)
	w.at(1000)
	w.must(scid, "Claim", "miner", bb, nil, gtU("from", 900), gtU("upto", 999), gtU("k", 1000))
	for _, s := range syb {
		w.must(scid, "Challenge", s, bb, nil, gtU("i", 0))
	}
	w.vote(scid, 0, "j1", 1, "a")
	w.vote(scid, 0, "j2", 0, "b")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "a"))
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "b"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	gc, gs, err := w.callFee(scid, "Finalize", "other", 0, 20000, gtU("i", 0))
	if err != nil || w.readU(scid, "c0s") != 4 || w.readU(scid, "c0tx") != tf {
		t.Fatalf("revealed tie at 32: %v", err)
	}
	if gc >= 10000000 || gs >= 20000 {
		t.Fatalf("gas %d/%d", gc, gs)
	}
	for _, s := range syb {
		w.deroIs(s, bb-tf)
	}
	if got := w.readU(scid, "burned"); got != 33*tf {
		t.Fatalf("burned %d want %d", got, 33*tf)
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	w.must(scid, "ClaimJuror", "j2", 0, nil, gtU("i", 0))
	at3Conserve(w, scid, append([]string{"j1", "j2"}, syb...)...)
	t.Logf("D-GT-41 revealed-tie Finalize at 32 challengers: compute %d (%.2f%% of 10M), storage %d of 20000", gc, float64(gc)/1e5, gs)
}
