package dvm

// R34 W34-4: gt_attest v3 and gt_service v3 (gametheory/contracts/gt_attest.bas, gt_service.bas; the frozen R33 sources
// stay in gametheory/contracts/r33/ and the R32/R33/R34-audit tests keep reading those through gtCode).
// D-21 NON-CONSENSUS: contract source and tests only; no DVM semantics, gas table or chain code is changed.
// Every test here installs the CURRENT source (gtCodeV3) and is the flipped counterpart of an R34 audit PoC:
//   r34_audit_gt_attest_test.go  R34-AT-01..06  -> TestR34V3Attest*
//   r34_audit_gt_service_test.go SV-01..06, SV-C1 -> TestR34V3Svc*
// plus v3 invariants (DERO conservation after every call, MAT held == staked, record = earliest commit).
// Simulator artefact (as in r32/r33): a deposit is credited to the SC without being debited from the sender, so a
// sender's balance shows what the SC SENT it (plus reverted deposits, gtWorld.refund); the SC's own balance is exact.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	mrand "math/rand"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// atsvInstall installs the CURRENT (v3) source of file.
func (w *gtWorld) atsvInstall(file, owner string) crypto.Hash {
	w.t.Helper()
	scid, gc, gs, err := gtInstallCapped(w.s, gtCodeV3(w.t, file), w.addr[owner]) // R34 D-GT-44: the chain's SCDATA and storage-gas cap
	if err != nil {
		w.t.Fatalf("install v3 %s: %v", file, err)
	}
	w.note(file+"(v3):Initialize", gc, gs)
	w.owners[scid] = file + "(v3)"
	return scid
}

// v3 gt_attest defaults (Initialize): window 200, commitw 100, revealw 100, slash 10, maxch 32
const (
	at3Window  = uint64(200)
	at3Commitw = uint64(100)
	at3Revealw = uint64(100)
)

func at3Ready(t *testing.T, extra ...string) (*gtWorld, crypto.Hash) {
	w := gtNew(t, append([]string{"owner", "miner", "chal", "j1", "j2", "j3", "other"}, extra...)...)
	w.at(100)
	scid := w.atsvInstall("gt_attest.bas", "owner")
	w.must(scid, "Freeze", "owner", 0, nil)
	return w, scid
}

// at3TieForfeit mirrors Finalize lines 258/262: ceil(x * slash / 100) without a 64-bit product (x = b on a revealed tie, cb with no reveal)
func at3TieForfeit(b, slash uint64) uint64 { return b/100*slash + (b%100*slash+99)/100 }

// at3Conserve: with every dispute settled and every juror claimed, the SC holds exactly treasury + burned + free stakes
func at3Conserve(w *gtWorld, scid crypto.Hash, names ...string) {
	w.t.Helper()
	sum := w.readU(scid, "treasury") + w.readU(scid, "burned")
	for _, n := range names {
		if v, ok := w.vOptU(scid, "st"+w.raw(n)); ok {
			sum += v
		}
	}
	if got := w.held(scid, crypto.ZEROHASH); got != sum {
		w.t.Fatalf("v3 attest holds %d, treasury + burned + stakes = %d", got, sum)
	}
}

// R34-AT-01 flipped: an undecided dispute (no juror, or a tie) is no longer a free veto. The claimant and every
// challenger forfeit tf = ceil(b*slash/100), which is burned; the claimant may ReClaim the same range once per
// undecided claim, so the honest miner's MAT is delayed, not lost; lc is untouched (no other range reopens).
func TestR34V3AttestFreeVetoCostly(t *testing.T) {
	w, scid := at3Ready(t)
	b := 10 * gtBond
	tf := at3TieForfeit(b, 10)
	// A: no juror
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	w.at(1000 + at3Window) // the last block a challenge is accepted
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if s, m := w.readU(scid, "c0s"), w.readU(scid, "minted"); s != 4 || m != 0 {
		t.Fatalf("status %d minted %d, want 4 and 0", s, m)
	}
	w.deroIs("chal", b-tf)  // the griefer pays tf (it used to get b back)
	w.deroIs("miner", b-tf) // the claimant pays tf too (symmetric: a false claimant cannot retry for free either)
	if got := w.readU(scid, "burned"); got != 2*tf {
		t.Fatalf("burned %d, want %d", got, 2*tf)
	}
	w.heldIs(scid, 2*tf, "only the burned forfeits stay")
	// ReClaim: only the claimant, only with the bond, only once; Claim of the range stays refused (lc)
	w.mustFail(scid, "ReClaim", "other", b, nil, "not the claimant", gtU("i", 0))
	w.mustFail(scid, "ReClaim", "miner", b, nil, "RA1: bond must be b + cb", gtU("i", 0))
	w.mustFail(scid, "ReClaim", "miner", 2*b-1, nil, "RA1: bond must be b + cb", gtU("i", 0))
	w.mustFail(scid, "Claim", "miner", b, nil, "lc unchanged", gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	h1 := w.s.height
	w.must(scid, "ReClaim", "miner", 2*b, nil, gtU("i", 0))
	w.mustFail(scid, "ReClaim", "miner", 2*b, nil, "once per undecided claim", gtU("i", 0))
	if w.readU(scid, "c0rc") != 1 || w.readU(scid, "c1f") != 990 || w.readU(scid, "c1u") != 999 || w.readU(scid, "c1k") != 10 ||
		w.readU(scid, "c1h") != h1 || w.readU(scid, "lc"+w.raw("miner")) != 999 ||
		w.readU(scid, "c1b") != 2*b || w.readU(scid, "c1cb") != b || w.readU(scid, "c1g") != 1 {
		t.Fatalf("ReClaim record wrong")
	}
	w.mustFail(scid, "ReClaim", "miner", 3*b, nil, "claim 1 is not undecided", gtU("i", 1))
	w.at(h1 + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	w.tokenIs(scid, "miner", 1000) // the honest miner gets its 10 miniblocks x 100 MAT after all
	w.deroIs("miner", b-tf+2*b)
	// B: revealed tie (the claimant's j1 = Y yes, the griefer's j2 = Y no). RA1: only the claimant forfeits tf (burned,
	// so the griefer earns nothing); the challenger is refunded in full.
	w.must(scid, "Stake", "j1", 300000, nil)
	w.at(3000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 2990), gtU("upto", 2999), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 2))
	w.vote(scid, 2, "j1", 1, "defend")
	Y := w.readU(scid, "c2w"+w.raw("j1"))
	w.must(scid, "Stake", "j2", Y, nil)
	w.vote(scid, 2, "j2", 0, "veto")
	w.at(3000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 2), gtU("vote", 1), gtS("salt", "defend"))
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 2), gtU("vote", 0), gtS("salt", "veto"))
	w.at(3000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 2))
	if w.readU(scid, "c2s") != 4 || w.readU(scid, "c2tf") != tf {
		t.Fatalf("tie: status %d tf %d", w.readU(scid, "c2s"), w.readU(scid, "c2tf"))
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 2))
	w.must(scid, "ClaimJuror", "j2", 0, nil, gtU("i", 2))
	if w.readU(scid, "c2tx") != tf || w.readU(scid, "burned") != 4*tf { // D-GT-41: both sides 1:1
		t.Fatalf("revealed tie: tx %d burned %d", w.readU(scid, "c2tx"), w.readU(scid, "burned"))
	}
	w.deroIs("chal", b-tf+b-tf)
	w.deroIs("miner", b-tf+2*b+b-tf)
	at3Conserve(w, scid, "j1", "j2", "j3")
	t.Logf("R34-AT-01 v3: each undecided veto costs the griefer tf = %d (%d%% of b = %d), burned; the vetoed range was re-claimed and minted %d MAT", tf, 10, b, 1000)
}

// R34-AT-02 flipped: maxch = 32. Eight Sybils no longer shut an honest challenger out; 31 Sybils + 1 honest fill the
// slots and the 33rd is refused. Finalize at 32 challengers stays far inside the 10M compute limit on both loops.
func TestR34V3AttestSlotFill32(t *testing.T) {
	syb := r33Names("s", 32)
	w, scid := at3Ready(t, syb...)
	w.must(scid, "Stake", "j1", 100000, nil)
	b := gtBond
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1)) // false claim
	for _, s := range syb[:8] {
		w.must(scid, "Challenge", s, b, nil, gtU("i", 0))
	}
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0)) // R33 refused this (slot 9)
	for _, s := range syb[8:31] {
		w.must(scid, "Challenge", s, b, nil, gtU("i", 0))
	}
	w.mustFail(scid, "Challenge", syb[31], b, nil, "33rd challenger", gtU("i", 0))
	w.vote(scid, 0, "j1", 0, "honest")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "honest"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	gc, gs, err := w.callFee(scid, "Finalize", "other", 0, 20000, gtU("i", 0))
	if err != nil || w.readU(scid, "c0s") != 3 {
		t.Fatalf("rejected Finalize: %v status %d", err, w.readU(scid, "c0s"))
	}
	each := b / 2 / 32
	w.deroIs("chal", b+each)
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	// tie path with 32 challengers (no juror)
	w.at(2000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 1999), gtU("upto", 1999), gtU("k", 1))
	for _, s := range append(append([]string{}, syb[:31]...), "chal") {
		w.must(scid, "Challenge", s, b, nil, gtU("i", 1))
	}
	w.at(2000 + at3Window + at3Commitw + at3Revealw + 1)
	gc2, gs2, err := w.callFee(scid, "Finalize", "other", 0, 20000, gtU("i", 1))
	if err != nil || w.readU(scid, "c1s") != 4 {
		t.Fatalf("tie Finalize: %v", err)
	}
	if gc >= vComputeLimit/2 || gc2 >= vComputeLimit/2 || gs >= vStorageLimit || gs2 >= vStorageLimit {
		t.Fatalf("Finalize at 32 challengers: rejected %d/%d tie %d/%d", gc, gs, gc2, gs2)
	}
	at3Conserve(w, scid, "j1")
	t.Logf("R34-AT-02 v3: honest challenger admitted after 8 Sybils; 32 slots; Finalize(32) compute rejected %d tie %d (%.1f%% / %.1f%% of 10M), storage %d / %d",
		gc, gc2, float64(gc)/1e5, float64(gc2)/1e5, gs, gs2)
}

// R34-AT-03 flipped: SetParams refuses window < 200, commitw < 50, revealw < 50 and slash 0; the Initialize defaults
// (200/100/100) satisfy the floor and Freeze re-checks it (every other v3 test freezes on the defaults, at3Ready). The R33 PoC (window 1, 100,000 MAT 2 blocks later) reverts.
func TestR34V3AttestWindowFloor(t *testing.T) {
	w := gtNew(t, "owner", "miner", "other")
	w.at(100)
	scid := w.atsvInstall("gt_attest.bas", "owner")
	if w.readU(scid, "window") != 200 || w.readU(scid, "commitw") != 100 || w.readU(scid, "revealw") != 100 || w.readU(scid, "maxch") != 32 {
		t.Fatalf("v3 defaults")
	}
	p := func(window, commitw, revealw, slash uint64) []rpc.Argument {
		return []rpc.Argument{gtU("bond", 1), gtU("reward", 1000000), gtU("window", window), gtU("commitw", commitw),
			gtU("revealw", revealw), gtU("maxmb", 100), gtU("slash", slash), gtU("minstake", 1)}
	}
	for _, c := range [][4]uint64{{1, 1, 1, 1}, {199, 50, 50, 1}, {200, 49, 50, 1}, {200, 50, 49, 1}, {200, 50, 50, 0}} {
		w.mustFail(scid, "SetParams", "owner", 0, nil, fmt.Sprintf("floor %v", c), p(c[0], c[1], c[2], c[3])...)
	}
	w.must(scid, "SetParams", "owner", 0, nil, p(200, 50, 50, 1)...)
	w.must(scid, "Freeze", "owner", 0, nil)
	w.at(2000)
	k := uint64(1000 * 100)
	w.must(scid, "Claim", "miner", k, nil, gtU("from", 0), gtU("upto", 999), gtU("k", k))
	w.at(2002)
	w.mustFail(scid, "Finalize", "other", 0, nil, "the R33 PoC minted here", gtU("i", 0))
	w.at(2200)
	w.mustFail(scid, "Finalize", "other", 0, nil, "inside the 200-block window", gtU("i", 0))
	w.at(2201)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	t.Logf("R34-AT-03 v3: window/commitw/revealw floors 200/50/50 enforced in SetParams and Freeze; slash >= 1")
}

// R34-AT-04 flipped: CommitVote escrows min(st, maxstake); no vote weighs more than maxstake.
func TestR34V3AttestMaxstakeCap(t *testing.T) {
	w, scid := at3Ready(t)
	M := uint64(1000000000)
	w.must(scid, "Stake", "j1", M, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 0))
	w.vote(scid, 0, "j1", 1, "a")
	w.must(scid, "Stake", "j1", M, nil)
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "a"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	if st := w.stakeOf(scid, "j1"); st != 2*M {
		t.Fatalf("st %d", st)
	}
	w.at(2000)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 1999), gtU("upto", 1999), gtU("k", 1))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 1))
	w.vote(scid, 1, "j1", 1, "b")
	if wt, st := w.readU(scid, "c1w"+w.raw("j1")), w.stakeOf(scid, "j1"); wt != M || st != M {
		t.Fatalf("weight %d (want %d), free stake %d (want %d)", wt, M, st, M)
	}
	t.Logf("R34-AT-04 v3: free stake 2*maxstake votes with weight maxstake = %d; the rest stays free", M)
}

// R34-AT-05 flipped: the owner returns a foreign asset; never more than held, never DERO, never the SC's own MAT.
func TestR34V3AttestSweepAsset(t *testing.T) {
	w, scid := at3Ready(t)
	tok := crypto.Hash{0x34, 0xa7}
	w.must(scid, "Stake", "j1", 100000, map[crypto.Hash]uint64{tok: 777})
	w.at(1000)
	w.must(scid, "Claim", "miner", gtBond, map[crypto.Hash]uint64{tok: 1000}, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	w.at(1000 + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, map[crypto.Hash]uint64{tok: 5}, gtU("i", 0))
	if got := w.held(scid, tok); got != 1782 {
		t.Fatalf("held %d", got)
	}
	th := hex.EncodeToString(tok[:])
	w.mustFail(scid, "SweepAsset", "other", 0, nil, "owner only", gtS("scidhex", th), gtU("amount", 1782))
	w.mustFail(scid, "SweepAsset", "owner", 0, nil, "over-send", gtS("scidhex", th), gtU("amount", 1783))
	w.mustFail(scid, "SweepAsset", "owner", 0, nil, "never DERO", gtS("scidhex", hex.EncodeToString(crypto.ZEROHASH[:])), gtU("amount", 1))
	w.mustFail(scid, "SweepAsset", "owner", 0, nil, "never MAT (would mint without bound)", gtS("scidhex", hex.EncodeToString(scid[:])), gtU("amount", 1000000))
	w.mustFail(scid, "SweepAsset", "owner", 1, nil, "no deposit", gtS("scidhex", th), gtU("amount", 1782))
	w.must(scid, "SweepAsset", "owner", 0, nil, gtS("scidhex", th), gtU("amount", 1782))
	if got := w.held(scid, tok); got != 0 {
		t.Fatalf("held %d after the sweep", got)
	}
	if w.readU(scid, "minted") != 100 {
		t.Fatalf("minted %d", w.readU(scid, "minted"))
	}
	at3Conserve(w, scid, "j1")
	t.Logf("R34-AT-05 v3: 1782 foreign units returned by SweepAsset; DERO and MAT refused")
}

// R34-AT-06: the dead c<i>vh store is gone; a challenge at the last possible height (h + window) leaves jurors exactly
// commitw (>= 50 by the floor) blocks: the commit deadline h + window + commitw = that challenge + commitw.
func TestR34V3AttestLateChallengeCommitWindow(t *testing.T) {
	w, scid := at3Ready(t)
	w.must(scid, "Stake", "j1", 100000, nil)
	w.must(scid, "Stake", "j2", 100000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	w.at(1000 + at3Window)
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 0))
	if w.vExists(scid, "c0vh") {
		t.Fatalf("c0vh still stored")
	}
	w.at(1000 + at3Window + at3Commitw)
	w.vote(scid, 0, "j1", 0, "in")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.mustFail(scid, "CommitVote", "j2", 0, nil, "after the commit window", gtU("i", 0), gtS("h", gtCommitVote(0, 0, "late", w.gtAuditAddr("j2"))))
	t.Logf("R34-AT-06 v3: a challenge at h+window leaves %d commit blocks (floor 50); vh not stored", at3Commitw)
}

// v3 invariant: all three outcomes with coherent, incoherent and unrevealed jurors; after every juror is settled the
// SC holds exactly treasury + burned + free stakes, MAT minted only on the unchallenged and upheld claims.
func TestR34V3AttestOutcomesConserve(t *testing.T) {
	w, scid := at3Ready(t)
	for _, j := range []string{"j1", "j2", "j3"} {
		w.must(scid, "Stake", j, 900000, nil)
	}
	b := 3 * gtBond
	type vt struct {
		n    string
		v    uint64
		show bool
	}
	run := func(i, h uint64, votes []vt, want uint64) {
		t.Helper()
		w.at(h)
		w.must(scid, "Claim", "miner", b, nil, gtU("from", h-5), gtU("upto", h-3), gtU("k", 3))
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", i))
		w.must(scid, "Challenge", "other", b, nil, gtU("i", i))
		for _, x := range votes {
			w.vote(scid, i, x.n, x.v, "s"+x.n)
		}
		w.at(h + at3Window + at3Commitw + 1)
		for _, x := range votes {
			if x.show {
				w.must(scid, "RevealVote", x.n, 0, nil, gtU("i", i), gtU("vote", x.v), gtS("salt", "s"+x.n))
			}
		}
		w.at(h + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "owner", 0, nil, gtU("i", i))
		if s := w.readU(scid, fmt.Sprintf("c%ds", i)); s != want {
			t.Fatalf("claim %d status %d want %d", i, s, want)
		}
		for _, x := range votes {
			w.must(scid, "ClaimJuror", x.n, 0, nil, gtU("i", i))
		}
		at3Conserve(w, scid, "j1", "j2", "j3")
	}
	run(0, 1000, []vt{{"j1", 1, true}, {"j2", 1, true}, {"j3", 0, true}}, 2)  // upheld
	run(1, 2000, []vt{{"j1", 0, true}, {"j2", 1, true}, {"j3", 0, false}}, 4) // tie (j3 unrevealed, slashed)
	run(2, 3000, []vt{{"j1", 0, true}, {"j2", 0, true}, {"j3", 1, true}}, 3)  // rejected
	if m := w.readU(scid, "minted"); m != 300 {
		t.Fatalf("minted %d", m)
	}
	t.Logf("v3 attest outcomes: held == treasury %d + burned %d + stakes after upheld/tie/rejected", w.readU(scid, "treasury"), w.readU(scid, "burned"))
}

// v3 access: the new entrypoints refuse an anonymous signer; the R33 refusals still hold.
func TestR34V3AttestAnon(t *testing.T) {
	w, scid := at3Ready(t)
	w.at(1000)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	for _, c := range []struct {
		e    string
		args []rpc.Argument
	}{
		{"Stake", nil}, {"Claim", []rpc.Argument{gtU("from", 995), gtU("upto", 995), gtU("k", 1)}}, {"Challenge", []rpc.Argument{gtU("i", 0)}},
		{"ReClaim", []rpc.Argument{gtU("i", 0)}}, {"SweepAsset", []rpc.Argument{gtS("scidhex", "34a7000000000000000000000000000000000000000000000000000000000000"), gtU("amount", 1)}},
		{"Unstake", []rpc.Argument{gtU("amount", 1)}}, {"WithdrawTreasury", []rpc.Argument{gtU("amount", 1)}}, {"Initialize", nil},
		{"SetParams", []rpc.Argument{gtU("bond", 1), gtU("reward", 1), gtU("window", 200), gtU("commitw", 50), gtU("revealw", 50), gtU("maxmb", 1), gtU("slash", 1), gtU("minstake", 1)}},
	} {
		before := w.held(scid, crypto.ZEROHASH)
		if err := w.callAnon(scid, c.e, 0, c.args...); err == nil {
			t.Fatalf("anonymous %s succeeded", c.e)
		}
		if w.held(scid, crypto.ZEROHASH) != before {
			t.Fatalf("anonymous %s moved the balance", c.e)
		}
	}
}

// ---------------------------------------------------------------- gt_service v3

type sv3 struct {
	w       *gtWorld
	mat, sc crypto.Hash
	nmat    uint64 // gt_attest claims made (MAT earn)
	maxE    uint64
}

// sv3Start: gt_attest v3 (the MAT) and gt_service v3 installed at 100 by owner; SetMAT done, not frozen
func sv3Start(t *testing.T, names ...string) *sv3 {
	w := gtNew(t, append([]string{"owner", "miner", "x"}, names...)...)
	w.at(100)
	mat := w.atsvInstall("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	sc := w.atsvInstall("gt_service.bas", "owner")
	w.must(sc, "SetMAT", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(mat[:])))
	return &sv3{w: w, mat: mat, sc: sc}
}

// earn: name gets 100 MAT through an honest unchallenged v3 claim made at the current height h (final at h+201)
func (r *sv3) earn(name string) {
	h := r.w.s.height
	r.w.must(r.mat, "Claim", name, gtBond, nil, gtU("from", h-1), gtU("upto", h-1), gtU("k", 1))
	r.nmat++
}
func (r *sv3) finalizeEarn(i uint64) { r.w.must(r.mat, "Finalize", "x", 0, nil, gtU("i", i)) }

func sv3H(doc, addr, salt string) string {
	h := sha256.Sum256([]byte(doc + ":" + addr + ":" + salt))
	return hex.EncodeToString(h[:])
}

func (r *sv3) commit(name, doc, salt string) {
	r.w.t.Helper()
	r.w.must(r.sc, "Commit", name, r.w.readU(r.sc, "fee"), nil, gtS("h", sv3H(doc, r.w.gtAuditAddr(name), salt)))
}
func (r *sv3) reveal(name, doc, salt string) error {
	r.w.t.Helper()
	return r.w.call(r.sc, "Notarize", name, 0, nil, gtS("doc", doc), gtS("salt", salt))
}

// check: DERO held == treasury + open pools (svLiab: W == 0 pools in full, unfinished W > 0 pools P - Q)
func (r *sv3) check() {
	r.w.t.Helper()
	e := r.w.s.height/r.w.readU(r.sc, "epoch") + 1
	if e > r.maxE {
		r.maxE = e
	}
	if got, want := r.w.held(r.sc, crypto.ZEROHASH), svLiab(r.w, r.sc, r.maxE); got != want {
		r.w.t.Fatalf("v3 service holds %d, liabilities %d", got, want)
	}
}

// SV-01 / GT-B6 flipped: a copier who sees the victim's Notarize(doc, salt) in the mempool can only commit after it,
// so even when its own reveal lands first, the victim's strictly earlier commit takes the record; a copied commit
// cannot be revealed by the copier (h binds ADDRESS_STRING(SIGNER())) and does not block the victim (keyed per signer).
func TestR34V3SvcFrontRunAttribution(t *testing.T) {
	r := sv3Start(t, "victim", "copier")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	doc := "4d2f0c9a1e7b3f5d8c6a2b4e9f1d3c5a7b9e2d4f6a8c1e3b5d7f9a2c4e6b8d0f"
	w.at(200)
	hv := sv3H(doc, w.gtAuditAddr("victim"), "pepper")
	w.must(r.sc, "Commit", "copier", 1000, nil, gtS("h", hv)) // a copy of the victim's commit (seen in the mempool)
	r.commit("victim", doc, "pepper")                         // not blocked: commits are keyed per signer
	if err := r.reveal("victim", doc, "pepper"); err == nil {
		t.Fatalf("reveal in the commit block accepted")
	}
	w.at(201) // the victim broadcasts Notarize(doc, "pepper"); the copier sees doc and races with its own commit
	if err := r.reveal("copier", doc, "pepper"); err == nil {
		t.Fatalf("the copier revealed the victim's commit")
	}
	r.commit("copier", doc, "mine")
	w.at(202)
	if err := r.reveal("copier", doc, "mine"); err != nil { // the copier is mined first
		t.Fatalf("copier reveal: %v", err)
	}
	if w.read(r.sc, "by"+doc) != w.raw("copier") || w.readU(r.sc, "d"+doc) != 201 {
		t.Fatalf("interim record")
	}
	if err := r.reveal("victim", doc, "pepper"); err != nil { // the victim's reveal lands later
		t.Fatalf("victim reveal: %v", err)
	}
	if w.read(r.sc, "by"+doc) != w.raw("victim") || w.readU(r.sc, "d"+doc) != 200 || w.readU(r.sc, "ndocs") != 1 {
		t.Fatalf("by<doc> = %x d = %d, want the victim at its commit height 200", w.read(r.sc, "by"+doc), w.readU(r.sc, "d"+doc))
	}
	if err := r.reveal("copier", doc, "mine"); err == nil {
		t.Fatalf("a later commit overrode the earlier one")
	}
	// the reveal window: rw = 200 blocks after the commit
	w.at(300)
	r.commit("victim", "late-doc", "s")
	w.at(501)
	if err := r.reveal("victim", "late-doc", "s"); err == nil {
		t.Fatalf("reveal after rw accepted")
	}
	w.mustFail(r.sc, "Notarize", "victim", 1, nil, "no deposit", gtS("doc", doc), gtS("salt", "pepper"))
	w.mustFail(r.sc, "Commit", "victim", 999, nil, "fee", gtS("h", sv3H("z", w.gtAuditAddr("victim"), "z")))
	w.mustFail(r.sc, "Commit", "victim", 1000, nil, "h is 64 hex", gtS("h", "abc"))
	r.check()
	t.Logf("SV-01 v3: the record names the victim (commit 200) although the copier's reveal (commit 201) landed first")
}

// SV-02 flipped: StakeMAT needs Freeze, and SetMAT is refused after Freeze, so mat never changes under a stake.
func TestR34V3SvcSetMATSwap(t *testing.T) {
	r := sv3Start(t, "u1")
	w := r.w
	w.at(1000)
	r.earn("u1")
	w.at(1000 + at3Window + 1)
	r.finalizeEarn(0)
	w.mustFail(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 100}, "SV-02: not frozen")
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.mustFail(r.sc, "SetMAT", "owner", 0, nil, "frozen", gtS("scidhex", hex.EncodeToString(r.sc[:])))
	w.must(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 100})
	w.at(1300)
	w.must(r.sc, "UnstakeMAT", "u1", 0, nil, gtU("amount", 100))
	if w.held(r.sc, r.mat) != 0 || w.readU(r.sc, "ms"+w.raw("u1")) != 0 {
		t.Fatalf("stake not returned")
	}
	t.Logf("SV-02 v3: StakeMAT before Freeze refused; u1 staked and unstaked its own 100 MAT")
}

// SV-03 flipped: minmat >= 1; a zero stake never carries the boost.
func TestR34V3SvcMinmatFloor(t *testing.T) {
	r := sv3Start(t, "u1", "u2")
	w := r.w
	sp := func(minmat uint64) []rpc.Argument { return svParams(1000, 50, 100, 100, minmat) }
	w.mustFail(r.sc, "SetParams", "owner", 0, nil, "SV-03: minmat 0", sp(0)...)
	w.must(r.sc, "SetParams", "owner", 0, nil, sp(1)...)
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(1000)
	r.earn("u1")
	w.at(1201)
	r.finalizeEarn(0)
	w.must(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 1})
	w.at(1300)
	w.must(r.sc, "UnstakeMAT", "u1", 0, nil, gtU("amount", 1))
	w.at(1400)
	r.commit("u1", "zero-stake", "a")
	r.commit("u2", "no-stake", "b")
	if a, b := w.readU(r.sc, "w14:"+w.raw("u1")), w.readU(r.sc, "w14:"+w.raw("u2")); a != 1000 || b != 1000 {
		t.Fatalf("weights %d %d, want 1000 1000", a, b)
	}
	r.check()
	t.Logf("SV-03 v3: minmat 0 refused; after unstaking, u1's weight is the plain fee")
}

// SV-04 flipped: MAT is refused by every entrypoint except StakeMAT; another asset can be returned by the owner.
func TestR34V3SvcStrayAssets(t *testing.T) {
	r := sv3Start(t, "u1")
	w := r.w
	tok := crypto.Hash{0x51, 0x04}
	w.at(1000)
	r.earn("u1")
	r.earn("owner") // the simulator can only revert an asset deposit to a holder of that asset
	w.at(1201)
	r.finalizeEarn(0)
	r.finalizeEarn(1)
	w.mustFail(r.sc, "Freeze", "owner", 0, map[crypto.Hash]uint64{r.mat: 1}, "MAT on Freeze")
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(1300)
	m := func(v uint64) map[crypto.Hash]uint64 { return map[crypto.Hash]uint64{r.mat: v} }
	w.mustFail(r.sc, "Commit", "u1", 1000, m(40), "MAT on Commit", gtS("h", sv3H("a", w.gtAuditAddr("u1"), "s")))
	w.must(r.sc, "Commit", "u1", 1000, map[crypto.Hash]uint64{tok: 9}, gtS("h", sv3H("a", w.gtAuditAddr("u1"), "s")))
	w.at(1301)
	w.mustFail(r.sc, "Notarize", "u1", 0, m(1), "MAT on Notarize", gtS("doc", "a"), gtS("salt", "s"))
	w.must(r.sc, "Notarize", "u1", 0, nil, gtS("doc", "a"), gtS("salt", "s"))
	w.mustFail(r.sc, "Sponsor", "u1", 500, m(30), "MAT on Sponsor")
	w.at(1400)
	w.mustFail(r.sc, "ClaimRebate", "u1", 0, m(20), "MAT on ClaimRebate", gtU("e", 13))
	w.must(r.sc, "ClaimRebate", "u1", 0, nil, gtU("e", 13))
	w.mustFail(r.sc, "WithdrawTreasury", "owner", 0, m(10), "MAT on WithdrawTreasury", gtU("amount", 1))
	if got := w.held(r.sc, r.mat); got != 0 {
		t.Fatalf("SC holds %d MAT", got)
	}
	th := hex.EncodeToString(tok[:])
	w.mustFail(r.sc, "SweepAsset", "u1", 0, nil, "owner only", gtS("scidhex", th), gtU("amount", 9))
	w.must(r.sc, "StakeMAT", "u1", 0, m(100)) // the SC now holds 100 MAT, all of it u1's stake
	w.mustFail(r.sc, "SweepAsset", "owner", 0, nil, "never the staked MAT", gtS("scidhex", hex.EncodeToString(r.mat[:])), gtU("amount", 1))
	if got := w.held(r.sc, r.mat); got != 100 {
		t.Fatalf("SC holds %d MAT, want u1's 100", got)
	}
	w.mustFail(r.sc, "SweepAsset", "owner", 0, nil, "never DERO", gtS("scidhex", hex.EncodeToString(crypto.ZEROHASH[:])), gtU("amount", 1))
	w.mustFail(r.sc, "SweepAsset", "owner", 0, nil, "over-send", gtS("scidhex", th), gtU("amount", 10))
	w.must(r.sc, "SweepAsset", "owner", 0, nil, gtS("scidhex", th), gtU("amount", 9))
	if got := w.held(r.sc, tok); got != 0 {
		t.Fatalf("foreign held %d", got)
	}
	r.check()
	t.Logf("SV-04 v3: MAT refused on 7 entrypoints; 9 foreign units returned; DERO and MAT refused by SweepAsset")
}

// SV-05 flipped: the claim window is max(10 epochs, 4800 blocks) after the epoch ends, even with epoch = 1.
func TestR34V3SvcClaimWindow(t *testing.T) {
	r := sv3Start(t, "u1", "u2")
	w := r.w
	w.must(r.sc, "SetParams", "owner", 0, nil, svParams(1000, 50, 100, 1, 100)...)
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	r.commit("u1", "a", "s") // epoch 200
	r.commit("u2", "b", "s")
	w.at(211) // the R33 contract had closed claims here
	w.mustFail(r.sc, "Sweep", "x", 0, nil, "claims still open", gtU("e", 200))
	w.must(r.sc, "ClaimRebate", "u1", 0, nil, gtU("e", 200))
	w.deroIs("u1", 500)
	w.at(201 + 4800 - 1)
	w.mustFail(r.sc, "Sweep", "x", 0, nil, "last claim block", gtU("e", 200))
	w.at(201 + 4800)
	w.mustFail(r.sc, "ClaimRebate", "u2", 0, nil, "window closed", gtU("e", 200))
	w.must(r.sc, "Sweep", "x", 0, nil, gtU("e", 200))
	r.check()
	t.Logf("SV-05 v3: epoch 1 -> claims open for 4800 blocks (was 10)")
}

// SV-06 flipped: a known sponsor of an epoch without fee payers takes its part back; the first payer of a later
// epoch gets only its own rebate. Anonymous sponsorship still rolls forward (residual, stated in the header).
func TestR34V3SvcSponsorRefund(t *testing.T) {
	r := sv3Start(t, "sp", "sq")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil) // epoch 2: no payer
	w.must(r.sc, "Sponsor", "sq", 2000000, nil)
	if err := w.callAnon(r.sc, "Sponsor", 7000); err != nil {
		t.Fatalf("anonymous Sponsor: %v", err)
	}
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "epoch 2 not ended", gtU("e", 2))
	w.at(300) // epoch 2 ended, not rolled yet
	w.mustFail(r.sc, "RefundSponsor", "x", 0, nil, "not a sponsor", gtU("e", 2))
	w.must(r.sc, "RefundSponsor", "sp", 0, nil, gtU("e", 2)) // before the roll
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "once", gtU("e", 2))
	w.deroIs("sp", 1000000)
	if w.readU(r.sc, "P2") != 2007000 || w.readU(r.sc, "S2") != 2000000 {
		t.Fatalf("after refund: P2 %d S2 %d", w.readU(r.sc, "P2"), w.readU(r.sc, "S2"))
	}
	w.at(500)
	r.commit("x", "snipe", "s") // epoch 5: the roll moves only the anonymous 7000
	if w.readU(r.sc, "P2") != 2000000 || w.readU(r.sc, "P5") != 500+7000 || w.readU(r.sc, "R2") != 5 {
		t.Fatalf("roll: P2 %d P5 %d", w.readU(r.sc, "P2"), w.readU(r.sc, "P5"))
	}
	w.must(r.sc, "RefundSponsor", "sq", 0, nil, gtU("e", 2)) // after the roll
	w.deroIs("sq", 2000000)
	if w.readU(r.sc, "P2") != 0 || w.readU(r.sc, "S2") != 0 {
		t.Fatalf("epoch 2 not empty: P2 %d S2 %d", w.readU(r.sc, "P2"), w.readU(r.sc, "S2"))
	}
	w.at(600)
	w.must(r.sc, "ClaimRebate", "x", 0, nil, gtU("e", 5))
	w.deroIs("x", 7500)
	// a sponsor of an epoch WITH a payer cannot take its subsidy back
	w.must(r.sc, "Sponsor", "sp", 2000, nil)
	r.commit("x", "paid", "s")
	w.at(700)
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "the epoch had a payer", gtU("e", 6))
	r.check()
	t.Logf("SV-06 v3: both sponsors got 1,000,000 / 2,000,000 back (before and after the roll); the next epoch's single payer got 7,500 (own 500 + anonymous 7,000), not 3,007,500")
}

// SV-C1 ported: wrapped epoch arguments are still refused (no key exists for them), now also by RefundSponsor; Commit
// and Notarize with 64-byte arguments stay inside the 20,000 storage cap.
func TestR34V3SvcWrapArgsAndGas(t *testing.T) {
	r := sv3Start(t, "u1")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	r.commit("u1", "a", "s")
	w.at(300)
	for _, e := range []uint64{math.MaxUint64, math.MaxUint64 - 10, math.MaxUint64 - 5, math.MaxUint64/100 + 1} {
		w.mustFail(r.sc, "ClaimRebate", "u1", 0, nil, "no key", gtU("e", e))
		w.mustFail(r.sc, "Sweep", "x", 0, nil, "no key", gtU("e", e))
		w.mustFail(r.sc, "RefundSponsor", "u1", 0, nil, "no key", gtU("e", e))
	}
	doc, salt := "", ""
	for len(doc) < 64 {
		doc += "f"
		salt += "e"
	}
	gc, gs, err := w.callFee(r.sc, "Commit", "u1", 1000, 20000, gtS("h", sv3H(doc, w.gtAuditAddr("u1"), salt)))
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	w.at(301)
	gc2, gs2, err := w.callFee(r.sc, "Notarize", "u1", 0, 20000, gtS("doc", doc), gtS("salt", salt))
	if err != nil {
		t.Fatalf("Notarize: %v", err)
	}
	if _, _, err := w.callFee(r.sc, "Notarize", "u1", 0, 20000, gtS("doc", doc), gtS("salt", salt+"x")); err == nil {
		t.Fatalf("salt > 64 accepted")
	}
	if gs > vStorageLimit || gs2 > vStorageLimit || gc >= vComputeLimit || gc2 >= vComputeLimit {
		t.Fatalf("gas over limit")
	}
	r.check()
	t.Logf("SV-C1 v3: Commit compute %d storage %d; Notarize(64-byte doc, salt) compute %d storage %d", gc, gs, gc2, gs2)
}

// v3 invariant fuzz: random Commit / Notarize / Sponsor (known and anonymous) / RefundSponsor / ClaimRebate / Sweep /
// StakeMAT / UnstakeMAT / WithdrawTreasury over ~250 epochs. After every call: DERO held == svLiab, MAT held ==
// sum of stakes, and every record names the signer of the earliest revealed commit for that doc.
func TestR34V3SvcRandom(t *testing.T) {
	users := []string{"u1", "u2", "u3", "u4"}
	for _, seed := range []int64{34, 3401} {
		rng := mrand.New(mrand.NewSource(seed))
		r := sv3Start(t, users...)
		w := r.w
		w.at(1000)
		for _, u := range users {
			r.earn(u)
		}
		w.at(1201)
		for i := uint64(0); i < 4; i++ {
			r.finalizeEarn(i)
		}
		w.must(r.sc, "Freeze", "owner", 0, nil)
		type cm struct {
			u, doc, salt string
			h            uint64
		}
		var commits []cm
		best := map[string]cm{} // doc -> earliest revealed commit
		ms := map[string]uint64{}
		H := uint64(1300)
		ok := 0
		okBy := map[string]int{}
		spE, payE := map[string][]uint64{}, map[string][]uint64{} // epochs a user sponsored / paid in
		pick := func(l []uint64) uint64 {
			if len(l) == 0 || rng.Intn(4) == 0 {
				return H/100 - uint64(rng.Intn(60))
			}
			return l[rng.Intn(len(l))]
		}
		for step := 0; step < 700; step++ {
			H += uint64(rng.Intn(40))
			w.at(H)
			u := users[rng.Intn(len(users))]
			var err error
			a := rng.Intn(10)
			names := []string{"Commit", "Commit", "Notarize", "Notarize", "Sponsor", "RefundSponsor", "ClaimRebate", "Sweep", "StakeMAT/UnstakeMAT", "WithdrawTreasury"}
			switch a {
			case 0, 1:
				doc := fmt.Sprintf("d%d", rng.Intn(25))
				salt := fmt.Sprintf("s%d", step)
				err = w.call(r.sc, "Commit", u, 1000, nil, gtS("h", sv3H(doc, w.gtAuditAddr(u), salt)))
				if err == nil {
					commits = append(commits, cm{u, doc, salt, H})
					payE[u] = append(payE[u], H/100)
				}
			case 2, 3:
				if len(commits) == 0 {
					continue
				}
				c := commits[rng.Intn(len(commits))]
				err = r.reveal(c.u, c.doc, c.salt)
				if err == nil {
					if b, seen := best[c.doc]; seen && b.h <= c.h {
						t.Fatalf("seed %d: a later commit (%d) replaced %d", seed, c.h, b.h)
					}
					best[c.doc] = c
				}
			case 4:
				if rng.Intn(3) == 0 {
					err = w.callAnon(r.sc, "Sponsor", uint64(1+rng.Intn(5000)))
				} else if err = w.call(r.sc, "Sponsor", u, uint64(1+rng.Intn(5000)), nil); err == nil {
					spE[u] = append(spE[u], H/100)
				}
			case 5:
				err = w.call(r.sc, "RefundSponsor", u, 0, nil, gtU("e", pick(spE[u])))
			case 6:
				err = w.call(r.sc, "ClaimRebate", u, 0, nil, gtU("e", pick(payE[u])))
			case 7:
				err = w.call(r.sc, "Sweep", u, 0, nil, gtU("e", H/100-uint64(1+rng.Intn(70))))
			case 8:
				if rng.Intn(2) == 0 {
					amt := uint64(1 + rng.Intn(100))
					if err = w.call(r.sc, "StakeMAT", u, 0, map[crypto.Hash]uint64{r.mat: amt}); err == nil {
						ms[u] += amt
					}
				} else if ms[u] > 0 {
					amt := uint64(1 + rng.Intn(int(ms[u])))
					if err = w.call(r.sc, "UnstakeMAT", u, 0, nil, gtU("amount", amt)); err == nil {
						ms[u] -= amt
					}
				}
			case 9:
				if tr := w.readU(r.sc, "treasury"); tr > 0 {
					err = w.call(r.sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", 1+uint64(rng.Int63n(int64(tr)))))
				}
			}
			if err == nil {
				ok++
				okBy[names[a]]++
			}
			r.check()
			var sum uint64
			for _, v := range ms {
				sum += v
			}
			if got := w.held(r.sc, r.mat); got != sum {
				t.Fatalf("seed %d step %d: MAT held %d, stakes %d", seed, step, got, sum)
			}
		}
		for doc, c := range best {
			if w.read(r.sc, "by"+doc) != w.raw(c.u) || w.readU(r.sc, "d"+doc) != c.h {
				t.Fatalf("seed %d: record of %s", seed, doc)
			}
		}
		if ok < 200 {
			t.Fatalf("seed %d: only %d calls succeeded", seed, ok)
		}
		for _, n := range []string{"Commit", "Notarize", "Sponsor", "RefundSponsor", "ClaimRebate", "Sweep", "StakeMAT/UnstakeMAT", "WithdrawTreasury"} {
			if okBy[n] == 0 {
				t.Fatalf("seed %d: no successful %s", seed, n)
			}
		}
		t.Logf("v3 service random seed %d: %d/700 calls succeeded %v, %d docs, final height %d; conservation held after every call", seed, ok, okBy, len(best), H)
	}
}

// R34 re-audit RA1 flipped (PoC TestR34ReauditAttestTieEscape, branch r34r-gt_attest-1): a false claimant's
// equal-weight Sybil juror still forces a revealed tie, but the tie now charges ONLY the claimant (tf burned) and
// refunds the correct challenger in full; ReClaim needs the escalated bond b + cb; re-challenging is loss-free for the
// honest side, a second tie costs the cheater tf(2b), and the final rejection costs it the escalated 3b. No MAT is
// ever minted for the false range.
func TestR34V3AttestTieEscapeClosed(t *testing.T) {
	w, scid := at3Ready(t, "syb")
	b := 10 * gtBond
	tf := at3TieForfeit(b, 10)
	W := uint64(500000)
	w.must(scid, "Stake", "j1", W, nil) // honest juror

	// reference (unchanged from the PoC): the false claim is rejected
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	w.vote(scid, 0, "j1", 0, "r0")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "r0"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 3 {
		t.Fatalf("reference: status %d want 3", w.readU(scid, "c0s"))
	}
	w.deroIs("miner", 0)
	w.deroIs("chal", b+b/2)
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	w.deroIs("j1", b-b/2)
	miner, chal, j1 := uint64(0), b+b/2, b-b/2

	// deviation: the Sybil matches c1w<j1> in the last commit block -> revealed tie
	w.at(3000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 2990), gtU("upto", 2999), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 1))
	w.vote(scid, 1, "j1", 0, "r1")
	Y := w.readU(scid, "c1w"+w.raw("j1"))
	w.must(scid, "Stake", "syb", Y, nil)
	w.at(3000 + at3Window + at3Commitw)
	w.vote(scid, 1, "syb", 1, "lie")
	w.at(3000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 1), gtU("vote", 0), gtS("salt", "r1"))
	w.must(scid, "RevealVote", "syb", 0, nil, gtU("i", 1), gtU("vote", 1), gtS("salt", "lie"))
	w.at(3000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	if w.readU(scid, "c1s") != 4 || w.readU(scid, "c1tf") != tf || w.readU(scid, "c1tx") != tf { // D-GT-41: both sides 1:1
		t.Fatalf("deviation: status %d tf %d tx %d", w.readU(scid, "c1s"), w.readU(scid, "c1tf"), w.readU(scid, "c1tx"))
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "syb", 0, nil, gtU("i", 1))
	miner += b - tf
	chal += b - tf // D-GT-41: the challenger forfeits tf(cb) too (RA1 refunded it; RR2-01)
	w.deroIs("miner", miner)
	w.deroIs("chal", chal)
	w.deroIs("j1", j1)
	if got := w.readU(scid, "burned"); got != 2*tf {
		t.Fatalf("burned %d want %d (both sides)", got, 2*tf)
	}

	// ReClaim is escalated: b refused, b + cb = 2b accepted; the challenge bond stays b
	h := uint64(4000)
	w.at(h)
	w.mustFail(scid, "ReClaim", "miner", b, nil, "RA1: escalated bond b + cb", gtU("i", 1))
	w.must(scid, "ReClaim", "miner", 2*b, nil, gtU("i", 1))
	if w.readU(scid, "c2b") != 2*b || w.readU(scid, "c2cb") != b || w.readU(scid, "c2g") != 1 {
		t.Fatalf("reclaim record b %d cb %d g %d", w.readU(scid, "c2b"), w.readU(scid, "c2cb"), w.readU(scid, "c2g"))
	}
	w.mustFail(scid, "Challenge", "chal", 2*b, nil, "challenge bond is cb", gtU("i", 2))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 2)) // re-challenging cost the honest side nothing
	w.vote(scid, 2, "j1", 0, "r2")
	Y2 := w.readU(scid, "c2w"+w.raw("j1"))
	w.at(h + at3Window + at3Commitw)
	w.vote(scid, 2, "syb", 1, "lie2")
	if Y2 != w.readU(scid, "c2w"+w.raw("syb")) {
		t.Fatalf("Sybil weight %d != honest %d", w.readU(scid, "c2w"+w.raw("syb")), Y2)
	}
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 2), gtU("vote", 0), gtS("salt", "r2"))
	w.must(scid, "RevealVote", "syb", 0, nil, gtU("i", 2), gtU("vote", 1), gtS("salt", "lie2"))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 2))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 2))
	w.must(scid, "ClaimJuror", "syb", 0, nil, gtU("i", 2))
	tf2 := at3TieForfeit(2*b, 10)
	miner += 2*b - tf2
	chal += b - tf
	w.deroIs("miner", miner)
	w.deroIs("chal", chal)
	if w.readU(scid, "c2s") != 4 || w.readU(scid, "burned") != 3*tf+tf2 {
		t.Fatalf("second tie: status %d burned %d", w.readU(scid, "c2s"), w.readU(scid, "burned"))
	}

	// third generation (3b): the cheater stops tying -> rejected; it loses 3b, the challenger earns 3b/2
	h = 5000
	w.at(h)
	w.must(scid, "ReClaim", "miner", 3*b, nil, gtU("i", 2))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 3))
	w.vote(scid, 3, "j1", 0, "r3")
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 3), gtU("vote", 0), gtS("salt", "r3"))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 3))
	if w.readU(scid, "c3s") != 3 {
		t.Fatalf("third: status %d want 3", w.readU(scid, "c3s"))
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 3))
	chal += b + 3*b/2
	j1 += 3*b - 3*b/2
	w.deroIs("miner", miner)
	w.deroIs("chal", chal)
	w.deroIs("j1", j1)
	w.tokenIs(scid, "miner", 0)
	if m := w.readU(scid, "minted"); m != 0 {
		t.Fatalf("minted %d", m)
	}
	at3Conserve(w, scid, "j1", "syb")
	// cheater total: b (ref) + tf + tf2 + 3b; honest challenger never lost a unit on a tie
	t.Logf("RA1 closed: revealed ties cost the cheater tf=%d then tf(2b)=%d (burned), the challenger 0; the 3b rejection paid the challenger %d; minted 0",
		tf, tf2, 3*b/2)
}

// RA1 escalation cap and RA2 bound: a griefer vetoes an honest claim with no juror on every ReClaim. Zero-reveal ties
// stay 1:1 (tf on cb for both sides), ReClaim escalates b by cb per generation, generation 7 is the last
// (maxrc = 7, b <= 8*cb: no Uint64 product can wrap), so the loop is bounded.
func TestR34V3AttestReClaimCap(t *testing.T) {
	w, scid := at3Ready(t)
	b := 10 * gtBond
	tf := at3TieForfeit(b, 10)
	h := uint64(1000)
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	var minerGot uint64
	for g := uint64(0); g <= 7; g++ {
		if w.readU(scid, fmt.Sprintf("c%dg", g)) != g || w.readU(scid, fmt.Sprintf("c%db", g)) != (g+1)*b {
			t.Fatalf("gen %d record", g)
		}
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", g))
		h += at3Window + at3Commitw + at3Revealw + 1
		w.at(h)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", g))
		if w.readU(scid, fmt.Sprintf("c%dtf", g)) != tf || w.readU(scid, fmt.Sprintf("c%dtx", g)) != tf {
			t.Fatalf("gen %d: zero-reveal forfeit must be tf(cb) on both sides", g)
		}
		minerGot += (g+1)*b - tf
		if g < 7 {
			w.must(scid, "ReClaim", "miner", (g+2)*b, nil, gtU("i", g))
		}
	}
	w.mustFail(scid, "ReClaim", "miner", 9*b, nil, "maxrc = 7 reached", gtU("i", 7))
	w.deroIs("miner", minerGot)
	w.deroIs("chal", 8*(b-tf))
	if got := w.readU(scid, "burned"); got != 16*tf {
		t.Fatalf("burned %d", got)
	}
	at3Conserve(w, scid)
	t.Logf("RA1/RA2: 8 juror-less vetoes burned %d from each side (1:1), ReClaim refused after generation 7", 8*tf)
}

// RA1 gas: Finalize on the revealed-tie path at maxch = 32 (the largest loop), mainnet storage cap 20,000.
func TestR34V3AttestTieGas32(t *testing.T) {
	syb := r33Names("s", 32)
	w, scid := at3Ready(t, syb...)
	w.must(scid, "Stake", "j1", 500000000, nil)
	w.must(scid, "Stake", "j2", 500000000, nil)
	bb := 1000 * gtBond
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
	if err != nil || w.readU(scid, "c0s") != 4 || w.readU(scid, "c0tx") != at3TieForfeit(bb, 10) { // D-GT-41
		t.Fatalf("revealed tie at 32: %v", err)
	}
	if gc >= 10000000 || gs >= 20000 {
		t.Fatalf("gas %d/%d", gc, gs)
	}
	for _, s := range syb {
		w.deroIs(s, bb-at3TieForfeit(bb, 10))
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	w.must(scid, "ClaimJuror", "j2", 0, nil, gtU("i", 0))
	at3Conserve(w, scid, append([]string{"j1", "j2"}, syb...)...)
	t.Logf("RA1 revealed-tie Finalize at 32 challengers: compute %d (%.2f%% of 10M), storage %d of 20000", gc, float64(gc)/1e5, gs)
}
