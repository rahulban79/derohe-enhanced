package dvm

// R34 independent audit of gametheory/contracts/gt_attest.bas (as fixed in R33: GT-A01..A17 + ClaimJurorFor).
// D-21 non-consensus: tests only; no DVM semantics, gas or chain code is changed.
// Each test is a proof of concept for one finding (R34-AT-xx) or a check that a claimed R33 fix still holds.
// Helpers: gtWorld (r32_gametheory_test.go), stakeOf/vote/heldIs/r33Names (r33_audit_test.go), gtAuditAddr
// (r32a_audit_test.go). Simulator artefact: a deposit is credited to the SC without being debited from the signer,
// so the tests count what the SC SENDS (deroIs) and what it HOLDS (heldIs).

// W34-4 port: these PoCs install through gtCode, i.e. the FROZEN R33 source (gametheory/contracts/r33/), so they keep
// pinning the R33 behaviour the audit found. Their flipped counterparts run on the v3 source (gtCodeV3) in
// r34_v3_attest_service_test.go (TestR34V3Attest*): each R34-AT-xx assertion there is the fix.

import (
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// R34-AT-01 (medium): the R33 A07 fix made an undecided dispute (yes == no, including no juror at all) refund every
// bond and mint nothing. A griefer can therefore veto ANY honest claim at zero DERO cost: challenge it (as late as
// claim height + window, which leaves jurors only commitw blocks), and if no juror shows up the bonds come back and
// the claim never mints. The claimant's lc (last claimed height) has already moved past the range, so the same
// miniblocks can never be claimed again. Part B: the claimant defends with its own juror (weight Y); the griefer
// reads Y from the public key c<i>w<addr> and commits a "no" juror with exactly Y: the tie refunds everything,
// neither juror is slashed, and nothing is minted. The veto costs only fees and locked capital.
func TestR34AuditAttestFreeVeto(t *testing.T) {
	w, scid := gtAttestReady(t) // owner miner chal j1 j2 j3 other; defaults window 20, commitw 10, revealw 10
	b := 10 * gtBond
	// A: no juror at all
	w.at(200)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 190), gtU("upto", 199), gtU("k", 10)) // honest claim
	w.at(220)                                                                                // = h + window: last block a challenge is accepted
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	// R34-AT-06: the commit deadline is h + window + commitw (CommitVote line 60), not the challenge height c0vh
	// (stored at Challenge line 110, never read): a juror arriving 11 blocks after this challenge is refused.
	if w.readU(scid, "c0vh") != 220 {
		t.Fatalf("c0vh %d", w.readU(scid, "c0vh"))
	}
	w.must(scid, "Stake", "j3", 100000, nil)
	w.at(231)
	w.mustFail(scid, "CommitVote", "j3", 0, nil, "R34-AT-06: commit window closed 10 blocks after the challenge", gtU("i", 0),
		gtS("h", gtCommitVote(0, 1, "late", w.gtAuditAddr("j3"))))
	w.must(scid, "Unstake", "j3", 0, nil, gtU("amount", 100000))
	w.at(241)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if s, m := w.readU(scid, "c0s"), w.readU(scid, "minted"); s != 4 || m != 0 {
		t.Fatalf("status %d minted %d, want 4 (undecided) and 0", s, m)
	}
	w.deroIs("chal", b) // the griefer's bond came back in full
	w.deroIs("miner", b)
	w.tokenIs(scid, "miner", 0) // the honest miner got no MAT
	w.at(250)
	w.mustFail(scid, "Claim", "miner", b, nil, "lc: the vetoed range can never be claimed again",
		gtU("from", 190), gtU("upto", 199), gtU("k", 10))
	w.heldIs(scid, 0, "nothing held")
	w.deroIs("j3", 100000)

	// B: the claimant defends with its own juror j1 (weight Y = 300000); the griefer's juror j2 matches Y exactly
	w.must(scid, "Stake", "j1", 300000, nil)
	w.at(300)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 280), gtU("upto", 299), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 1))
	w.vote(scid, 1, "j1", 1, "defend")
	Y := w.readU(scid, "c1w"+w.raw("j1")) // the defender's weight is public during the commit window
	w.must(scid, "Stake", "j2", Y, nil)
	w.vote(scid, 1, "j2", 0, "veto")
	w.at(331)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 1), gtU("vote", 1), gtS("salt", "defend"))
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 1), gtU("vote", 0), gtS("salt", "veto"))
	w.at(341)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	if s, m := w.readU(scid, "c1s"), w.readU(scid, "minted"); s != 4 || m != 0 {
		t.Fatalf("status %d minted %d, want 4 (tie) and 0", s, m)
	}
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "j2", 0, nil, gtU("i", 1))
	if w.stakeOf(scid, "j2") != Y || w.stakeOf(scid, "j1") != 300000 {
		t.Fatalf("stakes after the tie: j1 %d j2 %d (want no slash)", w.stakeOf(scid, "j1"), w.stakeOf(scid, "j2"))
	}
	w.must(scid, "Unstake", "j2", 0, nil, gtU("amount", Y))
	w.deroIs("chal", 2*b) // both griefing bonds refunded
	w.deroIs("j2", Y)     // the griefing juror's stake refunded, unslashed
	w.tokenIs(scid, "miner", 0)
	t.Logf("R34-AT-01: two honest claims (20 miniblocks, %d MAT forgone) vetoed; griefer net DERO 0 (bond %d x2 and juror %d refunded)", 20*100, b, Y)
}

// R34-AT-02 (low): maxch = 8 slots are first-come. The claimant's 8 Sybils fill them, so an honest challenger is
// refused (the R33 A07 statement "one Sybil challenge cannot shut out an honest challenger" holds for 1..7, not 8).
// If honest jurors still reject the false claim, the claimant's group recovers b/2 through its Sybil challengers,
// so its penalty is b/2 instead of the bond, and the honest challenger earns nothing.
func TestR34AuditAttestSlotFill(t *testing.T) {
	syb := r33Names("s", 8)
	w := gtNew(t, append([]string{"owner", "miner", "chal", "j1", "other"}, syb...)...)
	w.at(100)
	scid := w.install("gt_attest.bas", "owner")
	w.must(scid, "Freeze", "owner", 0, nil)
	w.must(scid, "Stake", "j1", 100000, nil)
	w.at(200)
	b := gtBond
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 199), gtU("upto", 199), gtU("k", 1)) // false claim
	for _, s := range syb {
		w.must(scid, "Challenge", s, b, nil, gtU("i", 0))
	}
	w.mustFail(scid, "Challenge", "chal", b, nil, "R34-AT-02: all maxch slots held by the claimant's Sybils", gtU("i", 0))
	w.vote(scid, 0, "j1", 0, "honest")
	w.at(231)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "honest"))
	w.at(241)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 3 {
		t.Fatalf("status %d, want 3 (rejected)", w.readU(scid, "c0s"))
	}
	var back uint64
	for _, s := range syb {
		w.deroIs(s, b+b/2/8)
		back += b + b/2/8
	}
	in := 9 * b
	if in-back != b/2 {
		t.Fatalf("attacker group net loss %d, want b/2 = %d", in-back, b/2)
	}
	w.deroIs("chal", 0)
	w.tokenIs(scid, "miner", 0)
	t.Logf("R34-AT-02: claimant group put in %d, got back %d: penalty %d = b/2; honest challenger shut out", in, back, in-back)
}

// R34-AT-03 (medium, deployment): the A09 residual says deployments use window >= 200; the contract only checks
// window, commitw, revealw > 0. A window of 1 block is accepted and an unchallenged claim mints 2 blocks later.
// (playbooks/gt_cycle.py:159-160 forces window 20 / commitw 10 / revealw 10 for --fast and --plan, and the
// mainnet records harness/runtime/gt_cycle_mainnet_2026111[56]*.json show attest window 20.)
func TestR34AuditAttestNoWindowFloor(t *testing.T) {
	w := gtNew(t, "owner", "miner", "other")
	w.at(100)
	scid := w.install("gt_attest.bas", "owner")
	w.must(scid, "SetParams", "owner", 0, nil, gtU("bond", 1), gtU("reward", 1000000), gtU("window", 1), gtU("commitw", 1),
		gtU("revealw", 1), gtU("maxmb", 100), gtU("slash", 0), gtU("minstake", 1))
	w.must(scid, "Freeze", "owner", 0, nil)
	w.at(2000)
	k := uint64(1000 * 100)
	w.must(scid, "Claim", "miner", k*1, nil, gtU("from", 0), gtU("upto", 999), gtU("k", k)) // 1000 blocks, 1 atomic bond each
	w.at(2001)
	w.mustFail(scid, "Finalize", "other", 0, nil, "inside the 1-block window", gtU("i", 0))
	w.at(2002)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	w.tokenIs(scid, "miner", k*1000000)
	t.Logf("R34-AT-03: window 1 accepted; %d MAT minted for a 100,000 atomic bond, 2 blocks after the claim", k*1000000)
}

// R34-AT-04 (info): maxstake caps only the free stake at Stake time. A juror's escrow returns to st on settle
// (st + w), so st can exceed maxstake and the juror's next CommitVote weighs more than maxstake.
func TestR34AuditAttestMaxstakeBypass(t *testing.T) {
	w, scid := gtAttestReady(t)
	M := uint64(1000000000) // Initialize maxstake
	w.must(scid, "Stake", "j1", M, nil)
	w.mustFail(scid, "Stake", "j1", 1, nil, "at maxstake")
	w.at(200)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 199), gtU("upto", 199), gtU("k", 1))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 0))
	w.vote(scid, 0, "j1", 1, "a")
	w.must(scid, "Stake", "j1", M, nil) // st was moved to escrow, so a second maxstake is accepted
	w.at(231)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "a"))
	w.at(241)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	if st := w.stakeOf(scid, "j1"); st != 2*M {
		t.Fatalf("st %d, want %d", st, 2*M)
	}
	w.at(300)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 250), gtU("upto", 250), gtU("k", 1))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 1))
	w.vote(scid, 1, "j1", 1, "b")
	if wt := w.readU(scid, "c1w"+w.raw("j1")); wt != 2*M {
		t.Fatalf("weight %d", wt)
	}
	t.Logf("R34-AT-04: one address votes with weight %d = 2 x maxstake", 2*M)
}

// R34-AT-05 (low): A13 refuses DERO where none is expected, but no entrypoint checks ASSETVALUE. A token sent with
// any call is credited to the SC and no code path can ever send a foreign asset out.
func TestR34AuditAttestForeignAssetStuck(t *testing.T) {
	w, scid := gtAttestReady(t)
	tok := crypto.Hash{0x34, 0xa7}
	w.must(scid, "Stake", "j1", 100000, map[crypto.Hash]uint64{tok: 777})
	w.at(200)
	w.must(scid, "Claim", "miner", gtBond, map[crypto.Hash]uint64{tok: 1000}, gtU("from", 199), gtU("upto", 199), gtU("k", 1))
	w.at(221)
	w.must(scid, "Finalize", "other", 0, map[crypto.Hash]uint64{tok: 5}, gtU("i", 0))
	w.must(scid, "Unstake", "j1", 0, nil, gtU("amount", 100000))
	if got := w.held(scid, tok); got != 1782 {
		t.Fatalf("SC holds %d of the foreign token, want 1782", got)
	}
	w.heldIs(scid, 0, "all DERO paid out")
	t.Logf("R34-AT-05: 1782 units of a foreign asset are held by the SC with no way out")
}

// Check (REFUTED as an attack): a juror's own commit cannot be replayed on another claim (the hash binds i), and a
// stranger cannot reveal it (binds ADDRESS_STRING(SIGNER())); an anonymous signer cannot stake, commit or claim.
func TestR34AuditAttestReplayAndAnon(t *testing.T) {
	w, scid := gtAttestReady(t)
	w.must(scid, "Stake", "j1", 100000, nil)
	w.at(200)
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 190), gtU("upto", 190), gtU("k", 1))
	w.must(scid, "Claim", "miner", gtBond, nil, gtU("from", 191), gtU("upto", 191), gtU("k", 1))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 0))
	w.must(scid, "Challenge", "chal", gtBond, nil, gtU("i", 1))
	h0 := gtCommitVote(0, 1, "x", w.gtAuditAddr("j1"))
	w.must(scid, "CommitVote", "j1", 0, nil, gtU("i", 0), gtS("h", h0))
	w.must(scid, "Stake", "j1", 100000, nil)
	w.must(scid, "CommitVote", "j1", 0, nil, gtU("i", 1), gtS("h", h0)) // its claim-0 commit reused on claim 1
	w.at(231)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "x"))
	w.mustFail(scid, "RevealVote", "j1", 0, nil, "commit binds i", gtU("i", 1), gtU("vote", 1), gtS("salt", "x"))
	for _, c := range []struct {
		e    string
		dero uint64
		args []rpc.Argument
	}{
		{"Stake", 0, nil}, // deposits 0: the simulator cannot refund a revert to the zero signer (leaf not found)
		{"Claim", 0, []rpc.Argument{gtU("from", 195), gtU("upto", 195), gtU("k", 1)}},
		{"Challenge", 0, []rpc.Argument{gtU("i", 0)}},
		{"CommitVote", 0, []rpc.Argument{gtU("i", 0), gtS("h", h0)}},
		{"Unstake", 0, []rpc.Argument{gtU("amount", 1)}},
		{"WithdrawTreasury", 0, []rpc.Argument{gtU("amount", 1)}},
		{"Initialize", 0, nil},
	} {
		before := w.held(scid, crypto.ZEROHASH)
		if err := w.callAnon(scid, c.e, c.dero, c.args...); err == nil {
			t.Fatalf("anonymous %s succeeded", c.e)
		}
		if w.held(scid, crypto.ZEROHASH) != before {
			t.Fatalf("anonymous %s moved the SC balance", c.e)
		}
	}
}
