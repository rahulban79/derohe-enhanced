package dvm

// R34c gt_attest v4, independent audit round 1 (AUD-ATT4-R1-01..08): the regressions of the auditor's PoCs on the
// FIXED v4 source (gametheory/contracts/r34/gt_attest_v4.bas; notes in r34/gt_attest_v4.md, "Audit round 1").
// D-21 NON-CONSENSUS: contract source and tests only. GT_ATTEST_V4_SRC (see at4Code) lets the mutation KAT
// harness/kat/test_gt_attest_v4_r34.py plant one defect per run; each assertion message below starts with the tag the
// KAT looks for.
//
//   AUD-ATT4-R1-01  TestR34CAttestV4R1MinFrom              Claim refuses from < minfrom (SetMinFrom, frozen with the rules)
//   AUD-ATT4-R1-02  TestR34CAttestV4R1ChallengerFor        anyone settles an unpulled challenger due after the timeout
//   AUD-ATT4-R1-03  TestR34CAttestV4R1FirstChallengerFloor the first challenger of a rejected claim keeps floor(b/2)/2
//   AUD-ATT4-R1-04  TestR34CAttestV4R1OwnMatRefused        every entrypoint refuses a deposit of the SC's own MAT
//   AUD-ATT4-R1-05  TestR34CAttestV4R1ChallengerListUsed   the c<i>x<n> list is load-bearing (ClaimChallengerFor reads it)
//   AUD-ATT4-R1-06  TestR34CAttestV4TieOneToOne (existing) + TestR34CAttestV4R1TieWarBounded   ACCEPTED, bounded
//   AUD-ATT4-R1-07  TestR34CAttestV4R1BurnedAndTreasuryBounded                                  ACCEPTED, bounded
//   AUD-ATT4-R1-08  TestR34CAttestV4R1CarriedResiduals                                          ACCEPTED, bounded

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// at4R1Reject: claim 0 (false, k = 10, b = 10 bonds) is challenged by names in order, all in ONE block (height 1000),
// j1 rejects it, Finalize.
func at4R1Reject(t *testing.T, w *gtWorld, scid crypto.Hash, names ...string) uint64 {
	t.Helper()
	return at4R1RejectBlocks(t, w, scid, names)
}

// at4R1RejectBlocks: as at4R1Reject, block j of challengers executes at height 1000 + j (AUD-ATT4-R2-01: the first
// challenger's reserve fb is split among the challengers of the FIRST block only).
func at4R1RejectBlocks(t *testing.T, w *gtWorld, scid crypto.Hash, blocks ...[]string) uint64 {
	t.Helper()
	return at4R1RejectBlocksJ(t, w, scid, "", blocks...)
}

// at4R1RejectBlocksJ: as at4R1RejectBlocks; a non-empty self names a juror of the claimant (AUD-ATT4-R3-01) that
// stakes 500,000 and votes the truth (reject) beside j1, so it is coherent.
func at4R1RejectBlocksJ(t *testing.T, w *gtWorld, scid crypto.Hash, self string, blocks ...[]string) uint64 {
	t.Helper()
	b := 10 * gtBond
	w.must(scid, "Stake", "j1", 500000, nil)
	if self != "" {
		w.must(scid, "Stake", self, 500000, nil)
	}
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	for j, names := range blocks {
		w.at(1000 + uint64(j))
		for _, n := range names {
			w.must(scid, "Challenge", n, b, nil, gtU("i", 0))
		}
	}
	w.vote4(scid, 0, "j1", 0, "n")
	if self != "" {
		w.vote4(scid, 0, self, 0, "J")
	}
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "n"))
	if self != "" {
		w.must(scid, "RevealVote", self, 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "J"))
	}
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 3 {
		t.Fatalf("not rejected")
	}
	return b
}

// AUD-ATT4-R1-01: v4 takes a frozen lower bound on the claimed range. The tool sets it at install to one past the
// highest range the live v3 attested (playbooks/gtlib.py attest_minfrom over the v3 storage), so a range v3 already
// minted cannot be minted again on v4. v3 itself is frozen and stays open for NEW ranges (stated limit; MAT is per
// SCID and never summed across versions: gt_contracts / gt_external keep one total per SCID).
func TestR34CAttestV4R1MinFrom(t *testing.T) {
	w := gtNew(t, "owner", "miner", "other")
	w.at(100)
	v3 := w.installV3("gt_attest.bas", "owner")
	v4 := w.at4Install("owner")
	if w.readU(v4, "minfrom") != 0 {
		t.Fatalf("MINFROM: Initialize default %d, want 0", w.readU(v4, "minfrom"))
	}
	w.must(v3, "Freeze", "owner", 0, nil)
	b := 10 * gtBond
	w.at(1000)
	w.must(v3, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // attested on v3
	w.at(1000 + at3Window + 1)
	w.must(v3, "Finalize", "other", 0, nil, gtU("i", 0))
	w.tokenIs(v3, "miner", 1000)
	// the cutover the tool computes: one past every v3 claim's upto (the per-signer lc of v3 is its highest upto)
	cut := uint64(0)
	for i := uint64(0); i < w.readU(v3, "nc"); i++ {
		if u := w.readU(v3, fmt.Sprintf("c%du", i)); u+1 > cut {
			cut = u + 1
		}
	}
	if cut != 1000 {
		t.Fatalf("cutover %d", cut)
	}
	w.mustFail(v4, "SetMinFrom", "other", 0, nil, "owner only", gtU("h", cut))
	w.mustFail(v4, "SetMinFrom", "owner", 1, nil, "no deposit", gtU("h", cut))
	w.must(v4, "SetMinFrom", "owner", 0, nil, gtU("h", cut))
	w.must(v4, "Freeze", "owner", 0, nil)
	w.mustFail(v4, "SetMinFrom", "owner", 0, nil, "frozen with the rules", gtU("h", 0))
	if w.readU(v4, "minfrom") != cut {
		t.Fatalf("MINFROM: stored %d want %d", w.readU(v4, "minfrom"), cut)
	}
	if err := w.call(v4, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)); err == nil {
		t.Fatalf("MINFROM: v4 accepted the range [990,999] that v3 already minted")
	}
	if err := w.call(v4, "Claim", "miner", gtBond, nil, gtU("from", cut-1), gtU("upto", cut-1), gtU("k", 1)); err == nil {
		t.Fatalf("MINFROM: v4 accepted from = minfrom - 1")
	}
	w.must(v4, "Claim", "miner", b, nil, gtU("from", cut), gtU("upto", cut+9), gtU("k", 10)) // the boundary is open
	w.at(w.readU(v4, "c0h") + at3Window + 1)
	w.must(v4, "Finalize", "other", 0, nil, gtU("i", 0))
	w.tokenIs(v4, "miner", 1000)
	if w.readU(v3, "minted") != 1000 || w.readU(v4, "minted") != 1000 {
		t.Fatalf("minted v3 %d v4 %d", w.readU(v3, "minted"), w.readU(v4, "minted"))
	}
	t.Logf("AUD-ATT4-R1-01 fixed: v4 minfrom = %d (one past the v3 ranges); [990,999] refused on v4, [%d,%d] minted on v4 only; "+
		"v3 stays open for new ranges (stated limit), MAT is per SCID", cut, cut, cut+9)
}

// AUD-ATT4-R1-02: a challenger that never pulls its due no longer locks it: after the same timeout as ClaimJurorFor
// (reveal window + 10 reveal windows) anyone may settle challenger n of claim i; the due goes to the challenger, owed
// falls back to 0, and the due is paid once whichever path runs first.
func TestR34CAttestV4R1ChallengerFor(t *testing.T) {
	w, scid := at4Ready(t)
	b := at4R1Reject(t, w, scid, "chal")
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	owed := w.readU(scid, "owed")
	if owed != b+b/2 {
		t.Fatalf("owed %d want %d", owed, b+b/2)
	}
	gate := w.readU(scid, "c0h") + at3Window + at3Commitw + 11*at3Revealw
	w.at(gate)
	if err := w.call(scid, "ClaimChallengerFor", "other", 0, nil, gtU("i", 0), gtU("n", 0)); err == nil {
		t.Fatalf("FORGATE: a third party settled a challenger before the timeout")
	}
	w.at(gate + 1)
	w.mustFail(scid, "ClaimChallengerFor", "other", 0, nil, "no challenger 1", gtU("i", 0), gtU("n", 1))
	w.mustFail(scid, "ClaimChallengerFor", "other", 1, nil, "no deposit", gtU("i", 0), gtU("n", 0))
	if err := w.call(scid, "ClaimChallengerFor", "other", 0, nil, gtU("i", 0), gtU("n", 0)); err != nil {
		t.Fatalf("SETTLEFOR: an unpulled due cannot be settled by a third party: %v", err)
	}
	w.deroIs("chal", b+b/2) // to the challenger, not to the caller
	w.deroIs("other", 0)
	if w.readU(scid, "owed") != 0 {
		t.Fatalf("SETTLEFOR: owed %d after the settle", w.readU(scid, "owed"))
	}
	if err := w.call(scid, "ClaimChallengerFor", "other", 0, nil, gtU("i", 0), gtU("n", 0)); err == nil {
		t.Fatalf("SETTLEFOR: settled twice")
	}
	if err := w.call(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0)); err == nil {
		t.Fatalf("SETTLEFOR: the challenger pulled again after a settle-for")
	}
	at4Conserve(w, scid, 0, "j1")
	// the other order: the challenger pulls first, then settle-for is refused
	w2, s2 := at4Ready(t)
	at4R1Reject(t, w2, s2, "chal")
	w2.must(s2, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	w2.at(gate + 1)
	if err := w2.call(s2, "ClaimChallengerFor", "other", 0, nil, gtU("i", 0), gtU("n", 0)); err == nil {
		t.Fatalf("SETTLEFOR: settle-for paid a due already pulled")
	}
	t.Logf("AUD-ATT4-R1-02 fixed: %d atomic unpulled at the timeout settled by a third party to the challenger; owed 0; paid once", owed)
}

// AUD-ATT4-R1-03: on a rejection the first challenger keeps fb = floor(floor(b/2)/2) on top of its equal share;
// the rest of b/2 is split among all n. Sybils that challenge AFTER an honest watcher (in a later block) cannot dilute
// its reward below fb (AUD-ATT4-R2-01: in the SAME block they share fb, TestR34CAttestV4R2SameBlockFrontRun). The claimant can take slot 0 only by challenging its own claim BEFORE any watcher, which forces the dispute (no
// unchallenged mint) and still loses b - floor(b/2), which is burned (AUD-ATT4-R3-01: the claimant here also owns a
// coherent juror J, which gets no part of it).
func TestR34CAttestV4R1FirstChallengerFloor(t *testing.T) {
	const N = 200
	syb := r33Names("s", N)
	w, scid := at4Ready(t, append(syb, "J")...)
	b := at4R1RejectBlocksJ(t, w, scid, "J", []string{"chal"}, syb) // the Sybils follow in the next block
	half := b / 2
	fb := half / 2
	each := (half - fb) / (N + 1)
	if w.readU(scid, "c0xf") != fb || w.readU(scid, "c0xr") != b+each || w.readU(scid, "owed") != (N+1)*(b+each)+fb {
		t.Fatalf("FLOOR: xf %d xr %d owed %d, want %d %d %d", w.readU(scid, "c0xf"), w.readU(scid, "c0xr"), w.readU(scid, "owed"), fb, b+each, (N+1)*(b+each)+fb)
	}
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	w.deroIs("chal", b+fb+each)
	var back uint64
	for _, s := range syb {
		w.must(scid, "ClaimChallenger", s, 0, nil, gtU("i", 0))
		w.deroIs(s, b+each)
		back += b + each
	}
	p0 := w.readU(scid, "c0paid")
	w.must(scid, "ClaimJuror", "J", 0, nil, gtU("i", 0))
	jpay := w.readU(scid, "c0paid") - p0
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	if w.readU(scid, "owed") != 0 {
		t.Fatalf("FLOOR: owed %d after every pull", w.readU(scid, "owed"))
	}
	at4Conserve(w, scid, 0, append([]string{"j1", "J"}, syb...)...)
	profit := fb + each
	if profit < b/4 {
		t.Fatalf("FLOOR: honest first challenger profit %d below b/4 = %d with %d Sybils", profit, b/4, N)
	}
	groupLoss := b + N*b - back - jpay
	if groupLoss < b-half {
		t.Fatalf("FLOOR: claimant group loss %d below b - b/2 = %d", groupLoss, b-half)
	}
	// pre-emption: the claimant's Sybil takes slot 0 before any watcher; the claim is then disputed whatever happens
	w2, s2 := at4Ready(t, "s0")
	at4R1RejectBlocks(t, w2, s2, []string{"s0"}, []string{"chal"}) // s0 one block before any watcher
	w2.must(s2, "ClaimChallenger", "s0", 0, nil, gtU("i", 0))
	w2.must(s2, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	e2 := (half - fb) / 2
	w2.deroIs("s0", b+fb+e2)
	w2.deroIs("chal", b+e2)
	t.Logf("AUD-ATT4-R1-03 fixed: n=%d: honest first challenger profit %d atomic (>= b/4 = %d; v4 before r1: %d); claimant group loss %d (>= b - b/2 = %d); "+
		"a pre-empting claimant Sybil takes fb but forces the dispute", N+1, profit, b/4, half/(N+1), groupLoss, b-half)
}

// AUD-ATT4-R1-04: a deposit of the SC's own MAT would be destroyed (dvm/sc.go StoreSCValue never stores an SC's own
// asset), so every entrypoint refuses it (on chain the revert returns it to the sender). Each call below is made first
// WITH 1 MAT (must revert) and then the same call without it (must succeed), so the refusal is the MAT check, not some
// other guard. minted stays the gross mint.
func TestR34CAttestV4R1OwnMatRefused(t *testing.T) {
	w := gtNew(t, "owner", "miner", "chal", "c2", "c3", "j1", "j2", "j3", "other")
	w.at(100)
	scid := w.at4Install("owner")
	mat := map[crypto.Hash]uint64{scid: 1}
	// on chain a sender can send MAT only if it holds MAT: give every signer a (zero) MAT balance leaf, so the
	// simulator's revert path (ErrorRevert credits the deposit back to the sender's leaf) models the chain
	for _, n := range []string{"owner", "miner", "chal", "c2", "j1", "other"} {
		if _, ok := w.s.cache[scid]; !ok {
			t.Fatalf("no cached tree for the SC")
		}
		w.s.cache[scid].Put(w.addr[n].Compressed(), r27_expect(w.addr[n], 0))
	}
	var seen []string
	both := func(entry, signer string, dero uint64, args ...rpc.Argument) {
		t.Helper()
		if err := w.call(scid, entry, signer, dero, mat, args...); err == nil {
			t.Fatalf("OWNMAT: %s by %s accepted a deposit of the SC's own MAT (it would be destroyed)", entry, signer)
		}
		w.must(scid, entry, signer, dero, nil, args...)
		seen = append(seen, entry)
	}
	b := 10 * gtBond
	both("SetParams", "owner", 0, gtU("bond", gtBond), gtU("reward", 100), gtU("window", 200), gtU("commitw", 100), gtU("revealw", 100),
		gtU("maxmb", 9), gtU("slash", 10), gtU("minstake", 100000))
	both("SetMinFrom", "owner", 0, gtU("h", 1))
	both("Freeze", "owner", 0)
	both("Stake", "j1", 500000)
	w.must(scid, "Stake", "j2", 500000, nil)
	// claim 0: a tie (j1 / j2, equal weight), two challengers
	w.at(1000)
	both("Claim", "miner", b, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	both("Challenge", "chal", b, gtU("i", 0))
	w.must(scid, "Challenge", "c2", b, nil, gtU("i", 0))
	both("CommitVote", "j1", 0, gtU("i", 0), gtS("h", at4CommitVote(scid, 0, 1, "a", w.gtAuditAddr("j1"))))
	w.vote4(scid, 0, "j2", 0, "b")
	w.at(1000 + at3Window + at3Commitw + 1)
	both("RevealVote", "j1", 0, gtU("i", 0), gtU("vote", 1), gtS("salt", "a"))
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "b"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	both("Finalize", "other", 0, gtU("i", 0))
	both("ClaimJuror", "j1", 0, gtU("i", 0))
	both("ClaimChallenger", "c2", 0, gtU("i", 0))
	both("ReClaim", "miner", 2*b, gtU("i", 0)) // claim 1, b = 2 cb
	// claim 1 rejected with three challengers; r34d (AUD-ATT4-R3-01): the split rounding is burned, so the treasury
	// gets the ceil/floor remainder of the incoherent juror j3 (escrow 100,001: cut 10,001, pot 10,000)
	h1 := w.readU(scid, "c1h")
	for _, c := range []string{"chal", "c2", "c3"} {
		w.must(scid, "Challenge", c, b, nil, gtU("i", 1))
	}
	w.must(scid, "Stake", "j3", 100001, nil)
	w.vote4(scid, 1, "j1", 0, "r")
	w.vote4(scid, 1, "j3", 1, "w")
	w.at(h1 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 1), gtU("vote", 0), gtS("salt", "r"))
	w.must(scid, "RevealVote", "j3", 0, nil, gtU("i", 1), gtU("vote", 1), gtS("salt", "w"))
	w.at(h1 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "j3", 0, nil, gtU("i", 1))
	both("Unstake", "j1", 0, gtU("amount", 1))
	w.at(1000 + at3Window + at3Commitw + 11*at3Revealw + 1)
	both("ClaimJurorFor", "other", 0, gtU("i", 0), gtU("k", 1))
	both("ClaimChallengerFor", "other", 0, gtU("i", 0), gtU("n", 0))
	if w.readU(scid, "treasury") == 0 {
		t.Fatalf("no treasury to withdraw")
	}
	both("WithdrawTreasury", "owner", 0, gtU("amount", 1))
	// a foreign asset sent by mistake, then swept back
	var foreign crypto.Hash
	for i := range foreign {
		foreign[i] = 0x22
	}
	w.must(scid, "Stake", "j2", 1, map[crypto.Hash]uint64{foreign: 5})
	both("SweepAsset", "owner", 0, gtS("scidhex", hex.EncodeToString(foreign[:])), gtU("amount", 5))
	if len(seen) != 17 {
		t.Fatalf("OWNMAT: %d entrypoints exercised, want all 17 public ones: %v", len(seen), seen)
	}
	if w.readU(scid, "minted") != 0 {
		t.Fatalf("minted moved")
	}
	t.Logf("AUD-ATT4-R1-04 fixed: all %d public entrypoints refuse a deposit of the SC's own MAT and accept the same call without it", len(seen))
}

// AUD-ATT4-R1-05: the challenger list c<i>x<n> is read by ClaimChallengerFor; a mutant that drops the STORE of line
// 160 can no longer settle an unpulled due (so the list is not dead weight).
func TestR34CAttestV4R1ChallengerListUsed(t *testing.T) {
	src := at4Code(t)
	if !regexp.MustCompile(`LOAD\(p \+ "x" \+ ITOA\(n\)\)`).MatchString(src) {
		t.Fatalf("LISTREAD: the list c<i>x<n> is not read by the source")
	}
	mut := strings.Replace(src, "160 STORE(p + \"x\" + ITOA(n), SIGNER())\n", "160 LET n = n\n", 1)
	if mut == src {
		t.Fatalf("line 160 not found")
	}
	w := gtNew(t, "owner", "miner", "chal", "j1", "other")
	w.at(100)
	scid, _, _, err := gtInstallCapped(w.s, mut, w.addr["owner"])
	if err != nil {
		t.Fatalf("install mutant: %v", err)
	}
	w.owners[scid] = "mut"
	w.must(scid, "SetMinFrom", "owner", 0, nil, gtU("h", 1))
	w.must(scid, "Freeze", "owner", 0, nil)
	at4R1Reject(t, w, scid, "chal")
	w.at(w.readU(scid, "c0h") + at3Window + at3Commitw + 11*at3Revealw + 1)
	if err := w.call(scid, "ClaimChallengerFor", "other", 0, nil, gtU("i", 0), gtU("n", 0)); err == nil {
		t.Fatalf("LISTREAD: settle-for worked without the list (the list would be dead)")
	}
	t.Logf("AUD-ATT4-R1-05 fixed: c<i>x<n> is read by ClaimChallengerFor; without it an unpulled due cannot be settled")
}

// AUD-ATT4-R1-06 (ACCEPTED, bounded): a forced tie costs the false claimant and each challenger the same tf(cb) per
// cycle (1:1, GT-B42); nothing is minted while ties continue, and the claimant's ReClaim generation climbs, so the
// escalated b is at stake on the first non-tie. The bound: per tie cycle the claimant burns exactly what one
// challenger burns, and the range never mints while a challenger keeps challenging.
func TestR34CAttestV4R1TieWarBounded(t *testing.T) {
	w, scid := at4Ready(t, "syb")
	b := 10 * gtBond
	tx := at3TieForfeit(b, 10)
	w.must(scid, "Stake", "j1", 500000, nil)
	w.must(scid, "Stake", "syb", 500000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	h := uint64(1000)
	const C = 3
	for i := uint64(0); i < C; i++ {
		at4Tie(t, w, scid, i, h, b, "j1", "syb", 0)
		if w.readU(scid, fmt.Sprintf("c%dtf", i)) != tx || w.readU(scid, fmt.Sprintf("c%dtx", i)) != tx {
			t.Fatalf("TIEWAR: cycle %d claimant %d challenger %d, want %d each", i, w.readU(scid, fmt.Sprintf("c%dtf", i)), w.readU(scid, fmt.Sprintf("c%dtx", i)), tx)
		}
		h = w.s.height + 1
		w.at(h)
		w.must(scid, "ReClaim", "miner", (i+2)*b, nil, gtU("i", i))
	}
	if w.readU(scid, "minted") != 0 || w.readU(scid, "burned") != 2*C*tx {
		t.Fatalf("TIEWAR: minted %d burned %d, want 0 and %d", w.readU(scid, "minted"), w.readU(scid, "burned"), 2*C*tx)
	}
	if w.readU(scid, fmt.Sprintf("c%db", C)) != (C+1)*b {
		t.Fatalf("TIEWAR: the escalated bond is not at stake")
	}
	t.Logf("AUD-ATT4-R1-06 accepted: %d forced ties cost each side %d (1:1), minted 0; the escalated b = %d is at stake on the next non-tie", C, C*tx, (C+1)*b)
}

// AUD-ATT4-R1-07 (ACCEPTED, bounded): burned DERO never leaves the SC (no SEND reads it), and the owner can take out
// only the treasury (since r34d / AUD-ATT4-R3-01: the juror cuts not paid to coherent jurors, i.e. the cut-vs-pot
// rounding of a decided dispute and the unrevealed cuts of an undecided one), never burned, owed or stakes.
func TestR34CAttestV4R1BurnedAndTreasuryBounded(t *testing.T) {
	src := at4Code(t)
	for _, ln := range strings.Split(src, "\n") {
		if strings.Contains(ln, "SEND_DERO_TO_ADDRESS") && strings.Contains(ln, `"burned"`) {
			t.Fatalf("BURNED: a SEND reads burned: %s", ln)
		}
	}
	// every read of burned is its own increment (r34d: the tie, upheld and rejected paths each add to it)
	if n, m := strings.Count(src, `LOAD("burned")`), strings.Count(src, `STORE("burned", LOAD("burned") + `); n != m || n != 3 {
		t.Fatalf("BURNED: burned is read %d times, %d of them its own increment; want 3 and 3", n, m)
	}
	w, scid := at4Ready(t, "syb", "c2", "c3")
	b := 10 * gtBond
	w.must(scid, "Stake", "j1", 500000, nil)
	w.must(scid, "Stake", "syb", 500000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	at4Tie(t, w, scid, 0, 1000, b, "j1", "syb", 0) // burns tf(cb) from each side
	h := w.s.height + 1
	w.at(h)
	w.must(scid, "ReClaim", "miner", 2*b, nil, gtU("i", 0)) // claim 1 (b = 2 cb), rejected by three challengers
	for _, c := range []string{"chal", "c2", "c3"} {
		w.must(scid, "Challenge", c, b, nil, gtU("i", 1))
	}
	w.must(scid, "Stake", "j2", 100001, nil) // r34d: an incoherent juror, so the treasury gets the cut-vs-pot rounding
	w.vote4(scid, 1, "j1", 0, "r")
	w.vote4(scid, 1, "j2", 1, "w")
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 1), gtU("vote", 0), gtS("salt", "r"))
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 1), gtU("vote", 1), gtS("salt", "w"))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "j2", 0, nil, gtU("i", 1))
	for _, c := range []string{"chal", "c2", "c3"} {
		w.must(scid, "ClaimChallenger", c, 0, nil, gtU("i", 1))
	}
	tr, bu := w.readU(scid, "treasury"), w.readU(scid, "burned")
	if bu == 0 || tr == 0 {
		t.Fatalf("no burn (%d) or no treasury (%d) to test", bu, tr)
	}
	if err := w.call(scid, "WithdrawTreasury", "owner", 0, nil, gtU("amount", tr+1)); err == nil {
		t.Fatalf("TREASURY: the owner withdrew above the treasury (into burned / owed / stakes)")
	}
	if tr > 0 {
		w.must(scid, "WithdrawTreasury", "owner", 0, nil, gtU("amount", tr))
	}
	if w.readU(scid, "burned") != bu {
		t.Fatalf("burned moved")
	}
	at4Conserve(w, scid, 0, "j1", "j2", "syb")
	t.Logf("AUD-ATT4-R1-07 accepted: burned %d stays in the SC (no SEND reads it); the owner can withdraw only the treasury %d", bu, tr)
}

// AUD-ATT4-R1-08 (ACCEPTED, bounded): carried from v3 and unchanged in v4. (a) a stake majority decides: a bribed
// majority upholds a false claim and it mints; (b) the tally is public storage, so the last revealer sees it before it
// reveals; (c) an unchallenged claim mints after the window (TestR34CAttestV4Outcomes claim 2).
func TestR34CAttestV4R1CarriedResiduals(t *testing.T) {
	w, scid := at4Ready(t)
	b := 10 * gtBond
	w.must(scid, "Stake", "j1", 300000, nil) // bribed majority
	w.must(scid, "Stake", "j2", 200000, nil) // honest minority
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	w.vote4(scid, 0, "j1", 1, "a")
	w.vote4(scid, 0, "j2", 0, "b")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "b"))
	if w.readU(scid, "c0no") != 200000 || w.readU(scid, "c0yes") != 0 {
		t.Fatalf("TALLY: the running tally is not readable before the last reveal")
	}
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "a"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 2 || w.readU(scid, "minted") != 1000 {
		t.Fatalf("MAJORITY: a stake majority did not decide (s %d minted %d)", w.readU(scid, "c0s"), w.readU(scid, "minted"))
	}
	t.Logf("AUD-ATT4-R1-08 accepted: a 300000-weight majority upheld a false claim (1000 MAT); the tally (no 200000) was public before the last reveal")
}
