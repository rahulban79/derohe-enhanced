package dvm

// R34 W34-3: gt_audit v3 and gt_prize v3 (gametheory/contracts/gt_audit.bas, gt_prize.bas), D-21 NON-CONSENSUS:
// tests only, no DVM semantics, gas schedule or chain code is changed. Every test installs the CURRENT source
// through gtCodeV3 (the R33 copy in gametheory/contracts/r33/ stays frozen and is what the PoCs in
// r34_audit_gt_audit_test.go / r34_audit_gt_prize_test.go still prove defective). Each R34 audit PoC is flipped
// here into a regression test that asserts the FIXED behaviour (GA34-01..07, P1..P6), and the v3 invariants are
// checked by a random model: conservation (SC balance = liability after every call), nothing stuck, no double
// withdraw, gas within the mainnet limits.
// Simulator note (as r32/r33): deposits are credited to the SC but never debited from the sender, so a signer's
// balance shows only what the SC SENT it (plus reverted deposits credited back, tracked by w.refund); w.held is
// the SC's exact balance.
// All helpers are prefixed "ap" (audit-prize) so they cannot collide with other R34 workstreams' test helpers.

import (
	"crypto/sha256"
	"encoding/hex"
	mrand "math/rand"
	"strconv"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const (
	apBond  = uint64(10000) // gt_audit v3 SetParams bond in these tests (Initialize default)
	apEfee  = uint64(1000)  // gt_audit v3 Initialize default entry fee
	apFund  = uint64(100000)
	apStart = uint64(200) // Post height in every audit test: commit <= 220, sponsor 221..240, auditors 241..260
)

func apSha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// apAns maps a label to a 64-hex lower-case answer (v3 answers are exactly 64 hex characters).
func apAns(label string) string { return apSha("answer:" + label) }

func apU(v uint64) string { return strconv.FormatUint(v, 10) }

// gt_audit v3 commit formulas (gametheory/contracts/gt_audit_commit.md)
func apSponsorCommit(answer string, a uint64, salt string) string {
	return apSha(answer + ":" + apU(a) + ":" + salt)
}
func apAuditorCommit(answer string, a uint64, salt, addr string) string {
	return apSha(answer + ":" + apU(a) + ":" + salt + ":" + addr)
}

// gt_prize v3 commit (P3): bound to ADDRESS_STRING(SIGNER()).
func apCommitNum(n uint64, salt, addr string) string { return apSha(apU(n) + ":" + salt + ":" + addr) }

func (w *gtWorld) apInstall(file, owner string) crypto.Hash {
	w.t.Helper()
	scid, gc, gs, err := gtInstallCapped(w.s, gtCodeV3(w.t, file), w.addr[owner]) // R34 D-GT-44: the chain's SCDATA and storage-gas cap
	if err != nil {
		w.t.Fatalf("install v3 %s: %v", file, err)
	}
	w.note(file+":Initialize", gc, gs)
	w.owners[scid] = file
	return scid
}

// ---------------------------------------------------------------- gt_audit v3 helpers

func apAuditReady(t *testing.T, maxn uint64, names ...string) (*gtWorld, crypto.Hash) {
	w := gtNew(t, append([]string{"owner"}, names...)...)
	w.at(100)
	sc := w.apInstall("gt_audit.bas", "owner")
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	w.must(sc, "Freeze", "owner", 0, nil)
	return w, sc
}

func (w *gtWorld) apPost(sc crypto.Hash, fund uint64, answer, salt string) uint64 {
	w.t.Helper()
	a := w.readU(sc, "na")
	w.must(sc, "Post", "owner", fund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199),
		gtS("commit", apSponsorCommit(answer, a, salt)))
	return a
}

func (w *gtWorld) apEnter(sc crypto.Hash, a uint64, name, answer string) {
	w.t.Helper()
	w.must(sc, "Enter", name, apBond+apEfee, nil, gtU("a", a), gtS("commit", apAuditorCommit(answer, a, "s-"+name, w.gtAuditAddr(name))))
}

func (w *gtWorld) apReveal(sc crypto.Hash, a, j uint64, name, answer string) {
	w.t.Helper()
	w.must(sc, "Reveal", name, 0, nil, gtU("a", a), gtU("j", j), gtS("answer", answer), gtS("salt", "s-"+name))
}

func (w *gtWorld) apSponsor(sc crypto.Hash, a uint64, answer, salt string) {
	w.t.Helper()
	w.must(sc, "RevealSponsor", "owner", 0, nil, gtU("a", a), gtS("answer", answer), gtS("salt", salt))
}

func (w *gtWorld) apKey(a uint64, k string) string { return "a" + apU(a) + "_" + k }
func (w *gtWorld) apEKey(a, j uint64, k string) string {
	return "a" + apU(a) + "_" + apU(j) + "_" + k
}

// apAuditLiab: what gt_audit v3.1 holds = burned (kept for ever) + every unsettled round's bounty and bonds +
// every settled round's unwithdrawn credits and unreclaimed sponsor refund.
func apAuditLiab(w *gtWorld, sc crypto.Hash) uint64 {
	l := w.readU(sc, "burned")
	na := w.readU(sc, "na")
	bond := w.readU(sc, "bond")
	for a := uint64(0); a < na; a++ {
		n := w.readU(sc, w.apKey(a, "n"))
		if w.readU(sc, w.apKey(a, "st")) == 0 {
			l += w.readU(sc, w.apKey(a, "bounty")) + n*bond
			continue
		}
		for j := uint64(0); j < n; j++ {
			if w.readU(sc, w.apEKey(a, j, "x")) == 0 {
				l += w.readU(sc, w.apEKey(a, j, "cr"))
			}
		}
		if w.readU(sc, w.apKey(a, "sbx")) == 0 {
			l += w.readU(sc, w.apKey(a, "sb"))
		}
	}
	return l
}

func (w *gtWorld) apAuditConserve(sc crypto.Hash, what string) {
	w.t.Helper()
	if held, liab := w.held(sc, crypto.ZEROHASH), apAuditLiab(w, sc); held != liab {
		w.t.Fatalf("gt_audit v3 conservation (%s): SC holds %d, liability %d", what, held, liab)
	}
}

// ---------------------------------------------------------------- GA34-01 flipped

// TestR34V3AuditSponsorFreeOptionClosed: superseded by TestR34R3PortAuditSponsorFreeOptionClosed (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// ---------------------------------------------------------------- GA34-02 flipped

// TestR34V3AuditSlotSquatCosts: superseded by TestR34R3PortAuditSlotSquatCosts (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// ---------------------------------------------------------------- GA34-03 flipped

// TestR34V3AuditNoTimeoutPreempt: superseded by TestR34R3PortAuditNoTimeoutPreempt (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// ---------------------------------------------------------------- GA34-04 flipped

// TestR34V3AuditCommitUnique: superseded by TestR34R3PortAuditCommitUnique (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// ---------------------------------------------------------------- GA34-05 flipped

// TestR34V3AuditSweepAsset: superseded by TestR34R3PortAuditSweepAsset (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// ---------------------------------------------------------------- GA34-07 flipped (test gaps)
// TestR34V3AuditInstallDepositRefused: superseded by TestR34R3PortAuditInstallDepositRefused (dvm/r34r3_gt_audit_test.go),
// the same assertions on the v3.3 source. Removed in the r34r3 port.

// TestR34V3AuditRevealForOther: superseded by TestR34R3PortAuditRevealForOther (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// TestR34V3AuditGuards: superseded by TestR34R3PortAuditGuards (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// ---------------------------------------------------------------- gt_audit v3 invariants

// TestR34V3AuditInvariants: superseded by TestR34R3PortAuditInvariants (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// apAuditGasWorld measures the worst case at maxn 32: every entrant reveals a distinct answer (32 tally keys) and
// the sponsor reveals; then Settle and a Withdraw. Returns the world so vGas checks the limits.
func apAuditGasWorld(t *testing.T) (*gtWorld, crypto.Hash) {
	users := r33Names("g", 32)
	w, sc := apAuditReady(t, 32, append(users, "other")...)
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	for j, u := range users {
		an := apAns("d" + u)
		if j%2 == 0 {
			an = good
		}
		w.apEnter(sc, a, u, an)
	}
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, u := range users {
		an := apAns("d" + u)
		if j%2 == 0 {
			an = good
		}
		w.apReveal(sc, a, uint64(j), u, an)
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	w.must(sc, "Withdraw", users[0], 0, nil, gtU("a", a), gtU("j", 0))
	g := w.gas["gt_audit.bas:Settle"]
	t.Logf("gt_audit v3 Settle at n = 32 (16 match, 16 distinct dissents): compute %d (%.1f %%), storage %d", g[0], 100*float64(g[0])/float64(vComputeLimit), g[1])
	return w, sc
}

// ---------------------------------------------------------------- gt_prize v3 helpers

func apPrizeReady(t *testing.T, fee uint64, names ...string) (*gtWorld, crypto.Hash, crypto.Hash) {
	w := gtNew(t, append([]string{"owner", "miner", "sponsor"}, names...)...)
	w.at(100)
	mat := w.install("gt_attest.bas", "owner") // the MAT token source (R33 code; only its token id is used)
	w.must(mat, "Freeze", "owner", 0, nil)
	pz := w.apInstall("gt_prize.bas", "owner")
	w.must(pz, "SetMAT", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(mat[:])))
	if fee != gtPrizeFee {
		w.must(pz, "SetFees", "owner", 0, nil, gtU("fee", fee), gtU("minp", 1000))
	}
	w.must(pz, "Freeze", "owner", 0, nil) // round 0 starts at 100
	return w, mat, pz
}

func (w *gtWorld) apPEnter(pz crypto.Hash, name string, principal, num uint64) {
	w.t.Helper()
	w.must(pz, "Enter", name, principal+w.readU(pz, "rbond")+w.readU(pz, "fee"), nil, gtS("commit", apCommitNum(num, "s-"+name, w.gtAuditAddr(name))))
}

func (w *gtWorld) apPReveal(pz crypto.Hash, name string, j, num uint64) {
	w.t.Helper()
	w.must(pz, "Reveal", name, 0, nil, gtU("j", j), gtU("num", num), gtS("salt", "s-"+name))
}

// apPrizeCarry: round 0 with no entries and the given fund; Draw carries the whole fund into round 1.
func apPrizeCarry(t *testing.T, w *gtWorld, pz crypto.Hash, fund uint64) uint64 {
	t.Helper()
	w.must(pz, "Fund", "sponsor", fund, nil)
	w.at(121)
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "rd") != 1 || w.readU(pz, "prize1") != fund {
		t.Fatalf("carry: rd %d prize1 %d", w.readU(pz, "rd"), w.readU(pz, "prize1"))
	}
	return w.readU(pz, "rs")
}

// apPrizeLiab: burned (v3.1: kept for ever; there is no treasury) + the current round's prize + every entry not
// withdrawn (before its round's Draw: principal + bond; after: principal, + bond if revealed).
func apPrizeLiab(w *gtWorld, pz crypto.Hash) uint64 {
	rd := w.readU(pz, "rd")
	l := w.readU(pz, "burned") + w.readU(pz, "prize"+apU(rd))
	rb := w.readU(pz, "rbond")
	for r := uint64(0); r <= rd; r++ {
		n, _ := w.vOptU(pz, "n"+apU(r))
		drawn := w.vExists(pz, "drawn"+apU(r))
		for j := uint64(0); j < n; j++ {
			q := apU(r) + "_" + apU(j)
			if w.readU(pz, "x"+q) != 0 {
				continue
			}
			l += w.readU(pz, "a"+q)
			if !drawn || w.readU(pz, "v"+q) == 1 {
				l += rb
			}
		}
	}
	return l
}

func (w *gtWorld) apPrizeConserve(pz crypto.Hash, what string) {
	w.t.Helper()
	if held, liab := w.held(pz, crypto.ZEROHASH), apPrizeLiab(w, pz); held != liab {
		w.t.Fatalf("gt_prize v3 conservation (%s): SC holds %d, liability %d", what, held, liab)
	}
}

// ---------------------------------------------------------------- P1 flipped

// P1: the same on-chain scenario as the PoC (prize 50,000 by a carry and a later Fund, rbond 10,000, attacker a1+a2
// vs honest h; a2 withholds after seeing h's number). v3 pays at most rbond per Draw and carries the rest, so the
// withholding attacker now LOSES (net -2 * fee) and the Monte Carlo option gain at the capped prize is 0.
func TestR34V3PrizeWithholdCapped(t *testing.T) {
	const T = 200000
	for _, P := range []int64{20000, 50000} {
		capP := P
		if capP > 10000 {
			capP = 10000 // v3: paid = MIN(prize, rbond, maxn * fee) = MIN(P, 10,000, 32,000)
		}
		_, _, fev, oev := r34WithholdEV(34, T, capP, 10000)
		t.Logf("prize %d -> paid %d: EV fair %.1f, with the withhold option %.1f (gain %.1f)", P, capP, fev, oev, oev-fev)
		if oev > fev+1e-9 {
			t.Fatalf("prize %d: the capped payout still lets withholding gain", P)
		}
	}
	w, _, pz := apPrizeReady(t, gtPrizeFee, "h", "a1", "a2")
	rb, fee := w.readU(pz, "rbond"), w.readU(pz, "fee")
	rs := apPrizeCarry(t, w, pz, 30000)
	w.must(pz, "Fund", "sponsor", 20000, nil)
	nH, n1, n2 := uint64(500), uint64(600), uint64(2000)
	w.apPEnter(pz, "h", 1000, nH)
	w.apPEnter(pz, "a1", 1000, n1)
	w.apPEnter(pz, "a2", 1000, n2)
	w.at(rs + 11)
	w.apPReveal(pz, "h", 0, nH)
	w.apPReveal(pz, "a1", 1, n1) // a2 withholds
	w.at(rs + 21)
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "win1") != 1 || w.readU(pz, "paid1") != rb || w.readU(pz, "prize2") != 50000-rb {
		t.Fatalf("win1 %d paid1 %d prize2 %d", w.readU(pz, "win1"), w.readU(pz, "paid1"), w.readU(pz, "prize2"))
	}
	w.apPrizeConserve(pz, "after the Draw")
	w.must(pz, "Withdraw", "a1", 0, nil, gtU("r", 1), gtU("j", 1))
	w.must(pz, "Withdraw", "a2", 0, nil, gtU("r", 1), gtU("j", 2))
	w.must(pz, "Withdraw", "h", 0, nil, gtU("r", 1), gtU("j", 0))
	in := 2 * (1000 + rb + fee)
	out := (1000 + rb + rb) + 1000
	net := int64(out) - int64(in)
	t.Logf("P1 FIXED: the withholding attacker put in %d, took out %d: net %+d (v2: +38,000)", in, out, net)
	if net >= 0 {
		t.Fatalf("withholding still pays: net %+d", net)
	}
	w.apPrizeConserve(pz, "after the withdrawals")
	// the carried remainder drains to later winners at <= rbond per round: nothing is stuck
	left := w.readU(pz, "prize2")
	for k := 0; left > 0; k++ {
		r := w.readU(pz, "rd")
		rs := w.readU(pz, "rs")
		w.apPEnter(pz, "h", 1000, uint64(k))
		w.at(rs + 11)
		w.apPReveal(pz, "h", 0, uint64(k))
		w.at(rs + 21)
		w.must(pz, "Draw", "sponsor", 0, nil)
		if p := w.readU(pz, "paid"+apU(r)); p > rb || p != vMin(left, rb) {
			t.Fatalf("round %d paid %d (left %d)", r, p, left)
		}
		w.must(pz, "Withdraw", "h", 0, nil, gtU("r", r), gtU("j", 0))
		left = w.readU(pz, "prize"+apU(r+1))
		w.apPrizeConserve(pz, "drain")
	}
	w.heldIs(pz, w.readU(pz, "burned"), "the prize fully paid out; only the burned fees and bonds remain")
}

// ---------------------------------------------------------------- P2 flipped

// P2: 32 Sybils fill round 1 in the Draw block (prize 50,000). v3 pays MIN(prize, rbond, maxn * fee) = 10,000, so
// the fill now loses (net -22,000); with fee 100 (maxn * fee = 3,200 < rbond) the cap is 3,200 and the fill nets
// -0 at best (the fees equal the payout). The lockout of the honest entrant remains (stated residual; no gain).
func TestR34V3PrizeSybilFillCapped(t *testing.T) {
	sy := r33Names("s", 32)
	for _, fee := range []uint64{gtPrizeFee, 100} {
		w, _, pz := apPrizeReady(t, fee, append(sy, "honest")...)
		rb, minp, maxn := w.readU(pz, "rbond"), w.readU(pz, "minp"), w.readU(pz, "maxn")
		rs := apPrizeCarry(t, w, pz, 50000)
		for i, n := range sy {
			w.apPEnter(pz, n, minp, uint64(i))
		}
		w.mustFail(pz, "Enter", "honest", 50000+rb+fee, nil, "round full (residual: lockout, no gain)",
			gtS("commit", apCommitNum(9, "s-honest", w.gtAuditAddr("honest"))))
		w.at(rs + 11)
		for i, n := range sy {
			w.apPReveal(pz, n, uint64(i), uint64(i))
		}
		w.at(rs + 21)
		w.must(pz, "Draw", "sponsor", 0, nil)
		cap := vMin(rb, maxn*fee)
		if w.readU(pz, "paid1") != cap || w.readU(pz, "prize2") != 50000-cap {
			t.Fatalf("fee %d: paid1 %d prize2 %d, want cap %d", fee, w.readU(pz, "paid1"), w.readU(pz, "prize2"), cap)
		}
		var out uint64
		for i, n := range sy {
			w.must(pz, "Withdraw", n, 0, nil, gtU("r", 1), gtU("j", uint64(i)))
			out += minp + rb
			if uint64(i) == w.readU(pz, "win1") {
				out += cap
			}
		}
		in := maxn * (minp + rb + fee)
		t.Logf("P2 FIXED (fee %d): %d Sybils put in %d, took out %d: net %+d (v2: +18,000)", fee, maxn, in, out, int64(out)-int64(in))
		if out > in {
			t.Fatalf("the fill still gains")
		}
		w.apPrizeConserve(pz, "after the fill")
	}
}

// ---------------------------------------------------------------- P3 flipped

// P3: the copier enters with the victim's commit; once the victim's (num, salt) is public, the copier's reveal is
// refused (the commit binds ADDRESS_STRING(SIGNER())), so the copier forfeits its bond and the victim's number
// enters the seed once.
func TestR34V3PrizeCommitBound(t *testing.T) {
	w, _, pz := apPrizeReady(t, gtPrizeFee, "v", "c", "o")
	rb := w.readU(pz, "rbond")
	w.must(pz, "Fund", "sponsor", 5000, nil)
	nv := uint64(123456789)
	cv := apCommitNum(nv, "s-v", w.gtAuditAddr("v"))
	w.apPEnter(pz, "v", 1000, nv)
	w.must(pz, "Enter", "c", 1000+rb+gtPrizeFee, nil, gtS("commit", cv)) // copied from the chain
	w.apPEnter(pz, "o", 1000, 7)
	w.at(111)
	w.apPReveal(pz, "v", 0, nv)
	w.apPReveal(pz, "o", 2, 7)
	w.mustFail(pz, "Reveal", "c", 0, nil, "a copied commit cannot be opened by another address",
		gtU("j", 1), gtU("num", nv), gtS("salt", "s-v"))
	w.mustFail(pz, "Reveal", "v", 0, nil, "reveal once", gtU("j", 0), gtU("num", nv), gtS("salt", "s-v"))
	if w.readU(pz, "sd0") != nv+7 || w.readU(pz, "v0_1") != 0 {
		t.Fatalf("sd0 %d v0_1 %d", w.readU(pz, "sd0"), w.readU(pz, "v0_1"))
	}
	w.at(121)
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "forf0") != rb {
		t.Fatalf("forf0 %d", w.readU(pz, "forf0"))
	}
	w.must(pz, "Withdraw", "c", 0, nil, gtU("r", 0), gtU("j", 1))
	w.deroIs("c", 1000) // principal only: the copier's bond is forfeited
	w.apPrizeConserve(pz, "after the round")
	// the v2 formula is refused on v3: an entry committed as sha256(num:salt) cannot be revealed
	w2, _, pz2 := apPrizeReady(t, gtPrizeFee, "z")
	w2.must(pz2, "Enter", "z", 1000+rb+gtPrizeFee, nil, gtS("commit", gtCommitNum(5, "s-z")))
	w2.at(111)
	w2.mustFail(pz2, "Reveal", "z", 0, nil, "v2 preimage", gtU("j", 0), gtU("num", 5), gtS("salt", "s-z"))
}

// ---------------------------------------------------------------- P4 / P6 flipped

// P4: MAT attached to any call but StakeMAT is refused (it would never be recorded as a stake); a foreign asset sent
// by mistake is swept by the owner; DERO and MAT can never be swept, and staked MAT still unstakes. P6: an
// upper-case or non-hex commit is refused at Enter.
func TestR34V3PrizeStrayAssetAndCommitCase(t *testing.T) {
	w, mat, pz := apPrizeReady(t, gtPrizeFee, "a", "b")
	rb := w.readU(pz, "rbond")
	// b gets real MAT (one honest gt_attest claim): the simulator refunds a reverted asset deposit only to a holder
	w.must(mat, "Claim", "b", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
	w.at(121)
	w.must(mat, "Finalize", "a", 0, nil, gtU("i", 0))
	w.must(pz, "Draw", "sponsor", 0, nil) // round 0 (empty) closed; round 1 starts at 121
	var junk crypto.Hash
	junk[0], junk[31] = 0x34, 0x34
	w.mustFail(pz, "Fund", "b", 1000, map[crypto.Hash]uint64{mat: 5}, "MAT with Fund")
	w.must(pz, "Fund", "sponsor", 1000, map[crypto.Hash]uint64{junk: 777})
	w.mustFail(pz, "Enter", "b", 1000+rb+gtPrizeFee, map[crypto.Hash]uint64{mat: 50}, "MAT with Enter",
		gtS("commit", apCommitNum(2, "s-b", w.gtAuditAddr("b"))))
	// P6
	up := []byte(apCommitNum(1, "s-a", w.gtAuditAddr("a")))
	for i := range up {
		if up[i] >= 'a' && up[i] <= 'f' {
			up[i] -= 32
		}
	}
	w.mustFail(pz, "Enter", "a", 1000+rb+gtPrizeFee, nil, "P6 upper-case commit", gtS("commit", string(up)))
	w.mustFail(pz, "Enter", "a", 1000+rb+gtPrizeFee, nil, "P6 non-hex commit", gtS("commit", "zz"+string(up[2:])))
	w.apPEnter(pz, "a", 1000, 1)
	w.apPEnter(pz, "b", 1000, 2)
	w.must(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30}) // a real stake is still accepted
	w.at(132)
	w.mustFail(pz, "Reveal", "b", 0, map[crypto.Hash]uint64{mat: 5}, "MAT with Reveal", gtU("j", 1), gtU("num", 2), gtS("salt", "s-b"))
	w.apPReveal(pz, "a", 0, 1)
	w.apPReveal(pz, "b", 1, 2)
	if w.held(pz, mat) != 30 || w.held(pz, junk) != 777 {
		t.Fatalf("held mat %d junk %d", w.held(pz, mat), w.held(pz, junk))
	}
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "MAT cannot be swept", gtS("scidhex", hex.EncodeToString(mat[:])), gtU("amount", 30))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "DERO cannot be swept", gtS("scidhex", crypto.ZEROHASH.String()), gtU("amount", 1))
	w.mustFail(pz, "SweepAsset", "a", 0, nil, "owner only", gtS("scidhex", junk.String()), gtU("amount", 777))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "more than held", gtS("scidhex", junk.String()), gtU("amount", 778))
	w.must(pz, "SweepAsset", "owner", 0, nil, gtS("scidhex", junk.String()), gtU("amount", 777))
	if w.held(pz, junk) != 0 || w.held(pz, mat) != 30 {
		t.Fatalf("after sweep: junk %d mat %d", w.held(pz, junk), w.held(pz, mat))
	}
	w.at(142)
	w.must(pz, "Draw", "sponsor", 0, nil)
	w.mustFail(pz, "Withdraw", "b", 0, map[crypto.Hash]uint64{mat: 5}, "MAT with Withdraw", gtU("r", 1), gtU("j", 1))
	w.must(pz, "UnstakeMAT", "b", 0, nil, gtU("amount", 30))
	if w.held(pz, mat) != 0 {
		t.Fatalf("mat held %d after the unstake", w.held(pz, mat))
	}
	w.apPrizeConserve(pz, "after the round")
}

// Setter guards of v3: rbond and fee must be >= 1 (the payout cap is >= 1, so a funded prize always drains).
func TestR34V3PrizeGuards(t *testing.T) {
	w := gtNew(t, "owner", "x")
	w.at(100)
	pz := w.apInstall("gt_prize.bas", "owner")
	w.mustFail(pz, "Initialize", "owner", 0, nil, "run once")
	w.mustFail(pz, "SetParams", "owner", 0, nil, "rbond 0", gtU("rbond", 0), gtU("commitw", 10), gtU("revealw", 10), gtU("maxn", 32), gtU("boost", 100), gtU("minmat", 100))
	w.mustFail(pz, "SetFees", "owner", 0, nil, "fee 0", gtU("fee", 0), gtU("minp", 1000))
	w.mustFail(pz, "SetFees", "x", 0, nil, "owner only", gtU("fee", 5), gtU("minp", 1000))
	w.must(pz, "SetFees", "owner", 0, nil, gtU("fee", 5), gtU("minp", 1000))
	w.must(pz, "Freeze", "owner", 0, nil)
	w.mustFail(pz, "Freeze", "owner", 0, nil, "once")
	w.mustFail(pz, "SetFees", "owner", 0, nil, "frozen", gtU("fee", 6), gtU("minp", 1000))
	if err := w.callAnon(pz, "SweepAsset", 0, gtS("scidhex", apSha("t")), gtU("amount", 1)); err == nil {
		t.Fatalf("anonymous SweepAsset accepted")
	}
}

// ---------------------------------------------------------------- gt_prize v3 invariants

// A random model over many rounds: random Funds (any phase, any size, so the prize often exceeds rbond), 0..12
// entrants with random principals, random withholds, random Draw callers and heights, withdrawals in random order
// with double-withdraw and wrong-signer attempts. After EVERY call the SC balance equals the liability; every Draw
// pays MIN(prize, rbond, maxn * fee) to a revealed entry and carries the rest; "burned" equals the model's sum of
// entry fees and forfeited bonds (v3.1: no treasury, nobody withdraws them); at the end every entry is withdrawn
// and the carried prize drains to 0 through one-entrant rounds: the SC holds exactly "burned" (nothing owed is
// stuck). A 64-entry Draw stays below the gas limits.
func TestR34V3PrizeInvariants(t *testing.T) {
	users := r33Names("p", 64)
	for _, seed := range []int64{1, 2, 3} {
		rng := mrand.New(mrand.NewSource(seed))
		w, _, pz := apPrizeReady(t, gtPrizeFee, users...)
		_ = w
		rb, fee, maxn := w.readU(pz, "rbond"), w.readU(pz, "fee"), w.readU(pz, "maxn")
		if seed == 1 { // the 64-entry gas case: a fresh v3 instance with maxn 64
			w = gtNew(t, append([]string{"owner", "sponsor"}, users...)...)
			w.at(100)
			pz = w.apInstall("gt_prize.bas", "owner")
			w.must(pz, "SetParams", "owner", 0, nil, gtU("rbond", 10000), gtU("commitw", 10), gtU("revealw", 10), gtU("maxn", 64), gtU("boost", 100), gtU("minmat", 100))
			w.must(pz, "Freeze", "owner", 0, nil)
			maxn = 64
		}
		capv := vMin(rb, maxn*fee)
		type ent struct {
			who string
			num uint64
			rev bool
		}
		var pending [][2]uint64 // (round, j) entries not yet withdrawn
		burnModel := uint64(0)  // fees + forfeited bonds, counted by the test
		for round := 0; round < 10; round++ {
			r := w.readU(pz, "rd")
			rs := w.readU(pz, "rs")
			w.at(rs)
			if rng.Intn(2) == 0 {
				w.must(pz, "Fund", "sponsor", uint64(1+rng.Intn(40000)), nil)
				w.apPrizeConserve(pz, "Fund")
			}
			n := rng.Intn(13)
			if seed == 1 && round == 0 {
				n = 64
			}
			es := make([]ent, n)
			for j := 0; j < n; j++ {
				es[j] = ent{users[j], uint64(rng.Int63() >> 8), rng.Intn(4) != 0}
				w.apPEnter(pz, users[j], 1000+uint64(rng.Intn(5000)), es[j].num)
				burnModel += fee
				if !es[j].rev {
					burnModel += rb
				}
				w.apPrizeConserve(pz, "Enter")
			}
			if n > 0 {
				w.mustFail(pz, "Enter", users[0], 1000+rb+fee, nil, "one entry per round", gtS("commit", apSha("dup")))
			}
			w.at(rs + 11 + uint64(rng.Intn(10)))
			if rng.Intn(3) == 0 {
				w.must(pz, "Fund", "sponsor", uint64(1+rng.Intn(30000)), nil) // a Fund in the reveal phase
				w.apPrizeConserve(pz, "Fund (reveal phase)")
			}
			var nums []uint64
			var wts []uint64
			var revs []bool
			for j, e := range es {
				nums, revs = append(nums, e.num), append(revs, e.rev)
				wts = append(wts, w.readU(pz, "t"+apU(r)+"_"+apU(uint64(j))))
				if !e.rev {
					continue
				}
				w.apPReveal(pz, e.who, uint64(j), e.num)
				w.apPrizeConserve(pz, "Reveal")
			}
			w.mustFail(pz, "Draw", "sponsor", 0, nil, "reveal phase open")
			w.at(rs + 21 + uint64(rng.Intn(50)))
			prize := w.readU(pz, "prize"+apU(r))
			w.must(pz, "Draw", users[rng.Intn(len(users))], 0, nil)
			w.apPrizeConserve(pz, "Draw")
			win := r33PrizeWinner(nums, wts, revs)
			paid, _ := w.vOptU(pz, "paid"+apU(r))
			if win < 0 {
				if paid != 0 || w.readU(pz, "prize"+apU(r+1)) != prize {
					t.Fatalf("seed %d round %d: no revealer, paid %d, carry %d of %d", seed, r, paid, w.readU(pz, "prize"+apU(r+1)), prize)
				}
			} else {
				if w.readU(pz, "win"+apU(r)) != uint64(win) || paid != vMin(prize, capv) || w.readU(pz, "prize"+apU(r+1)) != prize-paid {
					t.Fatalf("seed %d round %d: win %d (model %d) paid %d (prize %d, cap %d)", seed, r, w.readU(pz, "win"+apU(r)), win, paid, prize, capv)
				}
			}
			if paid > rb || paid > maxn*fee {
				t.Fatalf("seed %d round %d: paid %d above the P1/P2 cap", seed, r, paid)
			}
			for j := range es {
				pending = append(pending, [2]uint64{r, uint64(j)})
			}
			// withdraw a random part now, with double-withdraw and wrong-signer attempts
			keep := pending[:0]
			for _, k := range pending {
				q := apU(k[0]) + "_" + apU(k[1])
				who := users[k[1]]
				if rng.Intn(3) == 0 {
					keep = append(keep, k)
					continue
				}
				if rng.Intn(4) == 0 {
					w.mustFail(pz, "Withdraw", users[(k[1]+1)%64], 0, nil, "wrong signer", gtU("r", k[0]), gtU("j", k[1]))
				}
				_ = q
				w.must(pz, "Withdraw", who, 0, nil, gtU("r", k[0]), gtU("j", k[1]))
				w.apPrizeConserve(pz, "Withdraw")
				w.mustFail(pz, "Withdraw", who, 0, nil, "double withdraw", gtU("r", k[0]), gtU("j", k[1]))
			}
			pending = keep
			if b := w.readU(pz, "burned"); b != burnModel {
				t.Fatalf("seed %d round %d: burned %d, model %d", seed, r, b, burnModel)
			}
			if rng.Intn(4) == 0 {
				w.mustFail(pz, "WithdrawTreasury", "owner", 0, nil, "v3.1: no treasury exit", gtU("amount", 1))
			}
		}
		for _, k := range pending {
			w.must(pz, "Withdraw", users[k[1]], 0, nil, gtU("r", k[0]), gtU("j", k[1]))
		}
		w.apPrizeConserve(pz, "every entry withdrawn")
		// the carried prize drains through one-entrant rounds (the cap is >= 1): nothing is stuck
		for k := 0; w.readU(pz, "prize"+apU(w.readU(pz, "rd"))) > 0; k++ {
			r, rs := w.readU(pz, "rd"), w.readU(pz, "rs")
			w.at(rs)
			w.apPEnter(pz, users[0], 1000, uint64(k))
			burnModel += fee
			w.at(rs + 11)
			w.apPReveal(pz, users[0], 0, uint64(k))
			w.at(rs + 21)
			w.must(pz, "Draw", "sponsor", 0, nil)
			w.must(pz, "Withdraw", users[0], 0, nil, gtU("r", r), gtU("j", 0))
			w.apPrizeConserve(pz, "drain round")
			if k > 200 {
				t.Fatalf("seed %d: the prize does not drain", seed)
			}
		}
		if w.readU(pz, "burned") != burnModel {
			t.Fatalf("seed %d: burned %d, model %d", seed, w.readU(pz, "burned"), burnModel)
		}
		w.heldIs(pz, burnModel, "nothing owed is stuck: every principal, bond and prize paid out; only the burn remains")
		t.Logf("seed %d: %d rounds, cap %d, SC drained to the burn %d (= model)", seed, w.readU(pz, "rd"), capv, burnModel)
		if seed == 1 {
			g := w.gas["gt_prize.bas:Draw"]
			t.Logf("gt_prize v3 Draw max over the run (64 entries in round 0): compute %d (%.1f %%), storage %d", g[0], 100*float64(g[0])/float64(vComputeLimit), g[1])
			vGas(t, w, "gt_prize.bas")
		}
	}
}

// ---------------------------------------------------------------- v3 guard sweeps (mutation-driven)

// TestR34V3AuditGuardSweep: superseded by TestR34R3PortAuditGuardSweep (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

func TestR34V3PrizeGuardSweep(t *testing.T) {
	w := gtNew(t, "owner", "miner", "sponsor", "a", "b", "x")
	w.at(100)
	for _, dep := range []map[crypto.Hash]uint64{{}, {crypto.ZEROHASH: 5}} {
		var signer *rpc.Address
		if len(dep) > 0 {
			signer = w.addr["owner"]
		}
		if _, _, _, err := w.s.SCInstall(gtCodeV3(t, "gt_prize.bas"), dep, rpc.Arguments{}, signer, 0); err == nil {
			t.Fatalf("install accepted (anonymous or with a deposit %v)", dep)
		}
	}
	mat := w.install("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	w.must(mat, "Claim", "owner", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1)) // MAT holders: the
	w.must(mat, "Claim", "b", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))     // simulator refunds a
	pz := w.apInstall("gt_prize.bas", "owner")                                                // reverted MAT deposit only to a holder
	off := w.apInstall("gt_prize.bas", "owner")                                               // never frozen
	mh := hex.EncodeToString(mat[:])
	w.mustFail(off, "Enter", "a", 1000+10000+gtPrizeFee, nil, "not frozen (inside the would-be window)", gtS("commit", apCommitNum(1, "s-a", w.gtAuditAddr("a"))))
	w.mustFail(pz, "SetMAT", "x", 0, nil, "owner only", gtS("scidhex", mh))
	w.mustFail(pz, "SetMAT", "owner", 0, nil, "66 hex", gtS("scidhex", mh+"ab"))
	w.mustFail(pz, "SetMAT", "owner", 0, nil, "v3.1 RA-3: the zero SCID (DERO)", gtS("scidhex", crypto.ZEROHASH.String()))
	w.noDep(pz, "SetMAT", "owner", gtS("scidhex", mh))
	spp := func(rbond, cw, rw, maxn, boost uint64) []rpc.Argument {
		return []rpc.Argument{gtU("rbond", rbond), gtU("commitw", cw), gtU("revealw", rw), gtU("maxn", maxn), gtU("boost", boost), gtU("minmat", 100)}
	}
	w.mustFail(pz, "SetParams", "x", 0, nil, "owner only", spp(10000, 10, 10, 32, 100)...)
	for _, bad := range [][5]uint64{{1000000000001, 10, 10, 32, 100}, {10000, 1000001, 10, 32, 100}, {10000, 10, 1000001, 32, 100}, {10000, 10, 10, 32, 1001}} {
		w.mustFail(pz, "SetParams", "owner", 0, nil, "bounds", spp(bad[0], bad[1], bad[2], bad[3], bad[4])...)
	}
	w.noDep(pz, "SetParams", "owner", spp(10000, 10, 10, 32, 100)...)
	w.noDep(pz, "SetFees", "owner", gtU("fee", gtPrizeFee), gtU("minp", 1000))
	w.at(121)
	w.must(mat, "Finalize", "x", 0, nil, gtU("i", 0))
	w.must(mat, "Finalize", "x", 0, nil, gtU("i", 1))
	m5 := map[crypto.Hash]uint64{mat: 5}
	w.mustFail(pz, "SetParams", "owner", 0, m5, "MAT attached", spp(10000, 10, 10, 32, 100)...)
	w.mustFail(pz, "SetFees", "owner", 0, m5, "MAT attached", gtU("fee", gtPrizeFee), gtU("minp", 1000))
	w.mustFail(pz, "Freeze", "x", 0, nil, "owner only")
	w.mustFail(pz, "Freeze", "owner", 0, m5, "MAT attached")
	w.noDep(pz, "Freeze", "owner") // round 0: Enter <= 131, Reveal 132..141, Draw >= 142
	w.mustFail(pz, "SetParams", "owner", 0, nil, "frozen", spp(10000, 10, 10, 32, 100)...)
	w.mustFail(pz, "SetFees", "owner", 0, nil, "frozen", gtU("fee", gtPrizeFee), gtU("minp", 1000))
	w.mustFail(pz, "SetMAT", "owner", 0, nil, "frozen", gtS("scidhex", mh))
	var junk crypto.Hash
	junk[0], junk[31] = 0x34, 0x34
	w.mustFail(pz, "Fund", "sponsor", 0, nil, "no deposit")
	w.must(pz, "Fund", "sponsor", 5000, map[crypto.Hash]uint64{junk: 777})
	w.mustFail(pz, "StakeMAT", "b", 1, map[crypto.Hash]uint64{mat: 30}, "a DERO deposit")
	w.mustFail(pz, "StakeMAT", "b", 0, nil, "no MAT")
	w.must(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30}) // 30 < minmat 100: no boost
	rb := uint64(10000)
	w.mustFail(pz, "Enter", "a", 999+rb+gtPrizeFee, nil, "under minp", gtS("commit", apCommitNum(1, "s-a", w.gtAuditAddr("a"))))
	w.mustFail(pz, "Enter", "a", 1000+rb+gtPrizeFee, nil, "66 hex", gtS("commit", apCommitNum(1, "s-a", w.gtAuditAddr("a"))+"ab"))
	w.apPEnter(pz, "a", 1000, 1)
	w.apPEnter(pz, "b", 1000, 2)
	w.apPEnter(pz, "x", 1000, 3) // x never reveals in time
	if w.readU(pz, "t0_1") != 1000 {
		t.Fatalf("a stake under minmat was boosted: weight %d", w.readU(pz, "t0_1"))
	}
	w.mustFail(pz, "UnstakeMAT", "b", 0, nil, "locked in this round", gtU("amount", 30))
	w.mustFail(pz, "Withdraw", "a", 0, nil, "not drawn", gtU("r", 0), gtU("j", 0))
	w.at(131)
	w.mustFail(pz, "Reveal", "a", 0, nil, "commit phase", gtU("j", 0), gtU("num", 1), gtS("salt", "s-a"))
	w.at(132)
	w.mustFail(pz, "Enter", "sponsor", 1000+rb+gtPrizeFee, nil, "late", gtS("commit", apCommitNum(1, "s-sponsor", w.gtAuditAddr("sponsor"))))
	w.noDep(pz, "Reveal", "a", gtU("j", 0), gtU("num", 1), gtS("salt", "s-a"))
	w.mustFail(pz, "Reveal", "b", 0, m5, "MAT attached", gtU("j", 1), gtU("num", 2), gtS("salt", "s-b"))
	w.apPReveal(pz, "b", 1, 2)
	w.at(142)
	w.mustFail(pz, "Reveal", "x", 0, nil, "late", gtU("j", 2), gtU("num", 3), gtS("salt", "s-x"))
	w.mustFail(off, "Draw", "x", 0, nil, "not frozen")
	w.mustFail(pz, "Draw", "b", 0, m5, "MAT attached")
	w.noDep(pz, "Draw", "x")
	w.mustFail(pz, "UnstakeMAT", "b", 0, m5, "MAT attached", gtU("amount", 30))
	w.mustFail(pz, "UnstakeMAT", "b", 0, nil, "amount 0", gtU("amount", 0))
	w.mustFail(pz, "UnstakeMAT", "b", 0, nil, "over the stake", gtU("amount", 31))
	w.noDep(pz, "UnstakeMAT", "b", gtU("amount", 30))
	w.mustFail(pz, "Withdraw", "b", 0, m5, "MAT attached", gtU("r", 0), gtU("j", 1))
	w.noDep(pz, "Withdraw", "a", gtU("r", 0), gtU("j", 0))
	w.must(pz, "Withdraw", "b", 0, nil, gtU("r", 0), gtU("j", 1))
	w.must(pz, "Withdraw", "x", 0, nil, gtU("r", 0), gtU("j", 2))
	w.deroIs("x", 1000) // principal only: the bond of a non-revealer is forfeited
	// v3.1 (RA-1/RA-2): the 3 entry fees and x's forfeited bond are burned; no entrypoint pays them to anyone
	if b := w.readU(pz, "burned"); b != 3*gtPrizeFee+rb {
		t.Fatalf("burned %d, want %d", b, 3*gtPrizeFee+rb)
	}
	w.mustFail(pz, "WithdrawTreasury", "owner", 0, nil, "v3.1: removed", gtU("amount", 1))
	w.mustFail(pz, "SweepAsset", "owner", 1, nil, "a DERO deposit", gtS("scidhex", junk.String()), gtU("amount", 777))
	w.mustFail(pz, "SweepAsset", "owner", 0, m5, "MAT attached", gtS("scidhex", junk.String()), gtU("amount", 777))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "amount 0", gtS("scidhex", junk.String()), gtU("amount", 0))
	w.must(pz, "SweepAsset", "owner", 0, nil, gtS("scidhex", junk.String()), gtU("amount", 777))
	w.apPrizeConserve(pz, "after the guard sweep")
	if w.held(pz, junk) != 0 || w.held(pz, mat) != 0 {
		t.Fatalf("assets left: junk %d mat %d", w.held(pz, junk), w.held(pz, mat))
	}
}

// The worked example of gametheory/contracts/gt_audit_commit.md (v3 section), proved through the DVM: the printed
// commits are what the formulas give for test key "A" (a test-only key, not a funded wallet), and the contracts
// accept exactly these preimages (the sponsor and the auditor reveal round 0; the prize entrant reveals 12345).
func TestR34V3CommitVector(t *testing.T) {
	const (
		ans    = "829e58c1aec4ad7a4f8d57cf50b2455151d0188551f3efec357f78e6a2574d0c" // sha256("d1g3st")
		sCom   = "6656009a92c7c156889aa98f9574a8ff1b137873b78ce75bd6e8871f6584a5e2"
		aCom   = "b5b3f461ecc1f3e891dd3fd7a0e36657a4a82f5e21c1af08195b7bf2414450d2"
		pCom   = "e8238af58c2781f4b60122ca32da7b40322bf9241a40fbff66536f8fa875d792"
		addrA  = "dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva"
		prizeN = uint64(12345)
	)
	w, sc := apAuditReady(t, 16, "A", "other")
	if w.gtAuditAddr("A") != addrA || apSha("d1g3st") != ans {
		t.Fatalf("test key A address %s", w.gtAuditAddr("A"))
	}
	if apSponsorCommit(ans, 0, "pepper") != sCom || apAuditorCommit(ans, 0, "s-A", addrA) != aCom || apCommitNum(prizeN, "s-A", addrA) != pCom {
		t.Fatalf("vector: %s %s %s", apSponsorCommit(ans, 0, "pepper"), apAuditorCommit(ans, 0, "s-A", addrA), apCommitNum(prizeN, "s-A", addrA))
	}
	w.at(apStart)
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", sCom))
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, 0), nil, gtU("a", 0), gtS("commit", aCom)) // v3.2: bond + efee_r
	w.at(221)
	w.apSponsor(sc, 0, ans, "pepper")
	w.at(241)
	w.apReveal(sc, 0, 0, "A", ans)
	w2, _, pz := apPrizeReady(t, gtPrizeFee, "A")
	w2.must(pz, "Enter", "A", 1000+10000+gtPrizeFee, nil, gtS("commit", pCom))
	w2.at(111)
	w2.apPReveal(pz, "A", 0, prizeN)
}

// R34 verifier V1 (P4 hole closed): before v3-fix, StakeMAT was accepted before Freeze and SetMAT could still
// re-point "mat", so the owner could SetMAT(other) and then SweepAsset the staked MAT. Now StakeMAT and SweepAsset
// run only after Freeze and SetMAT only before it (and SetMAT refuses attached MAT), so "mat" is fixed for every
// stake and every sweep. The test replays the verifier's sequence and checks every step is refused.
func TestR34V3PrizeMatFixedForStakes(t *testing.T) {
	w := gtNew(t, "owner", "sponsor", "b")
	w.at(100)
	mat := w.install("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	w.must(mat, "Claim", "owner", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
	w.must(mat, "Claim", "b", gtBond, nil, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
	w.at(121)
	w.must(mat, "Finalize", "b", 0, nil, gtU("i", 0))
	w.must(mat, "Finalize", "b", 0, nil, gtU("i", 1))
	pz := w.apInstall("gt_prize.bas", "owner")
	mh := hex.EncodeToString(mat[:])
	other := "5555555555555555555555555555555555555555555555555555555555555555"
	var junk crypto.Hash
	junk[0], junk[31] = 0x34, 0x34
	w.must(pz, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	// pre-freeze: no stake, no sweep, and SetMAT refuses attached MAT
	w.mustFail(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30}, "V1 stake before Freeze")
	w.must(pz, "Fund", "sponsor", 1000, map[crypto.Hash]uint64{junk: 777}) // a stray asset held before Freeze
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "V1 sweep before Freeze", gtS("scidhex", junk.String()), gtU("amount", 777))
	w.mustFail(pz, "SetMAT", "owner", 0, map[crypto.Hash]uint64{mat: 5}, "MAT attached to SetMAT", gtS("scidhex", other))
	if w.held(pz, mat) != 0 || w.held(pz, junk) != 777 {
		t.Fatalf("pre-freeze held mat %d junk %d", w.held(pz, mat), w.held(pz, junk))
	}
	w.must(pz, "Freeze", "owner", 0, nil)
	// post-freeze: the stake is accepted, "mat" cannot be re-pointed, staked MAT cannot be swept
	w.must(pz, "StakeMAT", "b", 0, map[crypto.Hash]uint64{mat: 30})
	w.mustFail(pz, "SetMAT", "owner", 0, nil, "V1 re-point after Freeze", gtS("scidhex", other))
	w.mustFail(pz, "SweepAsset", "owner", 0, nil, "V1 sweep staked MAT", gtS("scidhex", mh), gtU("amount", 30))
	if w.held(pz, mat) != 30 || w.readU(pz, "ms"+w.raw("b")) != 30 {
		t.Fatalf("after the refused sweep: held mat %d", w.held(pz, mat))
	}
	w.must(pz, "SweepAsset", "owner", 0, nil, gtS("scidhex", junk.String()), gtU("amount", 777)) // the stray asset still sweeps
	if w.held(pz, junk) != 0 || w.held(pz, mat) != 30 {
		t.Fatalf("after the junk sweep: junk %d mat %d", w.held(pz, junk), w.held(pz, mat))
	}
	t.Logf("V1 closed: staked MAT held %d after every owner path was tried", w.held(pz, mat))
}

// ---------------------------------------------------------------- v3.1: re-audit loop 1 PoCs flipped

// TestR34V31AuditCarryDrainClosed: superseded by TestR34R3PortV31AuditCarryDrainClosed (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// TestR34V31AuditSquatNeverFree: superseded by TestR34R3PortV31AuditSquatNeverFree (dvm/r34r3_gt_audit_test.go), the same
// assertions with the gt_audit v3.2 deposit bond + efee_r (D-GT-41). Removed in the r34r3 port.

// RA-1 (re-audit PoC TestR34ReauditPrizeOwnerFreeWithhold, branch r34r-gt_prize-1): v3 paid o2's forfeited bond to
// the owner's treasury, so the owner coalition's withhold gained +10,000 = paid1. v3.1 burns it and has no
// WithdrawTreasury: the same sequence now gains nothing over revealing honestly (the P1 bound holds for the owner).
func TestR34V31PrizeOwnerWithholdNotFree(t *testing.T) {
	w, _, pz := apPrizeReady(t, gtPrizeFee, "o2", "h")
	rb, fee := w.readU(pz, "rbond"), w.readU(pz, "fee")
	rs := apPrizeCarry(t, w, pz, 50000)
	w.apPEnter(pz, "owner", 1000, 0)
	w.apPEnter(pz, "o2", 1000, 2000)
	w.apPEnter(pz, "h", 1000, 500)
	w.at(rs + 11)
	w.apPReveal(pz, "h", 2, 500)
	w.apPReveal(pz, "owner", 0, 0) // o2 withholds: sd 500 % 2000 -> the owner (j0) wins; all-reveal would pick h
	if (500+0+2000)%3000 < 2000 {
		t.Fatalf("scenario setup: all-reveal must pick h")
	}
	w.at(rs + 21)
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "win1") != 0 || w.readU(pz, "paid1") != rb || w.readU(pz, "forf1") != rb {
		t.Fatalf("win1 %d paid1 %d forf1 %d", w.readU(pz, "win1"), w.readU(pz, "paid1"), w.readU(pz, "forf1"))
	}
	w.must(pz, "Withdraw", "owner", 0, nil, gtU("r", 1), gtU("j", 0))
	w.must(pz, "Withdraw", "o2", 0, nil, gtU("r", 1), gtU("j", 1))
	w.must(pz, "Withdraw", "h", 0, nil, gtU("r", 1), gtU("j", 2))
	if b := w.readU(pz, "burned"); b != 3*fee+rb {
		t.Fatalf("burned %d, want %d", b, 3*fee+rb)
	}
	w.mustFail(pz, "WithdrawTreasury", "owner", 0, nil, "RA-1: no treasury exit", gtU("amount", 3*fee+rb))
	in := 2 * (1000 + rb + fee)
	outOwner := 1000 + rb + rb // principal + bond + paid1
	w.deroIs("owner", outOwner)
	w.deroIs("o2", 1000) // principal only: the bond is burned
	w.deroIs("h", 1000+rb)
	net := int64(outOwner+1000) - int64(in)
	honestNet := int64(2*(1000+rb)) - int64(in) // all reveal: h wins, the coalition gets principals and bonds back
	t.Logf("RA-1 CLOSED: owner coalition in %d out %d net %+d; honest reveal nets %+d; deviation gain %+d (v3: +10000)",
		in, outOwner+1000, net, honestNet, net-honestNet)
	if net > honestNet {
		t.Fatalf("withholding still gains the owner coalition %+d", net-honestNet)
	}
	w.apPrizeConserve(pz, "after the round")
	w.heldIs(pz, 3*fee+rb+w.readU(pz, "prize2"), "the burn and the carried prize remain")
}

// RA-2 (re-audit PoC TestR34ReauditPrizeOwnerFreeSybilFill): v3 returned all 32 entry fees to the owner through
// WithdrawTreasury, so the owner's fill netted +paid. v3.1 burns the fees: the owner's fill nets paid - maxn * fee
// <= 0, the same as anyone's (the P2 bound holds for the owner); the lockout remains a stated residual.
func TestR34V31PrizeOwnerSybilFillNotFree(t *testing.T) {
	sy := r33Names("s", 32)
	w, _, pz := apPrizeReady(t, gtPrizeFee, append(sy, "h")...)
	rb, fee, minp, maxn := w.readU(pz, "rbond"), w.readU(pz, "fee"), w.readU(pz, "minp"), w.readU(pz, "maxn")
	rs := apPrizeCarry(t, w, pz, 50000)
	for i, n := range sy {
		w.apPEnter(pz, n, minp, uint64(i))
	}
	w.mustFail(pz, "Enter", "h", 50000+rb+fee, nil, "round full (residual: lockout)",
		gtS("commit", apCommitNum(7, "s-h", w.gtAuditAddr("h"))))
	w.at(rs + 11)
	for i, n := range sy {
		w.apPReveal(pz, n, uint64(i), uint64(i))
	}
	w.at(rs + 21)
	w.must(pz, "Draw", "sponsor", 0, nil)
	paid, win := w.readU(pz, "paid1"), w.readU(pz, "win1")
	var out uint64
	for i, n := range sy {
		w.must(pz, "Withdraw", n, 0, nil, gtU("r", 1), gtU("j", uint64(i)))
		out += minp + rb
	}
	out += paid
	w.deroIs(sy[win], minp+rb+paid)
	if b := w.readU(pz, "burned"); b != maxn*fee {
		t.Fatalf("burned %d, want %d", b, maxn*fee)
	}
	w.mustFail(pz, "WithdrawTreasury", "owner", 0, nil, "RA-2: no treasury exit", gtU("amount", maxn*fee))
	w.deroIs("owner", 0)
	in := maxn * (minp + rb + fee)
	net := int64(out) - int64(in)
	t.Logf("RA-2 CLOSED: owner Sybil fill in %d out %d net %+d (v3: +10000); honest entry refused (residual)", in, out, net)
	if net > 0 || net != int64(paid)-int64(maxn*fee) || paid != rb {
		t.Fatalf("net %d paid %d", net, paid)
	}
	w.apPrizeConserve(pz, "after the fill")
	w.heldIs(pz, maxn*fee+w.readU(pz, "prize2"), "the burn and the carried prize remain")
}

// RA-3 (low, re-audit PoC TestR34ReauditPrizeSetMATZeroBricks): SetMAT refuses the zero SCID, so DERO can never be
// "mat" and Fund / Enter stay usable after Freeze.
func TestR34V31PrizeSetMATZeroRefused(t *testing.T) {
	w := gtNew(t, "owner", "sponsor", "h")
	w.at(100)
	pz := w.apInstall("gt_prize.bas", "owner")
	w.mustFail(pz, "SetMAT", "owner", 0, nil, "RA-3: zero SCID", gtS("scidhex", crypto.ZEROHASH.String()))
	w.must(pz, "Freeze", "owner", 0, nil)
	w.must(pz, "Fund", "sponsor", 5000, nil)
	w.must(pz, "Enter", "h", 1000+10000+gtPrizeFee, nil, gtS("commit", apCommitNum(1, "s-h", w.gtAuditAddr("h"))))
	w.apPrizeConserve(pz, "after Fund and Enter")
}
