package dvm

// R34 independent audit of gametheory/contracts/gt_service.bas (post-R33 code; D-21 NON-CONSENSUS: tests only, no
// DVM semantics or gas change). Each test is a proof of concept for one finding of the R34 audit report
// (scratchpad r34/reports/audit-gt_service.md, findings SV-01..SV-08). A test PASSES when it demonstrates the
// finding's mechanism on the CURRENT contract (it asserts the problematic behaviour), so a future fix must flip the
// assertion. "Check" tests (SV-C*) assert that a suspected issue does NOT exist (REFUTED leads).
// Reuses gtWorld (r32_gametheory_test.go), svRun (r33_verify_service_test.go) and the r33 audit helpers.
// Simulator artefact (as in r32/r33): a deposit is credited to the SC without being debited from the sender, so a
// sender's balance shows only what the SC SENT it (plus reverted deposits); the SC's own balance (w.held) is exact.

// W34-4 port: these PoCs install through gtCode, i.e. the FROZEN R33 source (gametheory/contracts/r33/), so they keep
// pinning the R33 behaviour the audit found. Their flipped counterparts run on the v3 source (gtCodeV3) in
// r34_v3_attest_service_test.go (TestR34V3Svc*): each SV-xx assertion there is the fix.

import (
	"encoding/hex"
	"math"
	"math/big"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

func svHex(h crypto.Hash) string { return hex.EncodeToString(h[:]) }

// SV-01 (medium): first-writer-wins + public SC_CALL arguments: a copier who lands Notarize(doc) first is recorded
// as the submitter ("by"+doc), the victim's tx reverts. The R33 A16 fix (record SIGNER) turns the known front-run
// (GT-A16 info) into a provenance theft: the on-chain record now names the copier as the author.
func TestR34AuditSvcFrontRunAttribution(t *testing.T) {
	r := svStart(t, "victim", "copier")
	r.setMAT("owner")
	r.freeze()
	r.at(200)
	doc := "4d2f0c9a1e7b3f5d8c6a2b4e9f1d3c5a7b9e2d4f6a8c1e3b5d7f9a2c4e6b8d0f" // the victim's digest (64 hex)
	// the copier saw the victim's pending SC_CALL (args are plaintext SCDATA) and is mined first
	r.notarize("copier", doc, 1000)
	// the victim's own tx lands after it and reverts: first writer wins
	r.notarize("victim", doc, 1000)
	if got := r.w.read(r.sc, "by"+doc); got != r.w.raw("copier") {
		t.Fatalf("by<doc> = %x, want the copier", got)
	}
	if r.w.read(r.sc, "by"+doc) == r.w.raw("victim") {
		t.Fatalf("victim recorded")
	}
	// the copier is also an ordinary fee payer of epoch 2: its rebate claim works like any other
	r.at(300)
	r.claim("copier", 2)
	t.Logf("SV-01 CONFIRMED: by<doc> names the copier; the victim's Notarize reverted (first writer wins)")
	r.drain()
}

// SV-02 (low): StakeMAT has no frozen check and SetMAT can be called repeatedly before Freeze, while "ms"+signer is
// a token-agnostic counter. The owner (pre-freeze) can switch "mat", stake its own token Y, switch back to X and
// unstake the X a user staked; the user's UnstakeMAT then over-sends and reverts forever. Then Freeze looks clean.
func TestR34AuditSvcSetMATSwapTheft(t *testing.T) {
	r := svStart(t, "u1", "x")
	w := r.w
	Y := w.install("gt_attest.bas", "owner") // a second MAT-like token the owner controls
	w.must(Y, "Freeze", "owner", 0, nil)
	r.earn("u1", 90)                                                                        // u1: 100 X (r.mat)
	w.must(Y, "Claim", "owner", gtBond, nil, gtU("from", 90), gtU("upto", 90), gtU("k", 1)) // owner: 100 Y
	r.at(121)
	w.must(r.mat, "Finalize", "x", 0, nil, gtU("i", 0))
	w.must(Y, "Finalize", "x", 0, nil, gtU("i", 0))
	w.tokenIs(r.mat, "u1", 100)
	w.tokenIs(Y, "owner", 100)
	r.at(150) // epoch 1, NOT frozen
	w.must(r.sc, "SetMAT", "owner", 0, nil, gtS("scidhex", svHex(r.mat)))
	w.must(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 100}) // allowed before Freeze
	w.must(r.sc, "SetMAT", "owner", 0, nil, gtS("scidhex", svHex(Y)))
	w.must(r.sc, "StakeMAT", "owner", 0, map[crypto.Hash]uint64{Y: 100})
	w.must(r.sc, "SetMAT", "owner", 0, nil, gtS("scidhex", svHex(r.mat)))
	r.at(250) // epoch 2
	w.must(r.sc, "UnstakeMAT", "owner", 0, nil, gtU("amount", 100))
	w.tokenIs(r.mat, "owner", 100) // the owner now holds u1's 100 X
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.mustFail(r.sc, "UnstakeMAT", "u1", 0, nil, "SC holds no X any more", gtU("amount", 100))
	if got := w.held(r.sc, r.mat); got != 0 {
		t.Fatalf("SC holds %d X", got)
	}
	if got := w.held(r.sc, Y); got != 100 {
		t.Fatalf("SC holds %d Y", got)
	}
	if got := w.readU(r.sc, "ms"+w.raw("u1")); got != 100 {
		t.Fatalf("ms u1 = %d", got)
	}
	t.Logf("SV-02 CONFIRMED: owner took u1's 100 X via a pre-freeze SetMAT swap; u1's stake (ms=100) is unpayable; 100 Y stranded")
}

// SV-03 (low): SetParams does not bound minmat below. With minmat = 0, boosted() only needs the "ms" key to exist,
// so an address that staked once and unstaked everything keeps the boost forever with zero MAT staked.
func TestR34AuditSvcMinmatZeroPermanentBoost(t *testing.T) {
	r := svStart(t, "u1", "u2", "x")
	w := r.w
	r.l.do(true, "SetParams", "owner", 0, nil, nil, svParams(1000, 50, 100, 100, 0)...)
	r.m.minmat = 0
	r.setMAT("owner")
	r.freeze()
	r.earn("u1", 90)
	r.at(121)
	w.must(r.mat, "Finalize", "x", 0, nil, gtU("i", 0))
	w.refund["u1"] += gtBond // gt_attest returned the bond: outside the service ledger
	r.at(150)
	r.stakeMAT("u1", 1)
	r.at(250)
	r.unstakeMAT("u1", 1)
	if got := w.readU(r.sc, "ms"+w.raw("u1")); got != 0 {
		t.Fatalf("ms = %d", got)
	}
	r.at(350)
	r.notarize("u1", "zero-stake", 1000)
	r.notarize("u2", "no-stake", 1000)
	wu1 := w.readU(r.sc, "w3:"+w.raw("u1"))
	wu2 := w.readU(r.sc, "w3:"+w.raw("u2"))
	if wu1 != 2000 || wu2 != 1000 {
		t.Fatalf("weights u1 %d u2 %d", wu1, wu2)
	}
	t.Logf("SV-03 CONFIRMED: minmat=0: u1 with 0 MAT staked gets weight %d (boosted) vs %d", wu1, wu2)
	r.drain()
}

// SV-04 (low): only StakeMAT reads ASSETVALUE, and only for "mat". Any other asset (or MAT sent to another
// entrypoint) is credited to the SC (dvm/sc.go:209-215) and no path can ever send it out.
func TestR34AuditSvcStrayAssets(t *testing.T) {
	r := svStart(t, "u1", "x")
	w := r.w
	r.setMAT("owner")
	r.freeze()
	r.earn("u1", 90)
	r.at(121)
	w.must(r.mat, "Finalize", "x", 0, nil, gtU("i", 0))
	r.at(200)
	w.must(r.sc, "Notarize", "u1", 1000, map[crypto.Hash]uint64{r.mat: 40}, gtS("doc", "a"))
	w.must(r.sc, "Sponsor", "x", 500, map[crypto.Hash]uint64{r.mat: 30})
	r.at(300)
	w.must(r.sc, "ClaimRebate", "u1", 0, map[crypto.Hash]uint64{r.mat: 20}, gtU("e", 2))
	w.must(r.sc, "WithdrawTreasury", "owner", 0, map[crypto.Hash]uint64{r.mat: 10}, gtU("amount", w.readU(r.sc, "treasury")))
	if got := w.held(r.sc, r.mat); got != 100 {
		t.Fatalf("SC holds %d MAT", got)
	}
	if w.vExists(r.sc, "ms"+w.raw("u1")) {
		t.Fatalf("u1 has a stake record")
	}
	w.mustFail(r.sc, "UnstakeMAT", "u1", 0, nil, "no stake record", gtU("amount", 100))
	t.Logf("SV-04 CONFIRMED: 100 MAT held by the SC with sum(ms)=0 and no exit path; DERO side drained to %d", w.held(r.sc, crypto.ZEROHASH))
}

// SV-05 (low, owner parameter): epoch is only bounded below by 1. The claim window is 10 epochs, so epoch = 1 gives
// a 10-block window (~3 min at 18 s/block); a payer who misses it loses the rebate to the treasury via Sweep, and the
// owner withdraws it.
func TestR34AuditSvcShortClaimWindow(t *testing.T) {
	r := svStart(t, "u1", "x")
	r.l.do(true, "SetParams", "owner", 0, nil, nil, svParams(1000, 50, 100, 1, 100)...)
	r.m.epoch = 1
	r.setMAT("owner")
	r.freeze()
	r.at(200)
	r.notarize("u1", "a", 1000) // epoch 200
	r.at(211)                   // 11 blocks later
	r.claim("u1", 200)          // refused: window was [201, 210]
	r.sweep("x", 200)
	if got := r.w.readU(r.sc, "treasury"); got != 1000 {
		t.Fatalf("treasury %d", got)
	}
	r.withdrawTreasury("owner", 1000)
	t.Logf("SV-05 CONFIRMED: epoch=1 -> u1's 500 rebate went to the owner 11 blocks after the fee")
	r.l.balances(r.names...)
}

// SV-06 (low, design): a sponsor-only pool rolls into the NEXT epoch that sees any call; the first caller of that
// epoch who notarizes alone captures the whole rolled subsidy for one minimum fee.
func TestR34AuditSvcRollSnipe(t *testing.T) {
	r := svStart(t, "sp", "x")
	r.setMAT("owner")
	r.freeze()
	r.at(200)
	r.sponsor("sp", 1000000) // epoch 2, no payer
	r.at(500)
	r.notarize("x", "snipe", 1000) // epoch 5: the roll moves 1,000,000 here
	r.at(600)
	r.claim("x", 5)
	if got := r.l.recv["x"]; got != 1000500 {
		t.Fatalf("x received %d", got)
	}
	t.Logf("SV-06 CONFIRMED: one 1000-atomic Notarize collected %d (the whole rolled sponsor pool + its own 500)", r.l.recv["x"])
	r.drain()
}

// SV-07 (info): the 1e-5 scaled path rounds every claimant down by up to pp/1e5 and the remainder goes to the treasury
// (owner); a claimant below 1e-5 of the epoch weight gets 0 there. Reachable only when pp > 2^64/wt.
func TestR34AuditSvcScaledPathRounding(t *testing.T) {
	pp, ww := uint64(2000000000000), uint64(20000000000) // pool 2e12 (~ total supply scale), W 2e10
	small := uint64(100000)                              // 5e-6 of W
	wbig := uint64(10000000000)
	if pp <= math.MaxUint64/wbig {
		t.Fatalf("not on the scaled path")
	}
	pb := svPay(pp, wbig, ww)
	exact := pp / 2
	t.Logf("SV-07: big claimant (w/W=0.5) paid %d of exact %d (diff %d)", pb, exact, exact-pb)
	if pp > math.MaxUint64/small {
		t.Fatalf("small claimant unexpectedly on the scaled path")
	}
	// exact path for the small claimant: pp*small fits
	t.Logf("SV-07: small claimant exact path pays %d", svPay(pp, small, ww))
	// formula-only check of the zero-share case (svPay mirrors gt_service.bas BASIC 84-93)
	pz, wz, Wz := uint64(18446744073709551), uint64(100000), uint64(20000000000000)
	ex := new(big.Int).Div(new(big.Int).Mul(new(big.Int).SetUint64(pz), new(big.Int).SetUint64(wz)), new(big.Int).SetUint64(Wz))
	if got := svPay(pz, wz, Wz); got != 0 || ex.Sign() == 0 {
		t.Fatalf("zero-share case: paid %d exact %s", got, ex)
	}
	t.Logf("SV-07: on the scaled path a share below 1e-5 of W pays 0 (exact %s); needs pool > 2^64/w (1.8e16 here, above total supply)", ex)
}

// SV-C1 (REFUTED lead): Uint64 wrap of (e + 1) * epoch / (e + 11) * epoch with a huge e argument passes the timing
// guards, but no key exists for such e, so ClaimRebate and Sweep still refuse; and Notarize's 64-byte doc fits the
// 20,000 storage cap.
func TestR34AuditSvcCheckWrapArgsAndGas(t *testing.T) {
	r := svStart(t, "u1", "x")
	r.setMAT("owner")
	r.freeze()
	r.at(200)
	r.notarize("u1", "a", 1000)
	r.at(300)
	for _, e := range []uint64{math.MaxUint64, math.MaxUint64 - 10, math.MaxUint64 - 5, math.MaxUint64/100 + 1} {
		r.w.mustFail(r.sc, "ClaimRebate", "u1", 0, nil, "no key", gtU("e", e))
		r.w.mustFail(r.sc, "Sweep", "x", 0, nil, "no key", gtU("e", e))
	}
	doc := ""
	for len(doc) < 64 {
		doc += "f"
	}
	gc, gs, err := r.w.callFee(r.sc, "Notarize", "u1", 1000, 20000, gtS("doc", doc))
	if err != nil {
		t.Fatalf("64-byte Notarize under fee cap: %v", err)
	}
	t.Logf("SV-C1: Notarize(64-byte doc) compute %d storage %d (cap 20000)", gc, gs)
	if gs > vStorageLimit || gc >= vComputeLimit {
		t.Fatalf("gas over limit")
	}
}
