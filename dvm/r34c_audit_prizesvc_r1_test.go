package dvm

// R34 closure, INDEPENDENT AUDIT round 1 of gt_prize v3.2 (gametheory/contracts/r34/gt_prize_v32.bas) and gt_service
// v3.1 (gametheory/contracts/r34/gt_service_v31.bas). D-21 NON-CONSENSUS: test file only. The auditor's PoCs (each
// passed on the pre-fix sources of commit 6ed1dfba) are turned into regressions on the fixed sources, or, for an
// ACCEPTED finding, into a test that bounds the residual (see the sidecar .md "Stated limits"). Helpers are prefixed aud1.
//   AUD1-S1  service: the owner captured a known sponsor's whole subsidy at zero net cost (fees came back via treasury)
//            FIXED: the f - r part waits in T<e> and settles to "burned" when the epoch's payers shared a subsidy
//   AUD1-S2  service: nothing tied minw to fee, one Commit could reach minw    FIXED: Freeze needs minw >= 5 boosted fees
//   AUD1-S3  service: an upper-case h was charged but never revealable         FIXED: Commit 75 HEX(HEXDECODE(h)) == h
//   AUD1-S4  service: tipping W over minw takes a weight share of S            ACCEPTED (the subsidy's purpose), bounded
//   AUD1-P1  prize: Fund before Freeze had no exit                             FIXED: Fund 12 needs Freeze
//   AUD1-P2  prize: a reused (num, salt) lets a later entrant steer            ACCEPTED (client rule), bounded
//   AUD1-P3  prize: a censoring known funder gets its fund back                FIXED part: Fund 14 refused after the
//            commit phase; ACCEPTED residual (censorship class RA2-I1), funder gain bounded at 0

import (
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// AUD1-S1 regression. Sponsor 1,000,000 in epoch 2; the owner alone buys W = minw (10 Commits in the last block). The
// owner's rebate is 1,005,000, but the epoch's treasury share (5,000) settles to "burned" at its last claim (settle:
// epool 1,005,000 > F 5,000), so WithdrawTreasury has nothing: the owner nets exactly the stated bound 995,000, not S.
// Epoch 3: the owner commits BEFORE the sponsor arrives (timing cannot dodge the burn). Epoch 5: no subsidy, the
// treasury share settles to the treasury and the owner withdraws it.
func TestR34cAud1SvcOwnerCaptureBounded(t *testing.T) {
	r := svcStart(t, svcV31, "sp")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	w.at(299)
	for i := 0; i < 10; i++ {
		r.commit("owner", "owner-doc-"+string(rune('a'+i)), "s")
	}
	if w.readU(r.sc, "W2") != w.readU(r.sc, "minw") || w.readU(r.sc, "T2") != 5000 || w.readU(r.sc, "treasury") != 0 {
		t.Fatalf("scenario: W2 %d T2 %d treasury %d", w.readU(r.sc, "W2"), w.readU(r.sc, "T2"), w.readU(r.sc, "treasury"))
	}
	r.check31()
	w.at(300)
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "W reached minw", gtU("e", 2))
	w.must(r.sc, "ClaimRebate", "owner", 0, nil, gtU("e", 2))
	r.check31()
	if w.readU(r.sc, "treasury") != 0 || w.readU(r.sc, "burned") != 5000 {
		t.Fatalf("AUD1-S1 not fixed: treasury %d burned %d", w.readU(r.sc, "treasury"), w.readU(r.sc, "burned"))
	}
	w.mustFail(r.sc, "WithdrawTreasury", "owner", 0, nil, "nothing to withdraw", gtU("amount", 1))
	w.deroIs("owner", 1005000)
	net := int64(1005000) - int64(10*1000)
	bound := int64(1000000) - int64(10000*100/(100+0)*(100-50)/100)
	if net > bound {
		t.Fatalf("owner net %d above the stated bound %d", net, bound)
	}
	// epoch 3: commits first, sponsorship later in the same epoch
	w.at(301)
	for i := 0; i < 10; i++ {
		r.commit("owner", "e3-"+string(rune('a'+i)), "s")
	}
	w.at(350)
	w.must(r.sc, "Sponsor", "sp", 200000, nil)
	w.at(400)
	w.must(r.sc, "ClaimRebate", "owner", 0, nil, gtU("e", 3))
	r.check31()
	if w.readU(r.sc, "burned") != 10000 || w.readU(r.sc, "treasury") != 0 {
		t.Fatalf("epoch 3: burned %d treasury %d", w.readU(r.sc, "burned"), w.readU(r.sc, "treasury"))
	}
	// epoch 5: no subsidy -> the treasury share is the owner's revenue, as in v3
	w.at(500)
	r.commit("sp", "e5", "s")
	w.at(600)
	w.must(r.sc, "ClaimRebate", "sp", 0, nil, gtU("e", 5))
	r.check31()
	if w.readU(r.sc, "treasury") != 500 || w.readU(r.sc, "burned") != 10000 {
		t.Fatalf("epoch 5: treasury %d burned %d", w.readU(r.sc, "treasury"), w.readU(r.sc, "burned"))
	}
	w.must(r.sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", 500))
	w.deroIs("owner", 1005000+(200000+5000)+500)
	r.check31()
	t.Logf("AUD1-S1 FIXED: the owner's own minw capture of S = 1,000,000 nets %d = the stated bound %d (treasury share 5,000 burned, WithdrawTreasury refused); commits before the sponsor also burn; a no-subsidy epoch pays the treasury 500", net, bound)
}

// AUD1-S1 Sweep path: the burn also applies when the epoch settles by Sweep (a payer never claimed).
func TestR34cAud1SvcSettleBySweep(t *testing.T) {
	r := svcStart(t, svcV31, "sp", "a", "b")
	w := r.w
	w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", 10000))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000, nil)
	for i := 0; i < 5; i++ {
		r.commit("a", "a"+string(rune('a'+i)), "s")
		r.commit("b", "b"+string(rune('a'+i)), "s")
	}
	w.at(300)
	w.must(r.sc, "ClaimRebate", "a", 0, nil, gtU("e", 2))
	r.check31()
	if w.readU(r.sc, "burned") != 0 {
		t.Fatalf("settled before the last claim")
	}
	w.at(300 + 4800)
	w.must(r.sc, "Sweep", "x", 0, nil, gtU("e", 2))
	r.check31()
	// AUD6-S1 (closure round 3): a subsidised epoch (epool 6,000 > F 5,000) burns ALL of T = 5,000, none to the
	// treasury (the AUD2-S1 MIN(T, epool - F) = 1,000 rule let the owner's f - r come back; Sponsor now needs >= fee)
	if w.readU(r.sc, "burned") != 5000 {
		t.Fatalf("Sweep did not burn the subsidy shared: burned %d", w.readU(r.sc, "burned"))
	}
	t.Logf("AUD1-S1 Sweep path: burned %d, treasury %d (b's unclaimed share)", w.readU(r.sc, "burned"), w.readU(r.sc, "treasury"))
}

// AUD1-S2 regression. Freeze refuses minw < 5 * fee * (100 + boost) / 100 (one boosted Commit is at most a fifth of
// minw). The auditor's parameters (fee 10,000, default minw 10,000) cannot freeze; minw 99,999 cannot; 100,000 can, and
// the one-Commit last-block snipe then stays below minw: the sniper gets its own rebate, the sponsor refunds in full.
func TestR34cAud1SvcMinWFeeBound(t *testing.T) {
	r := svcStart(t, svcV31, "sp", "atk")
	w := r.w
	w.must(r.sc, "SetParams", "owner", 0, nil, svParams(10000, 50, 100, 100, 100)...)
	w.mustFail(r.sc, "Freeze", "owner", 0, nil, "AUD1-S2: minw 10,000 < 5 boosted fees 100,000")
	w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", 99999))
	w.mustFail(r.sc, "Freeze", "owner", 0, nil, "AUD1-S2: minw 99,999")
	w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", 100000))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	w.at(299)
	r.commit("atk", "snipe", "s")
	w.at(300)
	w.must(r.sc, "RefundSponsor", "sp", 0, nil, gtU("e", 2))
	w.must(r.sc, "ClaimRebate", "atk", 0, nil, gtU("e", 2))
	w.deroIs("atk", 5000)
	w.deroIs("sp", 1000000)
	r.check31()
	// boost 1000: one boosted Commit weighs 11 fees, so minw must be >= 55 fees
	r2 := svcStart(t, svcV31)
	r2.w.must(r2.sc, "SetParams", "owner", 0, nil, svParams(1000, 9, 1000, 100, 100)...)
	r2.w.mustFail(r2.sc, "Freeze", "owner", 0, nil, "AUD1-S2: boost 1000 needs minw >= 55,000")
	r2.w.must(r2.sc, "SetMinW", "owner", 0, nil, gtU("minw", 55000))
	r2.w.must(r2.sc, "Freeze", "owner", 0, nil)
	t.Logf("AUD1-S2 FIXED: fee 10,000 freezes only with minw >= 100,000; the one-Commit snipe got 5,000 (own rebate), the sponsor refunded 1,000,000; boost 1000 needs 55,000")
}

// AUD1-S3 regression. An upper-case (or any non-lower-case-hex) h is refused at Commit: no fee charged, no weight.
func TestR34cAud1SvcUpperHexRefused(t *testing.T) {
	r := svcStart(t, svcV31, "u")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	lo := sv3H("doc-u", w.gtAuditAddr("u"), "s")
	up := ""
	for _, c := range lo {
		if c >= 'a' && c <= 'f' {
			c -= 32
		}
		up += string(c)
	}
	w.mustFail(r.sc, "Commit", "u", w.readU(r.sc, "fee"), nil, "AUD1-S3: upper-case h", gtS("h", up))
	w.mustFail(r.sc, "Commit", "u", w.readU(r.sc, "fee"), nil, "AUD1-S3: not hex", gtS("h", "zz"+lo[2:]))
	if w.vExists(r.sc, "W2") {
		t.Fatalf("a refused Commit opened the epoch")
	}
	r.check31()
	w.must(r.sc, "Commit", "u", w.readU(r.sc, "fee"), nil, gtS("h", lo))
	w.at(201)
	if err := r.reveal("u", "doc-u", "s"); err != nil {
		t.Fatalf("lower-case commit not revealable: %v", err)
	}
	r.check31()
	t.Logf("AUD1-S3 FIXED: upper-case and non-hex h refused (fee returned to the known signer); the lower-case h commits and reveals")
}

// AUD1-S4 ACCEPTED, bounded. Nine honest payers hold W = minw - fee; a tipper's one Commit lifts W to minw and the
// subsidy pays. The tipper receives exactly its weight share epool * w / W, like every payer, and nothing more: minw is
// a threshold on the TOTAL weight, which is the subsidy's purpose (it rewards payers). Bound: tipper pay <= (S + F) * w / W.
func TestR34cAud1SvcTipOverMinWBounded(t *testing.T) {
	hs := r33Names("h", 9)
	r := svcStart(t, svcV31, append([]string{"sp", "tip"}, hs...)...)
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	for _, n := range hs {
		r.commit(n, "d-"+n, "s")
	}
	if w.readU(r.sc, "W2") != 9000 {
		t.Fatalf("scenario W2 %d", w.readU(r.sc, "W2"))
	}
	w.at(299)
	r.commit("tip", "d-tip", "s")
	w.at(300)
	share := uint64(1000000+10*500) * 1000 / 10000
	w.must(r.sc, "ClaimRebate", "tip", 0, nil, gtU("e", 2))
	w.deroIs("tip", share)
	for _, n := range hs {
		w.must(r.sc, "ClaimRebate", n, 0, nil, gtU("e", 2))
		w.deroIs(n, share)
	}
	r.check31()
	t.Logf("AUD1-S4 ACCEPTED (bounded): the tipper and each of the 9 honest payers got the same weight share %d; burned %d (the subsidised epoch's treasury share)", share, w.readU(r.sc, "burned"))
}

// AUD1-P1 regression. Fund before Freeze is refused; a known funder's DERO stays its own (the revert returns it).
func TestR34cAud1PrizeFundNeedsFreeze(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil)
	w.mustFail(pz, "Fund", "sponsor", 5000, nil, "AUD1-P1: before Freeze")
	// (an anonymous pre-freeze Fund reverts on the same line 12; the simulator's anonymous-revert path needs an SC that
	// already holds DERO, so it is not called here: client rule SV-08, never fund anonymously before Freeze)
	if w.held(pz, crypto.ZEROHASH) != 0 || w.readU(pz, "prize0") != 0 {
		t.Fatalf("pre-freeze Fund kept: held %d prize0 %d", w.held(pz, crypto.ZEROHASH), w.readU(pz, "prize0"))
	}
	w.deroIs("sponsor", 0) // + the reverted 5,000 credited back (refund ledger)
	w.must(pz, "Freeze", "owner", 0, nil)
	w.at(w.readU(pz, "rs"))
	w.must(pz, "Fund", "sponsor", 5000, nil)
	w.pzcConserve(pz, "Fund after Freeze")
	t.Logf("AUD1-P1 FIXED: Fund before Freeze refused, the SC holds 0; after Freeze Fund works")
}

// AUD1-P2 ACCEPTED, bounded. A Reveal publishes num and salt as call arguments, so any commit preimage made only of
// values public after that Reveal (round, SCID, num, salt, address) lets anyone recompute the victim's commit in
// another round or deployment and learn its number: no contract formula can stop a client from reusing its secret.
// Shown here: (1) the reused pair is recognisable by anyone, also under a round- and SCID-bound formula (computed
// below); (2) the steer's gain is capped: the attacker wins paid <= MIN(rbond, maxn * fee) - 1 and the victim gets
// principal + bond back; (3) with a fresh pair (the client rule: gt_cycle m3_round draws os.urandom num and
// gtlib.new_password() salt per Enter, KAT P2 in harness/kat/test_gt_prizesvc_v3x_r34.py) A's reveal says nothing about B.
func TestR34cAud1PrizeReuseSteerBounded(t *testing.T) {
	w, _, a := pzcReady(t, pzcV32, nil, "victim", "atk")
	b := w.apInstall(pzcV32, "owner")
	w.must(b, "SetDelay", "owner", 0, nil, gtU("dly", 15))
	w.must(a, "Freeze", "owner", 0, nil)
	w.must(b, "Freeze", "owner", 0, nil)
	ra, rb := w.readU(a, "rs"), w.readU(b, "rs")
	w.at(ra)
	w.must(a, "Fund", "sponsor", 50000, nil)
	vnum := uint64(12345)
	w.apPEnter(a, "victim", 1000, vnum)
	w.at(rb)
	w.must(b, "Fund", "sponsor", 50000, nil)
	w.apPEnter(b, "victim", 1000, vnum) // the client REUSES (num, salt): against the rule
	w.at(ra + 11)
	w.apPReveal(a, "victim", 0, vnum)
	// (1) everything in any preimage is public now: recompute B's commit, also a hypothetical bound one
	addr := w.gtAuditAddr("victim")
	if apCommitNum(vnum, "s-victim", addr) != w.read(b, "h0_0") {
		t.Fatalf("the reused commit is not recomputable")
	}
	bound := apSha(apU(0) + ":" + b.String() + ":" + apU(vnum) + ":s-victim:" + addr)
	if len(bound) != 64 { // computable from public values only: binding round + SCID would not hide the reuse
		t.Fatalf("bound formula")
	}
	w.at(rb + 4)
	x := uint64(0)
	for ; (vnum+x)%2000 < 1000; x++ {
	}
	w.apPEnter(b, "atk", 1000, x)
	w.at(rb + 11)
	w.apPReveal(b, "victim", 0, vnum)
	w.apPReveal(b, "atk", 1, x)
	w.at(w.pzcEnd(b, rb))
	w.must(b, "Draw", "x", 0, nil)
	paid := w.readU(b, "paid0")
	capv := vMin(w.readU(b, "rbond"), w.readU(b, "maxn")*w.readU(b, "fee")) - 1
	if w.readU(b, "win0") != 1 || paid > capv || paid >= w.readU(b, "rbond") {
		t.Fatalf("steer bound: win %d paid %d cap %d", w.readU(b, "win0"), paid, capv)
	}
	w.must(b, "Withdraw", "victim", 0, nil, gtU("r", 0), gtU("j", 0))
	w.must(b, "Withdraw", "atk", 0, nil, gtU("r", 0), gtU("j", 1))
	w.pzcConserve(b, "after the steered draw")
	// (3) fresh pair: a different salt gives an unrelated commit
	if apCommitNum(vnum, "s-victim-fresh", addr) == apCommitNum(vnum, "s-victim", addr) {
		t.Fatalf("fresh salt")
	}
	t.Logf("AUD1-P2 ACCEPTED (bounded): a reused (num, salt) is recomputable from A's public Reveal under any preimage; the steer won paid %d <= cap %d < rbond; the victim's principal and bond came back", paid, capv)
}

// AUD1-P3 fix part + ACCEPTED residual. Fund is refused once the commit phase closed (a fund cannot be timed against
// the known reveal state). A known funder that funds in the commit phase and then censors every reveal (modelled by no
// entrant revealing) gets exactly its own fund back: gain 0; the entrants get their principal back, bonds and fees burn
// (the censorship class RA2-I1: size revealw over many producers).
func TestR34cAud1PrizeFundTimingBounded(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "e1", "e2")
	w.must(pz, "Freeze", "owner", 0, nil)
	rs, cw := w.readU(pz, "rs"), w.readU(pz, "commitw")
	w.at(rs)
	w.apPEnter(pz, "e1", 1000, 1)
	w.apPEnter(pz, "e2", 1000, 2)
	w.at(rs + cw)
	w.must(pz, "Fund", "sponsor", 8000, nil) // the last commit-phase block
	w.at(rs + cw + 1)
	w.mustFail(pz, "Fund", "sponsor", 8000, nil, "AUD1-P3: reveal phase")
	w.at(rs + cw + w.readU(pz, "revealw") + 1)
	w.mustFail(pz, "Fund", "sponsor", 8000, nil, "AUD1-P3: after the reveal phase, before Draw")
	w.must(pz, "Draw", "x", 0, nil) // nobody revealed
	w.must(pz, "RefundFund", "sponsor", 0, nil, gtU("r", 0))
	w.deroIs("sponsor", 8000) // exactly its fund: gain 0 (+ the reverted 16,000 credited back)
	w.must(pz, "Withdraw", "e1", 0, nil, gtU("r", 0), gtU("j", 0))
	w.must(pz, "Withdraw", "e2", 0, nil, gtU("r", 0), gtU("j", 1))
	w.deroIs("e1", 1000)
	w.deroIs("e2", 1000)
	w.pzcConserve(pz, "after the censored round")
	t.Logf("AUD1-P3: Fund refused after the commit phase (FIXED part); the censoring funder got back exactly 8,000 (gain 0), entrants their principal (ACCEPTED residual, RA2-I1 class)")
}
