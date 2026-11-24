package dvm

// R34 independent security audit of gametheory/contracts/gt_prize.bas (as deployed after R33).
// D-21 NON-CONSENSUS: tests only. No DVM semantics, gas schedule or chain code is changed; the tests drive the
// unmodified contract in the in-process simulator (dvm/simulator.go) with the gtWorld harness of
// r32_gametheory_test.go and the helpers of r33_audit_test.go / r33_verify_common_test.go.
// Each TestR34AuditPrize* test is a proof of concept for one finding of the R34 report (P1..P5) or a re-check that
// an R33 fix still holds (TestR34AuditPrizeR33FixesHold). A PoC passes when it DEMONSTRATES the finding.
// Port note (W34-3): gtPrizeReady installs through gtCode, which reads the FROZEN R33 copy
// (gametheory/contracts/r33/), so these PoCs keep proving the v2 defects after gametheory/contracts/gt_prize.bas
// became v3; each is flipped into a v3 regression test (gtCodeV3) in r34_v3_audit_prize_test.go (TestR34V3Prize*).
// Simulator note (as in r32/r33): deposits are credited to the SC without being debited from the sender, so a
// sender's balance shows what the SC SENT it; the SC's own balance (w.held) is exact.

import (
	mrand "math/rand"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// r34pzRound runs round 0 with no entries and the given sponsor fund, then Draws it, so the fund carries into
// round 1 (gt_prize.bas:199 `IF tw == 0 THEN GOTO 400`, :440 STORE prize(r+1) = prize). Returns round 1's start.
func r34pzCarry(t *testing.T, w *gtWorld, pz crypto.Hash, fund uint64) uint64 {
	t.Helper()
	w.must(pz, "Fund", "sponsor", fund, nil)
	w.at(121)
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "rd") != 1 || w.readU(pz, "prize1") != fund {
		t.Fatalf("carry: rd %d prize1 %d", w.readU(pz, "rd"), w.readU(pz, "prize1"))
	}
	return w.readU(pz, "rs")
}

// r34WithholdEV: expected attacker payoff with and without the reveal-or-withhold option, for an attacker with two
// Sybil entries against one honest entry (equal weights), prize P, bond rb. Mirrors Draw via r33PrizeWinner.
func r34WithholdEV(seed int64, trials int, P, rb int64) (fairWin, optWin int, fairEV, optEV float64) {
	rng := mrand.New(mrand.NewSource(seed))
	wts := []uint64{1000, 1000, 1000}
	var fsum, osum int64
	for k := 0; k < trials; k++ {
		nums := []uint64{rng.Uint64() >> 8, rng.Uint64() >> 8, rng.Uint64() >> 8} // 56-bit, as gt_cycle.py:534
		if r33PrizeWinner(nums, wts, []bool{true, true, true}) != 0 {
			fairWin++
			fsum += P
		}
		bestV, bestWin := int64(-1<<62), false
		for _, s := range []struct {
			rev []bool
			k   int64
		}{{[]bool{true, true, true}, 0}, {[]bool{true, true, false}, 1}, {[]bool{true, false, true}, 1}} {
			win := r33PrizeWinner(nums, wts, s.rev) != 0
			v := -rb * s.k
			if win {
				v += P
			}
			if v > bestV {
				bestV, bestWin = v, win
			}
		}
		if bestWin {
			optWin++
		}
		osum += bestV
	}
	return fairWin, optWin, float64(fsum) / float64(trials), float64(osum) / float64(trials)
}

// P1 (medium): the R33 A05 fix only deters withholding while prize <= rbond, and the contract does not enforce that
// bound: Fund is permissionless and unbounded (gt_prize.bas:121-126) and an empty round carries its prize forward
// (:199, :440). With rbond = 10,000 (the deployed value, harness/runtime/gt_cycle_mainnet_20261118T050346.json
// params.prize) and a prize of 50,000 the last revealer's withhold option pays again.
func TestR34AuditPrizeWithholdAboveBond(t *testing.T) {
	const T = 200000
	for _, P := range []int64{7000, 10000, 20000, 50000} {
		fw, ow, fev, oev := r34WithholdEV(34, T, P, 10000)
		t.Logf("prize %6d rbond 10000: attacker win rate fair %.4f, with the option %.4f; EV fair %.1f, with the option %.1f (gain %.1f)",
			P, float64(fw)/T, float64(ow)/T, fev, oev, oev-fev)
		if P <= 10000 && oev > fev+1e-9 {
			t.Fatalf("prize %d <= rbond: withholding should not pay", P)
		}
		if P > 10000 && !(oev > fev) {
			t.Fatalf("prize %d > rbond: expected the option to pay", P)
		}
	}
	// on chain: the prize grows past rbond by a carry (30,000) plus a later Fund (20,000) — nothing refuses it.
	w, _, pz := gtPrizeReady(t, "h", "a1", "a2")
	rb := w.readU(pz, "rbond")
	rs := r34pzCarry(t, w, pz, 30000)
	w.must(pz, "Fund", "sponsor", 20000, nil)
	if w.readU(pz, "prize1") != 50000 || rb != 10000 {
		t.Fatalf("prize1 %d rbond %d", w.readU(pz, "prize1"), rb)
	}
	nH, n1, n2 := uint64(500), uint64(600), uint64(2000) // all revealed: 3100 % 3000 = 100 -> h; a2 withheld: 1100 % 2000 -> a1
	w.must(pz, "Enter", "h", 1000+rb+gtPrizeFee, nil, gtS("commit", gtCommitNum(nH, "h")))
	w.must(pz, "Enter", "a1", 1000+rb+gtPrizeFee, nil, gtS("commit", gtCommitNum(n1, "a1")))
	w.must(pz, "Enter", "a2", 1000+rb+gtPrizeFee, nil, gtS("commit", gtCommitNum(n2, "a2")))
	if r33PrizeWinner([]uint64{nH, n1, n2}, []uint64{1000, 1000, 1000}, []bool{true, true, true}) != 0 {
		t.Fatalf("setup: all-reveal must pick h")
	}
	w.at(rs + 11)
	w.must(pz, "Reveal", "h", 0, nil, gtU("j", 0), gtU("num", nH), gtS("salt", "h"))
	w.must(pz, "Reveal", "a1", 0, nil, gtU("j", 1), gtU("num", n1), gtS("salt", "a1")) // a2 sees h's num and withholds
	w.at(rs + 21)
	w.must(pz, "Draw", "sponsor", 0, nil)
	if w.readU(pz, "win1") != 1 || w.readU(pz, "paid1") != 50000 {
		t.Fatalf("win1 %d paid1 %d", w.readU(pz, "win1"), w.readU(pz, "paid1"))
	}
	w.must(pz, "Withdraw", "a1", 0, nil, gtU("r", 1), gtU("j", 1))
	w.must(pz, "Withdraw", "a2", 0, nil, gtU("r", 1), gtU("j", 2))
	w.must(pz, "Withdraw", "h", 0, nil, gtU("r", 1), gtU("j", 0))
	w.deroIs("a1", 1000+rb+50000)
	w.deroIs("a2", 1000)
	w.deroIs("h", 1000+rb)
	in := 2 * (1000 + rb + gtPrizeFee)
	out := uint64(1000+rb+50000) + 1000
	net := int64(out) - int64(in)
	t.Logf("CONFIRMED P1: withholding attacker put in %d, took out %d: net %+d (honest h, who would have won, gets 0 prize)", in, out, net)
	if net <= 0 {
		t.Fatalf("expected a profitable withhold")
	}
	w.heldIs(pz, w.readU(pz, "treasury"), "only the treasury remains")
}

// P2 (medium): the R33 A06 fix only makes a Sybil fill unprofitable while prize < maxn * fee (32,000 deployed), and
// again nothing enforces it. A fill opened in the Draw block (Draw sets rs = BLOCK_HEIGHT, :420) wins the whole
// prize with certainty and locks every honest entrant out ("round full", :136).
func TestR34AuditPrizeSybilFillAboveFees(t *testing.T) {
	sy := r33Names("s", 32)
	w, _, pz := gtPrizeReady(t, append(sy, "honest")...)
	rb, minp, fee, maxn := w.readU(pz, "rbond"), w.readU(pz, "minp"), w.readU(pz, "fee"), w.readU(pz, "maxn")
	rs := r34pzCarry(t, w, pz, 50000)
	for i, n := range sy { // same block as the Draw (height 121)
		w.must(pz, "Enter", n, minp+rb+fee, nil, gtS("commit", gtCommitNum(uint64(i), n)))
	}
	w.mustFail(pz, "Enter", "honest", 50000+rb+fee, nil, "round full", gtS("commit", gtCommitNum(9, "honest")))
	w.at(rs + 11)
	for i, n := range sy {
		w.must(pz, "Reveal", n, 0, nil, gtU("j", uint64(i)), gtU("num", uint64(i)), gtS("salt", n))
	}
	w.at(rs + 21)
	w.must(pz, "Draw", "sponsor", 0, nil)
	var out uint64
	for i, n := range sy {
		w.must(pz, "Withdraw", n, 0, nil, gtU("r", 1), gtU("j", uint64(i)))
		want := minp + rb
		if uint64(i) == w.readU(pz, "win1") {
			want += 50000
		}
		w.deroIs(n, want)
		out += want
	}
	in := maxn * (minp + rb + fee)
	t.Logf("CONFIRMED P2: %d Sybils put in %d, took out %d: net %+d; the honest entrant was refused", maxn, in, out, int64(out)-int64(in))
	if out <= in {
		t.Fatalf("expected a profitable fill")
	}
}

// P3 (low): the commit is not bound to the entrant (gt_prize.bas:172 hashes ITOA(num)+":"+salt only; the R33 audit
// fix list for GT-05 asked for +":"+ADDRESS_STRING(SIGNER())). A copier enters with the victim's commit and, once
// the victim's Reveal is public, reveals the same (num, salt): the copier's bond comes back, it holds a free
// reveal-or-withhold option on a value it never chose, and the victim's number enters the seed twice.
func TestR34AuditPrizeCommitCopy(t *testing.T) {
	w, _, pz := gtPrizeReady(t, "v", "c", "o")
	rb := w.readU(pz, "rbond")
	w.must(pz, "Fund", "sponsor", 5000, nil)
	nv := uint64(123456789)
	cv := gtCommitNum(nv, "victim-secret")
	w.must(pz, "Enter", "v", 1000+rb+gtPrizeFee, nil, gtS("commit", cv))
	w.must(pz, "Enter", "c", 1000+rb+gtPrizeFee, nil, gtS("commit", cv)) // copied from the chain
	w.must(pz, "Enter", "o", 1000+rb+gtPrizeFee, nil, gtS("commit", gtCommitNum(7, "o")))
	w.at(111)
	w.mustFail(pz, "Reveal", "c", 0, nil, "the copier does not know the salt yet", gtU("j", 1), gtU("num", 1), gtS("salt", "guess"))
	w.must(pz, "Reveal", "v", 0, nil, gtU("j", 0), gtU("num", nv), gtS("salt", "victim-secret"))
	w.must(pz, "Reveal", "o", 0, nil, gtU("j", 2), gtU("num", 7), gtS("salt", "o"))
	// the copier now evaluates both outcomes and reveals only if it wins
	wts := []uint64{1000, 1000, 1000}
	withC := r33PrizeWinner([]uint64{nv, nv, 7}, wts, []bool{true, true, true})
	withoutC := r33PrizeWinner([]uint64{nv, nv, 7}, wts, []bool{true, false, true})
	t.Logf("copier reveals -> winner %d; copier withholds -> winner %d", withC, withoutC)
	w.must(pz, "Reveal", "c", 0, nil, gtU("j", 1), gtU("num", nv), gtS("salt", "victim-secret"))
	if w.readU(pz, "sd0") != 2*nv+7 || w.readU(pz, "v0_1") != 1 {
		t.Fatalf("sd0 %d v0_1 %d", w.readU(pz, "sd0"), w.readU(pz, "v0_1"))
	}
	w.at(121)
	w.must(pz, "Draw", "sponsor", 0, nil)
	w.must(pz, "Withdraw", "c", 0, nil, gtU("r", 0), gtU("j", 1))
	want := 1000 + rb
	if w.readU(pz, "win0") == 1 {
		want += 5000
	}
	w.deroIs("c", want)
	t.Logf("CONFIRMED P3: a copied commit is revealed with the victim's public salt (copier bond refunded, seed = 2*nv + 7, winner %d)", w.readU(pz, "win0"))
}

// P4 (low): non-DERO assets sent to any entrypoint are kept with no way out. The only SEND_ASSET is UnstakeMAT
// (:116), which pays LOAD("mat") up to the caller's own ms; Fund/Enter only read DEROVALUE (:122, :137), so a token
// attached to them (including MAT itself, outside StakeMAT) is held forever.
func TestR34AuditPrizeStrayAsset(t *testing.T) {
	w, mat, pz := gtPrizeReady(t, "a")
	var junk crypto.Hash
	junk[0], junk[31] = 0x34, 0x34
	w.must(pz, "Fund", "sponsor", 1000, map[crypto.Hash]uint64{junk: 777})
	w.must(pz, "Enter", "a", 1000+w.readU(pz, "rbond")+gtPrizeFee, map[crypto.Hash]uint64{mat: 500}, gtS("commit", gtCommitNum(1, "a")))
	if w.held(pz, junk) != 777 || w.held(pz, mat) != 500 {
		t.Fatalf("held junk %d mat %d", w.held(pz, junk), w.held(pz, mat))
	}
	if _, ok := w.vOptU(pz, "ms"+w.raw("a")); ok {
		t.Fatalf("MAT sent with Enter must not count as a stake")
	}
	w.mustFail(pz, "UnstakeMAT", "a", 0, nil, "no stake recorded for the MAT sent with Enter", gtU("amount", 500))
	t.Logf("CONFIRMED P4: the SC holds 777 of a foreign asset and 500 MAT with no entrypoint that can return them")
}

// R33 fixes re-checked independently on the unmodified contract: A01 (Initialize once), A12 (no anonymous owner or
// participant), A13 (no stray DERO), A15 (bounds), Freeze once, A05 forfeit -> treasury, double Withdraw, empty round
// carry, per-entry accounting, commit length, case-sensitive hex commit (info), conservation after every phase.
func TestR34AuditPrizeR33FixesHold(t *testing.T) {
	w, _, pz := gtPrizeReady(t, "a", "b", "c", "x")
	rb, fee := w.readU(pz, "rbond"), w.readU(pz, "fee")
	liab := func(what string, unwithdrawn uint64) {
		t.Helper()
		w.heldIs(pz, unwithdrawn+w.readU(pz, "treasury")+w.readU(pz, "prize"+r34itoa(w.readU(pz, "rd"))), what)
	}
	// A01 / Freeze once
	w.mustFail(pz, "Initialize", "x", 0, nil, "A01")
	w.mustFail(pz, "Initialize", "owner", 0, nil, "A01")
	w.mustFail(pz, "Freeze", "owner", 0, nil, "Freeze once")
	w.mustFail(pz, "SetParams", "owner", 0, nil, "frozen", gtU("rbond", 1), gtU("commitw", 1), gtU("revealw", 1), gtU("maxn", 1), gtU("boost", 0), gtU("minmat", 0))
	w.mustFail(pz, "SetFees", "owner", 0, nil, "frozen", gtU("fee", 0), gtU("minp", 1))
	// A12: anonymous callers (ring > 2, SIGNER() = 33 zero bytes). Only zero-deposit anonymous calls are driven here:
	// the simulator cannot refund a reverted deposit to a nil signer (simulator.go:278 panics), so anonymous Enter /
	// StakeMAT are covered by the static guards gt_prize.bas:132 and :98 and TestR33AuditA12AnonymousSigner.
	if err := w.callAnon(pz, "WithdrawTreasury", 0, gtU("amount", 1)); err == nil {
		t.Fatalf("anonymous WithdrawTreasury accepted")
	}
	// A13: each no-deposit entrypoint below is first called with 1 atomic (refused) right before the same call
	// without a deposit succeeds (Reveal, Draw, Withdraw, WithdrawTreasury further down)
	w.mustFail(pz, "Fund", "sponsor", 0, nil, "Fund needs a deposit")
	// Enter guards
	w.mustFail(pz, "Enter", "a", 1000+rb+fee, nil, "commit length 63", gtS("commit", gtCommitNum(1, "a")[:63]))
	w.mustFail(pz, "Enter", "a", 999+rb+fee, nil, "under minp", gtS("commit", gtCommitNum(1, "a")))
	w.must(pz, "Fund", "sponsor", 4000, nil)
	w.must(pz, "Enter", "a", 3000+rb+fee, nil, gtS("commit", gtCommitNum(11, "a")))
	w.mustFail(pz, "Enter", "a", 3000+rb+fee, nil, "one entry per address per round", gtS("commit", gtCommitNum(12, "a")))
	w.must(pz, "Enter", "b", 2000+rb+fee, nil, gtS("commit", gtCommitNum(22, "b")))
	up := []byte(gtCommitNum(33, "c"))
	for i := range up {
		if up[i] >= 'a' && up[i] <= 'f' {
			up[i] -= 32
		}
	}
	w.must(pz, "Enter", "c", 1000+rb+fee, nil, gtS("commit", string(up))) // accepted, but can never be revealed (info)
	liab("after Enter", 6000+3*rb)
	w.mustFail(pz, "Reveal", "a", 0, nil, "commit phase", gtU("j", 0), gtU("num", 11), gtS("salt", "a"))
	w.mustFail(pz, "Draw", "x", 0, nil, "too early")
	w.at(111)
	w.mustFail(pz, "Enter", "x", 1000+rb+fee, nil, "commit window closed", gtS("commit", gtCommitNum(1, "x")))
	w.mustFail(pz, "Reveal", "x", 0, nil, "not the entrant", gtU("j", 0), gtU("num", 11), gtS("salt", "a"))
	w.mustFail(pz, "Reveal", "a", 0, nil, "j out of range (LOAD of a missing key never reached)", gtU("j", 3), gtU("num", 11), gtS("salt", "a"))
	w.noDep(pz, "Reveal", "a", gtU("j", 0), gtU("num", 11), gtS("salt", "a"))
	w.mustFail(pz, "Reveal", "a", 0, nil, "reveal once", gtU("j", 0), gtU("num", 11), gtS("salt", "a"))
	w.mustFail(pz, "Reveal", "c", 0, nil, "upper-case commit never matches HEX()", gtU("j", 2), gtU("num", 33), gtS("salt", "c"))
	w.must(pz, "Reveal", "b", 0, nil, gtU("j", 1), gtU("num", 22), gtS("salt", "b"))
	w.mustFail(pz, "Withdraw", "a", 0, nil, "not drawn", gtU("r", 0), gtU("j", 0))
	w.at(121)
	w.mustFail(pz, "Reveal", "c", 0, nil, "reveal window closed", gtU("j", 2), gtU("num", 33), gtS("salt", "c"))
	w.noDep(pz, "Draw", "x")
	w.mustFail(pz, "Draw", "x", 0, nil, "round 1 not over")
	// A05: c's bond went to the treasury, not to the prize
	if w.readU(pz, "paid0") != 4000 || w.readU(pz, "forf0") != rb || w.readU(pz, "treasury") != 3*fee+rb {
		t.Fatalf("paid0 %d forf0 %d treasury %d", w.readU(pz, "paid0"), w.readU(pz, "forf0"), w.readU(pz, "treasury"))
	}
	win := w.readU(pz, "win0")
	liab("after Draw", 6000+2*rb)
	w.mustFail(pz, "Withdraw", "b", 0, nil, "not b's entry", gtU("r", 0), gtU("j", 0))
	if err := w.callAnon(pz, "Withdraw", 0, gtU("r", 0), gtU("j", 0)); err == nil {
		t.Fatalf("anonymous Withdraw accepted")
	}
	if err := w.callAnon(pz, "WithdrawTreasury", 0, gtU("amount", 1)); err == nil {
		t.Fatalf("anonymous WithdrawTreasury accepted with a non-empty treasury")
	}
	w.mustFail(pz, "Withdraw", "a", 0, nil, "no entry 3", gtU("r", 0), gtU("j", 3))
	w.noDep(pz, "Withdraw", "a", gtU("r", 0), gtU("j", 0))
	w.mustFail(pz, "Withdraw", "a", 0, nil, "double withdraw", gtU("r", 0), gtU("j", 0))
	w.must(pz, "Withdraw", "b", 0, nil, gtU("r", 0), gtU("j", 1))
	w.must(pz, "Withdraw", "c", 0, nil, gtU("r", 0), gtU("j", 2))
	wa, wb := 3000+rb, 2000+rb
	if win == 0 {
		wa += 4000
	} else {
		wb += 4000
	}
	w.deroIs("a", wa)
	w.deroIs("b", wb)
	w.deroIs("c", 1000)
	liab("after Withdraw", 0)
	w.mustFail(pz, "WithdrawTreasury", "x", 0, nil, "owner only", gtU("amount", 1))
	w.mustFail(pz, "WithdrawTreasury", "owner", 0, nil, "over the treasury", gtU("amount", 3*fee+rb+1))
	w.noDep(pz, "WithdrawTreasury", "owner", gtU("amount", 3*fee+rb))
	w.heldIs(pz, 0, "every atomic unit paid out")
	vGas(t, w, "gt_prize.bas")
}

func r34itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
