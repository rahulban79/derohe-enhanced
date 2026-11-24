package dvm

// R34 closure round 3, INDEPENDENT AUDIT round 6 regressions for gt_service v3.1 (D-21 NON-CONSENSUS: test file only).
//   AUD6-S1 (low) service: in a SUBSIDISED epoch whose subsidy part epool - F<e> was no larger than the honest payers'
//           treasury share T_h, settle burned only MIN(T<e>, epool - F<e>) (the AUD2-S1 rule), so the burn was already
//           complete without the owner and the f - r of every owner Commit came back through the treasury: the owner's
//           boosted Commits cost it nothing and took a weight share of the subsidy from the honest payers (auditor PoC
//           TestR34dAud6SvcOwnerSubsidisedWash, S = 4,000, 10 honest payers: n = 10 -> owner extra 2,670, n = 200 ->
//           3,910, against the stated bound S - n * (f - r) = -1,000 / -96,000).
//           FIXED: settle 40-50 burns ALL of T<e> whenever the payers shared a subsidy (epool > F<e>), so the f - r of
//           every Commit in a subsidised epoch is non-recoverable for every party, the owner and its other wallets
//           included. The AUD2-S1 dust grief this re-opens is bounded by Sponsor 20 (less than one fee is refused);
//           its residual (one fee removes the owner's treasury share of that epoch) is a stated limit, bounded by
//           TestR34eAud6SvcSponsorFloorGriefBounded.
// The auditor's PoC (aud6SubWash) is kept as the scenario: n boosted Commits by an actor (the owner, or a rival that is
// not the owner, for the no-owner-edge comparison) on top of the honest payers, with a sponsorship made first.

import (
	"fmt"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

type aud6Par struct {
	rho, boost, minw uint64
	honest           int
}

type aud6Out struct {
	honestEach uint64 // one honest payer's rebate (all equal, checked)
	actorGain  int64  // the actor's claim - its n fees (+ the whole treasury, withdrawn, when the actor is the owner)
	ownerTr    uint64 // the treasury the owner withdrew
	burned, T  uint64
}

// aud6Run: honest unboosted payers of epoch 13 (W = minw) plus a sponsorship sub made first (anonymous when anon) and
// n boosted Commits by actor ("owner" or "rival", both staking 100 MAT). Everyone claims; the owner withdraws the whole
// treasury; the SC must then hold exactly burned.
func aud6Run(t *testing.T, p aud6Par, actor string, n int, sub uint64, anon bool) aud6Out {
	t.Helper()
	hs := r33Names("h", p.honest)
	sv := svcStart(t, svcV31, append([]string{"sp", "rival"}, hs...)...)
	w := sv.w
	w.must(sv.sc, "SetParams", "owner", 0, nil, svParams(1000, p.rho, p.boost, 100, 100)...)
	w.must(sv.sc, "SetMinW", "owner", 0, nil, gtU("minw", p.minw))
	w.at(1000)
	sv.earn("owner")
	sv.earn("rival")
	w.at(1201)
	sv.finalizeEarn(0)
	sv.finalizeEarn(1)
	w.must(sv.sc, "Freeze", "owner", 0, nil)
	w.must(sv.sc, "StakeMAT", "owner", 0, map[crypto.Hash]uint64{sv.mat: 100})
	w.must(sv.sc, "StakeMAT", "rival", 0, map[crypto.Hash]uint64{sv.mat: 100})
	w.at(1300)
	if anon {
		if err := w.callAnon(sv.sc, "Sponsor", sub); err != nil {
			t.Fatalf("anonymous Sponsor: %v", err)
		}
	} else {
		w.must(sv.sc, "Sponsor", "sp", sub, nil)
	}
	for _, h := range hs {
		sv.commit(h, "doc-"+h, "s")
	}
	for i := 0; i < n; i++ {
		sv.commit(actor, fmt.Sprintf("wash-%d", i), "s")
	}
	if n > 0 && w.readU(sv.sc, "w13:"+w.raw(actor)) != uint64(n)*1000*(100+p.boost)/100 {
		t.Fatalf("%s not boosted", actor)
	}
	sv.check31()
	var o aud6Out
	o.T = w.readU(sv.sc, "T13")
	w.at(1400)
	for i, h := range hs {
		b := w.held(sv.sc, crypto.ZEROHASH)
		w.must(sv.sc, "ClaimRebate", h, 0, nil, gtU("e", 13))
		got := b - w.held(sv.sc, crypto.ZEROHASH)
		if i > 0 && (got+1 < o.honestEach || got > o.honestEach+1) {
			t.Fatalf("honest rebates differ %d / %d", got, o.honestEach)
		}
		o.honestEach = got
	}
	var claimed uint64
	if n > 0 {
		b := w.held(sv.sc, crypto.ZEROHASH)
		w.must(sv.sc, "ClaimRebate", actor, 0, nil, gtU("e", 13))
		claimed = b - w.held(sv.sc, crypto.ZEROHASH)
	}
	sv.check31()
	o.burned = w.readU(sv.sc, "burned")
	o.ownerTr = w.readU(sv.sc, "treasury")
	if o.ownerTr > 0 {
		w.must(sv.sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", o.ownerTr))
	}
	sv.check31()
	if w.held(sv.sc, crypto.ZEROHASH) != o.burned {
		t.Fatalf("held %d != burned %d", w.held(sv.sc, crypto.ZEROHASH), o.burned)
	}
	o.actorGain = int64(claimed) - int64(n)*1000
	if actor == "owner" {
		o.actorGain += int64(o.ownerTr)
	}
	return o
}

// AUD6-S1 regression (the auditor's PoC with honest payers present). For each parameter set (the defaults: rho 50,
// boost 100, minw 10,000, 10 honest payers; and rho 9, boost 1000, minw 55,000, 55 honest payers), a known and an
// anonymous sponsorship S in {4,000 (the PoC: S - F <= T_h), 1,000,000}, and n in {1, 10, 200} boosted owner Commits:
//
//	(a) baseline (n = 0): every honest payer gets r + S / honest (900 at the defaults with S 4,000, the round-5 value):
//	    the fix does not change the honest payers' subsidy share; it moves only the owner's treasury share to burned;
//	(b) owner extra (its net with the n Commits, treasury included, minus its baseline net) <= S - n * (f - r), the
//	    stated bound (on the round-5 source n = 10 gives extra 2,670 > -1,000 and the test FAILS);
//	(c) no owner edge: the honest rebate is IDENTICAL when a rival (not the owner) makes the same n boosted Commits
//	    instead, and the owner's gain equals the rival's plus only the claim rounding remainder (R33 A13: epool - Q to
//	    the treasury, fewer atomic than there are claims); the treasury gets nothing else in a subsidised epoch;
//	(d) burned == T<e> (all of it) and the SC holds exactly burned at the end.
func TestR34eAud6SvcOwnerSubsidisedWashBounded(t *testing.T) {
	for _, p := range []aud6Par{{50, 100, 10000, 10}, {9, 1000, 55000, 55}} {
		r := 1000 * p.rho / 100
		for _, sub := range []uint64{4000, 1000000} {
			for _, anon := range []bool{false, true} {
				base := aud6Run(t, p, "owner", 0, sub, anon)
				if want := r + sub/uint64(p.honest); base.honestEach != want {
					t.Fatalf("baseline honest rebate %d, want r + S/honest = %d", base.honestEach, want)
				}
				for _, n := range []int{10, 200, 1} { // n = 10 first: the auditor's case decides the bound on the old source
					o := aud6Run(t, p, "owner", n, sub, anon)
					rv := aud6Run(t, p, "rival", n, sub, anon)
					extra := o.actorGain - base.actorGain
					stated := int64(sub) - int64(n)*int64(1000-r)
					t.Logf("AUD6-S1 rho %d boost %d S %d anon=%v n=%d: honest each %d (baseline %d, with a rival %d), owner extra %d <= stated S - n(f-r) %d, rival gain %d, owner treasury %d, burned %d = T %d",
						p.rho, p.boost, sub, anon, n, o.honestEach, base.honestEach, rv.honestEach, extra, stated, rv.actorGain, o.ownerTr, o.burned, o.T)
					if extra > stated {
						t.Fatalf("AUD6-S1: owner extra %d > stated bound %d (honest each %d, baseline %d)", extra, stated, o.honestEach, base.honestEach)
					}
					if o.honestEach != rv.honestEach || o.actorGain-int64(o.ownerTr) != rv.actorGain {
						t.Fatalf("AUD6-S1: owner edge: honest %d vs %d with a rival, gain %d vs rival %d", o.honestEach, rv.honestEach, o.actorGain, rv.actorGain)
					}
					if o.ownerTr > uint64(p.honest) || o.burned != o.T || rv.burned != rv.T {
						t.Fatalf("AUD6-S1: subsidised epoch: owner treasury %d, burned %d of T %d", o.ownerTr, o.burned, o.T)
					}
				}
				if base.ownerTr >= uint64(p.honest) || base.burned != base.T {
					t.Fatalf("baseline: treasury %d burned %d T %d", base.ownerTr, base.burned, base.T)
				}
			}
		}
	}
}

// AUD6-S1 stated limit (the AUD2-S1 dust grief it re-opens), bounded. Defaults; k honest payers commit in epoch 2 and
// a griefer then sponsors. Below one fee (1 and 999) is refused (Sponsor 20). At exactly one fee (1,000) the epoch is
// subsidised: all of T<e> (k * 500) is burned, the owner's treasury share of that epoch is 0, and the griefer's 1,000
// goes in full to the payers (each 500 + 1,000 / k). Bound checked: the owner loses at most T<e> of that ONE epoch,
// the payers lose nothing (each gets >= its unsubsidised 500), the griefer gains nothing (-1,000), and the next,
// unsponsored epoch pays the treasury its whole T again.
func TestR34eAud6SvcSponsorFloorGriefBounded(t *testing.T) {
	for _, k := range []int{10, 50} {
		ps := r33Names("p", k)
		sv := svcStart(t, svcV31, append([]string{"grief"}, ps...)...)
		w := sv.w
		w.must(sv.sc, "Freeze", "owner", 0, nil)
		w.at(200)
		for i, p := range ps {
			sv.commit(p, fmt.Sprintf("d2-%d", i), "s")
		}
		w.mustFail(sv.sc, "Sponsor", "grief", 1, nil, "1 atomic: below one fee")
		w.mustFail(sv.sc, "Sponsor", "grief", 999, nil, "below one fee")
		w.must(sv.sc, "Sponsor", "grief", 1000, nil)
		w.at(300)
		for i, p := range ps {
			sv.commit(p, fmt.Sprintf("d3-%d", i), "s") // epoch 3: no sponsorship
		}
		w.at(400)
		for _, p := range ps {
			w.must(sv.sc, "ClaimRebate", p, 0, nil, gtU("e", 2))
		}
		sv.check31()
		T2, tr2, b2 := w.readU(sv.sc, "T2"), w.readU(sv.sc, "treasury"), w.readU(sv.sc, "burned")
		for _, p := range ps {
			w.must(sv.sc, "ClaimRebate", p, 0, nil, gtU("e", 3))
			w.deroIs(p, 500+1000/uint64(k)+500)
		}
		sv.check31()
		tr3 := w.readU(sv.sc, "treasury") - tr2
		t.Logf("AUD6-S1 grief bound k=%d: one-fee sponsorship -> burned %d = T2 %d, treasury +%d in epoch 2, each payer +%d; unsponsored epoch 3 treasury +%d",
			k, b2, T2, tr2, 1000/k, tr3)
		if T2 != uint64(k)*500 || b2 != T2 || tr2 != 0 || tr3 != uint64(k)*500 || w.readU(sv.sc, "burned") != T2 {
			t.Fatalf("grief bound: T2 %d burned %d treasury %d / +%d", T2, b2, tr2, tr3)
		}
		w.deroIs("grief", 0) // paid 1,000 (+ the two refused deposits credited back): gains nothing
	}
}
