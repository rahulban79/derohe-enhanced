package dvm

// R34 independent audit of gametheory/contracts/gt_audit.bas as deployed after R33 (D-21 non-consensus: tests
// only, no DVM semantics or gas change). The deployed code (mainnet SCID dea5d6be..., DERO.GetSC code=true) is
// byte-identical to the repo file (sha256 74193f50...). Each test is a proof of concept for one finding of the
// R34 audit report (GA34-xx) and asserts the behaviour of the R33 (v2) source, so it passes while the finding stands.
// Port note (W34-3): gtCode reads the FROZEN R33 copy (gametheory/contracts/r33/), so these PoCs keep proving the
// v2 defects after gametheory/contracts/gt_audit.bas became v3; each is flipped into a v3 regression test that
// reads the current source with gtCodeV3 in r34_v3_audit_prize_test.go (TestR34V3Audit*).
// Reuses gtWorld (r32_gametheory_test.go), the gt_audit helpers (r32a_audit_test.go) and r33AuditReady /
// r33Names (r33_audit_test.go). Simulator note: deposits are credited to the SC but never debited from the sender,
// so a signer's balance shows only what the SC SENT it; w.held is the SC's exact balance.

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r34Fund = uint64(100000)

// GA34-01 (medium): the sponsor learns every auditor's answer during the shared reveal window and can then keep
// the whole bounty: (a) by not revealing (path 3, bounty back after the timeout) or (b) through one Sybil entrant
// that reveals a junk answer after the honest reveals (path 2, bounty back at once). In both cases the auditors who
// did the work and answered correctly get only their bond back, while their answers (the detection the sponsor
// paid for) are on chain.
func TestR34AuditGtAuditSponsorFreeOption(t *testing.T) {
	honest := []string{"H0", "H1", "H2", "H3"}
	for _, mode := range []string{"withhold", "sybil-dispute"} {
		t.Run(mode, func(t *testing.T) {
			w, scid := gtAuditReady(t, append(honest, "spSybil", "other")...)
			w.at(200)
			a := w.auditPost(scid, r34Fund, "good", "pepper")
			for _, nm := range honest {
				w.auditEnter(scid, a, nm, "good")
			}
			if mode == "sybil-dispute" {
				w.auditEnter(scid, a, "spSybil", "junk") // a second address of the sponsor
			}
			w.at(221)
			for j, nm := range honest {
				w.auditReveal(scid, a, uint64(j), nm, "good")
			}
			// the sponsor now reads every honest answer from the SC's storage
			for j := range honest {
				if got := w.read(scid, "a0_"+string(rune('0'+j))+"_ans"); got != "good" {
					t.Fatalf("answer %d not public: %#v", j, got)
				}
			}
			dl := uint64(200 + 20 + 20 + 2000)
			if mode == "sybil-dispute" {
				w.auditSponsor(scid, a, "good", "pepper")                      // the sponsor is honest on chain
				w.auditReveal(scid, a, uint64(len(honest)), "spSybil", "junk") // last block of the window
			}
			w.at(241)
			w.must(scid, "Settle", "other", 0, nil, gtU("a", a))
			for j := range honest {
				w.auditCredit(scid, a, uint64(j), gtAuditBond) // bond only, no share of the bounty
			}
			if mode == "withhold" {
				if w.readU(scid, "a0_refund") != 1 || w.readU(scid, "a0_disp") != 0 {
					t.Fatalf("refund %d disp %d", w.readU(scid, "a0_refund"), w.readU(scid, "a0_disp"))
				}
				w.mustFail(scid, "Reclaim", "owner", 0, nil, "path 3 waits for the timeout", gtU("a", a))
				w.at(dl + 1)
			} else if w.readU(scid, "a0_disp") != 1 {
				t.Fatalf("disp %d", w.readU(scid, "a0_disp"))
			}
			w.must(scid, "Reclaim", "owner", 0, nil, gtU("a", a))
			w.deroIs("owner", r34Fund) // the sponsor paid nothing for four correct answers
			for j, nm := range honest {
				w.must(scid, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
				w.deroIs(nm, gtAuditBond)
			}
			if mode == "sybil-dispute" {
				w.must(scid, "Withdraw", "spSybil", 0, nil, gtU("a", a), gtU("j", uint64(len(honest))))
				w.deroIs("spSybil", gtAuditBond) // the Sybil's bond comes back too: the cancel is free
			}
			w.heldIs(scid, 0, "the sponsor recovered the whole bounty")
			t.Logf("%s: 4 correct auditors earned 0 of %d; the sponsor reclaimed %d", mode, r34Fund, r34Fund)
		})
	}
}

// GA34-02 (medium): slot squatting. maxn entry slots are first come; one party fills every slot in the first
// block after Post, so no honest auditor can enter; one of its entries reveals junk, the round is disputed, every
// bond (the 7 silent ones included) is refunded and the bounty returns to the sponsor. Cost: fees only. Repeatable
// every round, so the detection market is shut at zero capital loss. It also shows that a lazy entrant that never
// computed the digest is never penalised as long as it reveals something.
func TestR34AuditGtAuditSlotSquat(t *testing.T) {
	const maxn = 8 // the mainnet instance runs maxn 8 (gt_cycle_mainnet_20261118T050346.json params.audit)
	sy := r33Names("S", maxn)
	w, scid := r33AuditReady(t, maxn, append(sy, "honest", "other")...)
	w.at(200)
	a := w.auditPost(scid, r34Fund, "good", "pepper")
	w.at(201)
	for _, nm := range sy {
		w.auditEnter(scid, a, nm, "junk-"+nm)
	}
	w.mustFail(scid, "Enter", "honest", gtAuditBond, nil, "round full",
		gtU("a", a), gtS("commit", gtAuditCommit("good", "s-honest", w.gtAuditAddr("honest"))))
	w.at(221)
	w.auditSponsor(scid, a, "good", "pepper")
	w.auditReveal(scid, a, 0, sy[0], "junk-"+sy[0]) // one reveal is enough; the other 7 stay silent
	w.at(241)
	w.must(scid, "Settle", "other", 0, nil, gtU("a", a))
	if w.readU(scid, "a0_disp") != 1 || w.readU(scid, "a0_nr") != 1 || w.readU(scid, "a0_forf") != 0 {
		t.Fatalf("disp %d nr %d forf %d", w.readU(scid, "a0_disp"), w.readU(scid, "a0_nr"), w.readU(scid, "a0_forf"))
	}
	for j, nm := range sy {
		w.auditCredit(scid, a, uint64(j), gtAuditBond) // silent entrants are refunded as well
		w.must(scid, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
		w.deroIs(nm, gtAuditBond)
	}
	w.must(scid, "Reclaim", "owner", 0, nil, gtU("a", a))
	w.deroIs("owner", r34Fund)
	w.heldIs(scid, 0, "every unit returned; the squatter lost nothing")
}

// GA34-03 (low): after the deadline, a round nobody settled can be pre-empted by a timeout action, which changes
// the outcome: the sponsor's Reclaim takes the whole bounty although path 1 would pay two correct auditors, and the
// entrant that never revealed pulls its bond back instead of forfeiting it. Settle is permissionless, so the
// winners can protect themselves by settling within tmo = 2000 blocks; the race at height dl+1 is decided by
// transaction order in the block.
func TestR34AuditGtAuditTimeoutPreempt(t *testing.T) {
	w, scid := gtAuditReady(t, "A", "B", "lazy", "other")
	w.at(200)
	a := w.auditPost(scid, r34Fund, "good", "pepper")
	w.auditEnter(scid, a, "A", "good")
	w.auditEnter(scid, a, "B", "good")
	w.auditEnter(scid, a, "lazy", "good")
	w.at(221)
	w.auditSponsor(scid, a, "good", "pepper")
	w.auditReveal(scid, a, 0, "A", "good")
	w.auditReveal(scid, a, 1, "B", "good")
	dl := uint64(200 + 20 + 20 + 2000)
	w.at(dl + 1)
	w.must(scid, "Reclaim", "owner", 0, nil, gtU("a", a)) // timeout path: the whole bounty
	w.must(scid, "Withdraw", "lazy", 0, nil, gtU("a", a), gtU("j", 2))
	w.mustFail(scid, "Settle", "other", 0, nil, "timed out", gtU("a", a))
	w.must(scid, "Withdraw", "A", 0, nil, gtU("a", a), gtU("j", 0))
	w.must(scid, "Withdraw", "B", 0, nil, gtU("a", a), gtU("j", 1))
	w.deroIs("owner", r34Fund)
	w.deroIs("A", gtAuditBond) // path 1 would have paid 50,000 + bond
	w.deroIs("B", gtAuditBond)
	w.deroIs("lazy", gtAuditBond) // path 1 would have forfeited it
	w.heldIs(scid, 0, "drained by timeout actions")

	// control: had anyone settled first at the same height, path 1 holds
	w2, sc2 := gtAuditReady(t, "A", "B", "lazy", "other")
	w2.at(200)
	a2 := w2.auditPost(sc2, r34Fund, "good", "pepper")
	w2.auditEnter(sc2, a2, "A", "good")
	w2.auditEnter(sc2, a2, "B", "good")
	w2.auditEnter(sc2, a2, "lazy", "good")
	w2.at(221)
	w2.auditSponsor(sc2, a2, "good", "pepper")
	w2.auditReveal(sc2, a2, 0, "A", "good")
	w2.auditReveal(sc2, a2, 1, "B", "good")
	w2.at(dl + 1)
	w2.must(sc2, "Settle", "other", 0, nil, gtU("a", a2))
	w2.mustFail(sc2, "Reclaim", "owner", 0, nil, "path 1 owes the sponsor nothing", gtU("a", a2))
	w2.auditCredit(sc2, a2, 0, r34Fund/2+gtAuditBond)
	w2.auditCredit(sc2, a2, 2, 0)
}

func r34Sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// GA34-04 (low): the commit preimage is a ':'-joined string with no length prefix and the answer may contain ':'
// (only 1..256 bytes is checked), so one commit opens to several answers. A sponsor that commits
// sha256("good:x:pepper") can, after seeing the auditors' reveals, open it as answer "good" (salt "x:pepper"; path
// 1 pays) or as answer "good:x" (salt "pepper"; path 2, disputed, bounty back at once). Auditor commits have the
// same split freedom between "A" and "A:B" (bounded by the address suffix).
func TestR34AuditGtAuditCommitAmbiguity(t *testing.T) {
	commit := r34Sha("good:x:pepper")
	for _, open := range [][2]string{{"good", "x:pepper"}, {"good:x", "pepper"}} {
		w, scid := gtAuditReady(t, "A", "other")
		w.at(200)
		w.must(scid, "Post", "owner", r34Fund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", commit))
		w.auditEnter(scid, 0, "A", "good")
		w.at(221)
		w.auditReveal(scid, 0, 0, "A", "good")
		w.must(scid, "RevealSponsor", "owner", 0, nil, gtU("a", 0), gtS("answer", open[0]), gtS("salt", open[1]))
		w.at(241)
		w.must(scid, "Settle", "other", 0, nil, gtU("a", 0))
		disp := w.readU(scid, "a0_disp")
		t.Logf("one commit opened as answer %q: disp %d, credit %d", open[0], disp, w.readU(scid, "a0_0_cr"))
		if (open[0] == "good") != (disp == 0) {
			t.Fatalf("answer %q disp %d", open[0], disp)
		}
	}
	// the auditor side: one auditor commit opens as "good" or as "good:x"
	w, scid := gtAuditReady(t, "A")
	w.at(200)
	w.auditPost(scid, r34Fund, "good", "pepper")
	w.must(scid, "Enter", "A", gtAuditBond, nil, gtU("a", 0), gtS("commit", r34Sha("good:x:s:"+w.gtAuditAddr("A"))))
	w.at(221)
	w.must(scid, "Reveal", "A", 0, nil, gtU("a", 0), gtU("j", 0), gtS("answer", "good:x"), gtS("salt", "s"))
	if w.read(scid, "a0_0_ans") != "good:x" {
		t.Fatalf("ans %#v", w.read(scid, "a0_0_ans"))
	}
}

// GA34-05 (low): no entrypoint reads ASSETVALUE or sends an asset, so a token sent along with any successful call
// is credited to the SC and can never leave it (the contract has no SEND_ASSET_TO_ADDRESS).
func TestR34AuditGtAuditStrayAsset(t *testing.T) {
	w, scid := gtAuditReady(t, "A", "other")
	w.at(200)
	a := w.auditPost(scid, r34Fund, "good", "pepper")
	tok := crypto.HashHexToHash("1111111111111111111111111111111111111111111111111111111111111111")
	w.must(scid, "Enter", "A", gtAuditBond, map[crypto.Hash]uint64{tok: 777},
		gtU("a", a), gtS("commit", gtAuditCommit("good", "s-A", w.gtAuditAddr("A"))))
	if got := w.held(scid, tok); got != 777 {
		t.Fatalf("token held %d", got)
	}
	w.at(221)
	w.auditSponsor(scid, a, "good", "pepper")
	w.auditReveal(scid, a, 0, "A", "good")
	w.at(241)
	w.must(scid, "Settle", "other", 0, nil, gtU("a", a))
	w.must(scid, "Withdraw", "A", 0, nil, gtU("a", a), gtU("j", 0))
	w.heldIs(scid, 0, "DERO fully paid out")
	if got := w.held(scid, tok); got != 777 {
		t.Fatalf("token held %d after the round", got)
	}
	t.Logf("777 units of a foreign asset stay in the SC with no exit")
}

// Test gap closed (mutation sweep of the R34 audit): no earlier test installs gt_audit with a DERO deposit, so
// neutralising Initialize line 7 (DEROVALUE() != 0) survived every R32a/R33 test. An install deposit has no
// accounting key and no exit, so the guard must hold: the install reverts.
func TestR34AuditGtAuditInstallDepositRefused(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(100)
	if _, _, _, err := w.s.SCInstall(gtCode(t, "gt_audit.bas"), map[crypto.Hash]uint64{crypto.ZEROHASH: 5}, nil, w.addr["owner"], 0); err == nil {
		t.Fatalf("install with a 5-atomic deposit succeeded; Initialize line 7 must refuse it")
	}
	if _, _, _, err := w.s.SCInstall(gtCode(t, "gt_audit.bas"), map[crypto.Hash]uint64{}, nil, w.addr["owner"], 0); err != nil {
		t.Fatalf("install without a deposit: %v", err)
	}
}

// Reveal line 70 (who == SIGNER()) is redundant with line 120, which hashes ADDRESS_STRING(SIGNER()) into the
// commit: another signer holding entrant j's (answer, salt) still cannot reveal for j. (Neutralising line 70 is an
// equivalent mutant; this test pins the behaviour that both lines protect.)
func TestR34AuditGtAuditRevealForOther(t *testing.T) {
	w, scid := gtAuditReady(t, "A", "eve")
	w.at(200)
	a := w.auditPost(scid, r34Fund, "good", "pepper")
	w.auditEnter(scid, a, "A", "good")
	w.at(221)
	w.mustFail(scid, "Reveal", "eve", 0, nil, "not entrant 0", gtU("a", a), gtU("j", 0), gtS("answer", "good"), gtS("salt", "s-A"))
	if err := w.callAnon(scid, "Reveal", 0, gtU("a", a), gtU("j", 0), gtS("answer", "good"), gtS("salt", "s-A")); err == nil {
		t.Fatalf("anonymous Reveal for entrant 0 succeeded")
	}
	w.auditReveal(scid, a, 0, "A", "good")
}
