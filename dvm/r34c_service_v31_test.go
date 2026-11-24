package dvm

// R34 closure GT-B49 (D-21 NON-CONSENSUS: contract sources and tests only). gt_service v3 residuals, each as a PoC
// against the LIVE source gametheory/contracts/gt_service.bas (the mainnet code, byte-identical, never edited) and a
// regression against v3.1, gametheory/contracts/r34/gt_service_v31.bas (a NEW contract, new SCID; design notes in
// gametheory/contracts/r34/gt_service_v31.md):
//   RA2-SV-01 / RA-1  an equal commit height is decided by reveal order        -> a tie is CONTESTED (by = "", tie = 1)
//   RA2-SV-02 / RA-2  one last-block min-fee Commit takes a sponsor's subsidy  -> the subsidy needs W >= minw
//   RA2-SV-03 / RA-3  SweepAsset has no nomat()                                -> nomat() added
//   RA2-SV-04         SetMAT accepts the all-zero id                           -> refused
//   RA-4              an asset deposited before SetMAT, then made mat          -> SweepAsset of mat before Freeze
//   RA-5              anonymous sponsorship rolls to the next payer            -> stated, bounded
// Independent audit round 1 (AUD1-S1..S4, dvm/r34c_audit_prizesvc_r1_test.go): svcLiab31 counts burned and every
// unsettled T<e>; the random model runs at fee 250 (Freeze needs minw >= 5 boosted fees) and checks burned.
// Helpers are prefixed svc (service closure).

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const (
	svcLive = "gt_service.bas"
	svcV31  = "r34/gt_service_v31.bas"
)

// svcStart: gt_attest v3 (the MAT) and the given gt_service source installed at 100 by owner; SetMAT done, not frozen.
func svcStart(t *testing.T, file string, names ...string) *sv3 {
	t.Helper()
	w := gtNew(t, append([]string{"owner", "miner", "x"}, names...)...)
	w.at(100)
	mat := w.atsvInstall("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	sc := w.atsvInstall(file, "owner")
	w.must(sc, "SetMAT", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(mat[:])))
	return &sv3{w: w, mat: mat, sc: sc}
}

// svcLiab31: what v3.1 owes = treasury + for every opened epoch: W = 0 -> P (refundable / rolling); 0 < W < minw -> S
// (the known sponsors' refundable part) + (epool - Q while claims are open); W >= minw -> P - Q while claims are open.
// R34 closure AUD1-S1: + burned + every unsettled epoch's treasury share T<e> (the fees' f - r part waits in T<e> until
// the epoch settles at its last claim or its Sweep; then it goes to treasury, or to burned when the payers shared a
// subsidy, epool > F).
func svcLiab31(w *gtWorld, sc crypto.Hash, maxE uint64) uint64 {
	L := w.readU(sc, "treasury")
	if b, ok := w.vOptU(sc, "burned"); ok {
		L += b
	}
	minw := w.readU(sc, "minw")
	for e := uint64(0); e <= maxE; e++ {
		W, ok := w.vOptU(sc, fmt.Sprintf("W%d", e))
		if !ok {
			continue
		}
		P, S := w.readU(sc, fmt.Sprintf("P%d", e)), w.readU(sc, fmt.Sprintf("S%d", e))
		if T, ok := w.vOptU(sc, fmt.Sprintf("T%d", e)); ok && svcUnsettled(w, sc, e) {
			L += T
		}
		if W == 0 {
			L += P
			continue
		}
		pool := P
		if W < minw {
			pool = P - S
			L += S
		}
		if w.readU(sc, fmt.Sprintf("Z%d", e)) < w.readU(sc, fmt.Sprintf("C%d", e)) {
			L += pool - w.readU(sc, fmt.Sprintf("Q%d", e))
		}
	}
	return L
}

// svcUnsettled: epoch e has payers and neither its last claim nor its Sweep has run (gt_service_v31.bas settle).
func svcUnsettled(w *gtWorld, sc crypto.Hash, e uint64) bool {
	if _, sw := w.vOptU(sc, fmt.Sprintf("sw%d", e)); sw {
		return false
	}
	C := w.readU(sc, fmt.Sprintf("C%d", e))
	return C > 0 && w.readU(sc, fmt.Sprintf("Z%d", e)) < C
}

func (r *sv3) check31() {
	r.w.t.Helper()
	e := r.w.s.height/r.w.readU(r.sc, "epoch") + 1
	if e > r.maxE {
		r.maxE = e
	}
	if got, want := r.w.held(r.sc, crypto.ZEROHASH), svcLiab31(r.w, r.sc, r.maxE); got != want {
		r.w.t.Fatalf("v3.1 service holds %d, liabilities %d", got, want)
	}
}

// ---------------------------------------------------------------- RA2-SV-01: equal commit heights

// PoC (live v3, CONFIRMED): the victim's doc becomes known before its commit is final (a premature reveal, or its
// commit block orphaned and re-mined), and a copier commits the same doc at the SAME height. Notarize keeps the first
// revealer on an equal height (gt_service.bas Notarize 120: d <= c refused), so the copier, revealing first, is
// recorded and the victim's reveal is refused: the record is decided by reveal order.
func TestR34cSvcV3TieByRevealOrderPoC(t *testing.T) {
	r := svcStart(t, svcLive, "victim", "copier")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	doc := "4d2f0c9a1e7b3f5d8c6a2b4e9f1d3c5a7b9e2d4f6a8c1e3b5d7f9a2c4e6b8d0f"
	w.at(200)
	r.commit("victim", doc, "pepper")
	r.commit("copier", doc, "mine") // the same block
	w.at(201)
	if err := r.reveal("copier", doc, "mine"); err != nil {
		t.Fatalf("copier reveal: %v", err)
	}
	if err := r.reveal("victim", doc, "pepper"); err == nil {
		t.Fatalf("PoC not reproduced: the victim's equal-height reveal was accepted")
	}
	if w.read(r.sc, "by"+doc) != w.raw("copier") || w.readU(r.sc, "d"+doc) != 200 {
		t.Fatalf("PoC not reproduced: record")
	}
	r.check()
	t.Logf("RA2-SV-01 CONFIRMED on the live source: equal commit height 200, the first revealer (the copier) holds the record")
}

// Regression (v3.1): an equal commit height by a different signer makes the record CONTESTED: by<doc> = "" and
// tie<doc> = 1, whatever the reveal order (both orders end in the same state); the timestamp d<doc> stays. A strictly
// earlier commit still takes the record and clears the tie; a later one is refused; a signer cannot tie itself.
func TestR34cSvcV31TieContested(t *testing.T) {
	doc := "4d2f0c9a1e7b3f5d8c6a2b4e9f1d3c5a7b9e2d4f6a8c1e3b5d7f9a2c4e6b8d0f"
	for _, order := range [][2]string{{"copier", "victim"}, {"victim", "copier"}} {
		r := svcStart(t, svcV31, "victim", "copier", "early", "late")
		w := r.w
		w.must(r.sc, "Freeze", "owner", 0, nil)
		salt := map[string]string{"victim": "pepper", "copier": "mine"}
		w.at(199)
		r.commit("early", doc, "e")
		w.at(200)
		r.commit("victim", doc, "pepper")
		r.commit("copier", doc, "mine")
		r.commit("victim", doc, "pepper2") // the same signer twice at one height
		w.at(201)
		r.commit("late", doc, "l")
		w.at(202)
		if err := r.reveal(order[0], doc, salt[order[0]]); err != nil {
			t.Fatalf("%v first reveal: %v", order, err)
		}
		if w.read(r.sc, "by"+doc) != w.raw(order[0]) || w.vExists(r.sc, "tie"+doc) {
			t.Fatalf("%v: interim record", order)
		}
		if err := r.reveal(order[1], doc, salt[order[1]]); err != nil {
			t.Fatalf("%v second (equal-height) reveal refused: %v", order, err)
		}
		if w.read(r.sc, "by"+doc) != "" || w.readU(r.sc, "tie"+doc) != 1 || w.readU(r.sc, "d"+doc) != 200 || w.readU(r.sc, "ndocs") != 1 {
			t.Fatalf("%v: by %x tie %v d %d: want contested at 200", order, w.read(r.sc, "by"+doc), w.read(r.sc, "tie"+doc), w.readU(r.sc, "d"+doc))
		}
		if err := r.reveal("late", doc, "l"); err == nil {
			t.Fatalf("%v: a later commit was accepted", order)
		}
		if err := r.reveal("early", doc, "e"); err != nil {
			t.Fatalf("%v: the strictly earlier commit was refused: %v", order, err)
		}
		if w.read(r.sc, "by"+doc) != w.raw("early") || w.readU(r.sc, "tie"+doc) != 0 || w.readU(r.sc, "d"+doc) != 199 {
			t.Fatalf("%v: the earlier commit did not take the record", order)
		}
		r.check31()
	}
	// a signer cannot tie its own record
	r := svcStart(t, svcV31, "victim")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	r.commit("victim", doc, "a")
	r.commit("victim", doc, "b")
	w.at(201)
	if err := r.reveal("victim", doc, "a"); err != nil {
		t.Fatal(err)
	}
	if err := r.reveal("victim", doc, "b"); err == nil {
		t.Fatalf("a signer tied its own record")
	}
	if w.read(r.sc, "by"+doc) != w.raw("victim") || w.vExists(r.sc, "tie"+doc) {
		t.Fatalf("own record changed")
	}
	t.Logf("RA2-SV-01 FIXED in v3.1: equal heights -> contested (by \"\", tie 1) in both reveal orders; earlier commit 199 takes it back; self-tie refused")
}

// ---------------------------------------------------------------- RA2-SV-02: last-block subsidy capture

// PoC (live v3, CONFIRMED): a known sponsor puts 1,000,000 into epoch 2 (no payer yet); one minimum-fee Commit in the
// LAST block of epoch 2 makes W = 1,000 > 0, so RefundSponsor is refused (gt_service.bas RefundSponsor 60) and the
// single payer claims the whole pool (ClaimRebate 86: pay = P * w / W = P).
func TestR34cSvcV3LastBlockSubsidyPoC(t *testing.T) {
	r := svcStart(t, svcLive, "sp", "atk")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	w.at(299)
	r.commit("atk", "snipe", "s")
	w.at(300)
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "the epoch had a payer", gtU("e", 2))
	w.must(r.sc, "ClaimRebate", "atk", 0, nil, gtU("e", 2))
	w.deroIs("atk", 1000500)
	r.check()
	t.Logf("RA2-SV-02 CONFIRMED on the live source: a 1,000-fee last-block Commit claimed 1,000,500; the sponsor's refund refused")
}

// Regression (v3.1): a known sponsor's part pays out only when the epoch's total weight reaches minw (default 10,000 =
// 10 default fees; SetMinW 1..10^13 before Freeze). Below it the sponsor refunds and the payers share only P - S
// (their rebates + anonymous / rolled funds). At or above it the subsidy is paid as in v3. Bound for a capture by one
// party: it must buy W >= minw, so its net <= S - minw * 100 / (100 + boost) * (100 - rho) / 100.
func TestR34cSvcV31SubsidyNeedsMinW(t *testing.T) {
	sy := r33Names("y", 10)
	r := svcStart(t, svcV31, append([]string{"sp", "atk"}, sy...)...)
	w := r.w
	if w.readU(r.sc, "minw") != 10000 || w.readU(r.sc, "ver") != 31 {
		t.Fatalf("defaults: minw %d ver %d", w.readU(r.sc, "minw"), w.readU(r.sc, "ver"))
	}
	w.mustFail(r.sc, "SetMinW", "x", 0, nil, "owner only", gtU("minw", 5000))
	w.mustFail(r.sc, "SetMinW", "owner", 0, nil, "minw 0", gtU("minw", 0))
	w.mustFail(r.sc, "SetMinW", "owner", 0, nil, "above 10^13", gtU("minw", 10000000000001))
	w.noDep(r.sc, "SetMinW", "owner", gtU("minw", 10000))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.mustFail(r.sc, "SetMinW", "owner", 0, nil, "frozen", gtU("minw", 1))
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	w.at(299)
	r.commit("atk", "snipe", "s")
	w.at(300)
	r.check31()
	w.must(r.sc, "ClaimRebate", "atk", 0, nil, gtU("e", 2))
	w.deroIs("atk", 500) // its own rebate only
	r.check31()
	w.must(r.sc, "RefundSponsor", "sp", 0, nil, gtU("e", 2))
	w.deroIs("sp", 1000000)
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "once", gtU("e", 2))
	r.check31()
	// epoch 3: ten payers reach W = minw: the subsidy pays, the refund is refused
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	for _, n := range sy {
		r.commit(n, "doc-"+n, "s")
	}
	w.at(400)
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "W reached minw", gtU("e", 3))
	for _, n := range sy {
		w.must(r.sc, "ClaimRebate", n, 0, nil, gtU("e", 3))
		w.deroIs(n, (1000000+10*500)/10)
	}
	r.check31()
	// the capture bound: one party owning all ten payers nets S - 10 * 1,000 * (100 - 50) / 100
	net := int64(10*(1000000+10*500)/10) - int64(10*1000)
	bound := int64(1000000) - int64(10000*100/(100+0)*(100-50)/100)
	if net > bound {
		t.Fatalf("capture net %d above the stated bound %d", net, bound)
	}
	// Sweep of a below-minw epoch keeps the sponsor's part: epoch 5, a payer that never claims
	w.at(500)
	w.must(r.sc, "Sponsor", "sp", 3000, nil)
	r.commit("atk", "s5", "s")
	w.at(600 + 4800)
	w.must(r.sc, "Sweep", "x", 0, nil, gtU("e", 5))
	r.check31()
	if w.readU(r.sc, "Q5") != 500 {
		t.Fatalf("Q5 %d: the sweep took the sponsor's part", w.readU(r.sc, "Q5"))
	}
	w.must(r.sc, "RefundSponsor", "sp", 0, nil, gtU("e", 5))
	w.deroIs("sp", 2003000-1000000)
	r.check31()
	t.Logf("RA2-SV-02 FIXED in v3.1: below minw the sniper got 500 (own rebate), the sponsor refunded 1,000,000; at minw 10 payers got %d each; capture net %d <= bound %d", (1000000+5000)/10, net, bound)
}

// ---------------------------------------------------------------- RA2-SV-03: SweepAsset nomat

// PoC (live v3, CONFIRMED): SweepAsset has no nomat() (gt_service.bas 329-339), so MAT attached to it is accepted,
// is nobody's stake, and can never leave (SweepAsset refuses the mat asset).
func TestR34cSvcV3SweepAssetNomatPoC(t *testing.T) {
	r := svcStart(t, svcLive, "u1")
	w := r.w
	w.at(1000)
	r.earn("owner")
	w.at(1201)
	r.finalizeEarn(0)
	w.must(r.sc, "Freeze", "owner", 0, nil)
	tok := crypto.Hash{0x51, 0x05}
	w.at(1300)
	w.must(r.sc, "Commit", "u1", 1000, map[crypto.Hash]uint64{tok: 9}, gtS("h", sv3H("a", w.gtAuditAddr("u1"), "s")))
	w.must(r.sc, "SweepAsset", "owner", 0, map[crypto.Hash]uint64{r.mat: 10}, gtS("scidhex", hex.EncodeToString(tok[:])), gtU("amount", 9))
	if w.held(r.sc, r.mat) != 10 {
		t.Fatalf("PoC not reproduced: MAT held %d", w.held(r.sc, r.mat))
	}
	w.mustFail(r.sc, "SweepAsset", "owner", 0, nil, "never the mat asset", gtS("scidhex", hex.EncodeToString(r.mat[:])), gtU("amount", 10))
	t.Logf("RA2-SV-03 CONFIRMED on the live source: 10 MAT attached to SweepAsset accepted and stranded")
}

// ---------------------------------------------------------------- RA2-SV-04: SetMAT zero id

// PoC (live v3, CONFIRMED, no funds at risk): SetMAT accepts the all-zero id (gt_service.bas 68-77); after Freeze
// nomat() sees every DERO deposit as "MAT" (ASSETVALUE(zero) = DEROVALUE), so Commit and Sponsor are refused for ever.
func TestR34cSvcV3SetMATZeroPoC(t *testing.T) {
	r := svcStart(t, svcLive, "u1")
	w := r.w
	w.must(r.sc, "SetMAT", "owner", 0, nil, gtS("scidhex", crypto.ZEROHASH.String()))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.mustFail(r.sc, "Commit", "u1", 1000, nil, "every fee is 'MAT'", gtS("h", sv3H("a", w.gtAuditAddr("u1"), "s")))
	w.mustFail(r.sc, "Sponsor", "u1", 1000, nil, "every deposit is 'MAT'")
	t.Logf("RA2-SV-04 CONFIRMED on the live source: SetMAT(zero) accepted; Commit and Sponsor refused after Freeze")
}

// ---------------------------------------------------------------- RA-4: asset before SetMAT

// PoC (live v3, CONFIRMED, owner-only path): before SetMAT the contract accepts any asset (nomat() is 0 while mat is
// unset); an asset the owner sent then (here 25 units with SetParams) and later named as mat can never be swept,
// before Freeze or after (SweepAsset 60).
func TestR34cSvcV3AssetBeforeSetMATPoC(t *testing.T) {
	w := gtNew(t, "owner", "miner", "x")
	w.at(100)
	mat := w.atsvInstall("gt_attest.bas", "owner")
	w.must(mat, "Freeze", "owner", 0, nil)
	sc := w.atsvInstall(svcLive, "owner")
	w.must(sc, "SetParams", "owner", 0, map[crypto.Hash]uint64{mat: 25}, svParams(1000, 50, 100, 100, 100)...)
	mh := hex.EncodeToString(mat[:])
	w.must(sc, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "the mat asset (before Freeze)", gtS("scidhex", mh), gtU("amount", 25))
	w.must(sc, "Freeze", "owner", 0, nil)
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "the mat asset (after Freeze)", gtS("scidhex", mh), gtU("amount", 25))
	if w.held(sc, mat) != 25 {
		t.Fatalf("held %d", w.held(sc, mat))
	}
	t.Logf("RA-4 CONFIRMED on the live source: 25 units sent before SetMAT and then named mat are stranded")
}

// Regression (v3.1) for RA2-SV-03, RA2-SV-04 and RA-4: SweepAsset refuses attached MAT; SetMAT refuses the zero id;
// the mat asset is sweepable only BEFORE Freeze (StakeMAT needs Freeze, so no stake exists then); after Freeze the
// staked MAT survives every owner path.
func TestR34cSvcV31AssetGuards(t *testing.T) {
	r := svcStart(t, svcV31, "u1")
	w := r.w
	w.mustFail(r.sc, "SetMAT", "owner", 0, nil, "RA2-SV-04: zero id", gtS("scidhex", crypto.ZEROHASH.String()))
	w.at(1000)
	r.earn("owner")
	r.earn("u1")
	w.at(1201)
	r.finalizeEarn(0)
	r.finalizeEarn(1)
	mh := hex.EncodeToString(r.mat[:])
	// RA-4: an asset that becomes mat after it arrived: re-point mat at a token sent earlier (a fresh instance)
	w2 := w
	sc2 := w2.atsvInstall(svcV31, "owner")
	w2.must(sc2, "SetParams", "owner", 0, map[crypto.Hash]uint64{r.mat: 25}, svParams(1000, 50, 100, 100, 100)...)
	w2.must(sc2, "SetMAT", "owner", 0, nil, gtS("scidhex", mh))
	w2.mustFail(sc2, "SweepAsset", "u1", 0, nil, "owner only", gtS("scidhex", mh), gtU("amount", 25))
	w2.must(sc2, "SweepAsset", "owner", 0, nil, gtS("scidhex", mh), gtU("amount", 25))
	if w2.held(sc2, r.mat) != 0 {
		t.Fatalf("RA-4: %d left after the pre-freeze sweep", w2.held(sc2, r.mat))
	}
	w2.must(sc2, "Freeze", "owner", 0, nil)
	w2.must(sc2, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 40})
	w2.mustFail(sc2, "SweepAsset", "owner", 0, nil, "staked MAT after Freeze", gtS("scidhex", mh), gtU("amount", 40))
	w2.mustFail(sc2, "SetMAT", "owner", 0, nil, "re-point after Freeze", gtS("scidhex", strings.Repeat("55", 32)))
	if w2.held(sc2, r.mat) != 40 {
		t.Fatalf("staked MAT moved")
	}
	// RA2-SV-03: MAT attached to SweepAsset is refused
	w.must(r.sc, "Freeze", "owner", 0, nil)
	tok := crypto.Hash{0x51, 0x05}
	w.at(1300)
	w.must(r.sc, "Commit", "u1", 1000, map[crypto.Hash]uint64{tok: 9}, gtS("h", sv3H("a", w.gtAuditAddr("u1"), "s")))
	w.mustFail(r.sc, "SweepAsset", "owner", 0, map[crypto.Hash]uint64{r.mat: 10}, "RA2-SV-03: MAT attached", gtS("scidhex", hex.EncodeToString(tok[:])), gtU("amount", 9))
	w.must(r.sc, "SweepAsset", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(tok[:])), gtU("amount", 9))
	if w.held(r.sc, r.mat) != 0 || w.held(r.sc, tok) != 0 {
		t.Fatalf("held mat %d tok %d", w.held(r.sc, r.mat), w.held(r.sc, tok))
	}
	// with a real mat, Commit still takes DERO fees (the zero id never became mat)
	r.commit("u1", "b", "s")
	r.check31()
	t.Logf("RA2-SV-03/04 + RA-4 FIXED in v3.1: zero id refused; attached MAT refused; 25 stray units returned before Freeze; 40 staked MAT kept after")
}

// ---------------------------------------------------------------- RA-5: anonymous sponsorship, stated and bounded

// Stated residual (v3.1): an anonymous Sponsor cannot be refunded (no signer to pay, and a reverted anonymous call
// burns its deposit, SV-08, so refusing it would be worse). Bound checked: the anonymous amount goes only to fee payers
// (the next epoch's, or this epoch's if it had any) and never touches a known sponsor's refundable part.
func TestR34cSvcV31AnonSponsorBounded(t *testing.T) {
	r := svcStart(t, svcV31, "sp")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000, nil)
	if err := w.callAnon(r.sc, "Sponsor", 7000); err != nil {
		t.Fatalf("anonymous Sponsor: %v", err)
	}
	if err := w.callAnon(r.sc, "RefundSponsor", 0, gtU("e", 2)); err == nil {
		t.Fatalf("an anonymous refund")
	}
	w.at(500)
	r.commit("x", "after", "s") // epoch 5: the roll moves only the anonymous 7,000
	if w.readU(r.sc, "P2") != 1000 || w.readU(r.sc, "P5") != 500+7000 || w.readU(r.sc, "R2") != 5 {
		t.Fatalf("roll: P2 %d P5 %d", w.readU(r.sc, "P2"), w.readU(r.sc, "P5"))
	}
	w.must(r.sc, "RefundSponsor", "sp", 0, nil, gtU("e", 2))
	w.deroIs("sp", 1000)
	w.at(600)
	w.must(r.sc, "ClaimRebate", "x", 0, nil, gtU("e", 5)) // W 1,000 < minw: pool P - S = 7,500 (S5 = 0)
	w.deroIs("x", 7500)
	r.check31()
	t.Logf("RA-5 bounded in v3.1: the anonymous 7,000 rolled to the next payer; the known sponsor refunded its 1,000 in full")
}

// ---------------------------------------------------------------- v3.1 invariants

// Random calls on v3.1 (2 seeds x 700 steps, minw 2,500 so both sides of the threshold occur): Commit / Notarize /
// Sponsor (known and anonymous) / RefundSponsor / ClaimRebate / Sweep / StakeMAT / UnstakeMAT / WithdrawTreasury. After
// every call: DERO held == svcLiab31, MAT held == the stakes. At the end every record is the model's: the earliest
// revealed commit height, its signer when one signer holds it, contested (by "", tie 1) when two or more do.
func TestR34cSvcV31Random(t *testing.T) {
	users := []string{"u1", "u2", "u3", "u4"}
	contested := map[int64]int{}
	for _, seed := range []int64{34, 3401} {
		rng := mrand.New(mrand.NewSource(seed))
		r := svcStart(t, svcV31, users...)
		w := r.w
		// AUD1-S2: Freeze needs minw >= 5 * fee * (100 + boost) / 100, so fee 250 (boost 100) for minw 2,500
		w.must(r.sc, "SetParams", "owner", 0, nil, svParams(250, 50, 100, 100, 100)...)
		w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", 2500))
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
		var pairs [][2]cm
		type rec struct {
			h  uint64
			by map[string]bool
		}
		best := map[string]*rec{}
		ms := map[string]uint64{}
		H := uint64(1300)
		ok, ties, below, above, claims := 0, 0, 0, 0, 0
		okBy := map[string]int{}
		spE, payE := map[string][]uint64{}, map[string][]uint64{}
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
				pair := rng.Intn(4) == 0
				if pair {
					doc = fmt.Sprintf("t%d", step) // a fresh doc committed by two signers in one block
				}
				salt := fmt.Sprintf("s%d", step)
				// a burst of 1..6 commits (distinct salts; fee 250, so W crosses minw 2,500 in some epochs)
				for i, nb := 0, 1+rng.Intn(6); i < nb; i++ {
					sl := salt
					if i > 0 {
						sl = fmt.Sprintf("%s-%d", salt, i)
					}
					err = w.call(r.sc, "Commit", u, 250, nil, gtS("h", sv3H(doc, w.gtAuditAddr(u), sl)))
					if err == nil {
						commits = append(commits, cm{u, doc, sl, H})
						payE[u] = append(payE[u], H/100)
					}
					r.check31()
				}
				if v := users[rng.Intn(len(users))]; err == nil && v != u && pair { // a second signer, same doc, same block
					if w.call(r.sc, "Commit", v, 250, nil, gtS("h", sv3H(doc, w.gtAuditAddr(v), salt+"b"))) == nil {
						commits = append(commits, cm{v, doc, salt + "b", H})
						pairs = append(pairs, [2]cm{commits[len(commits)-2], commits[len(commits)-1]})
						payE[v] = append(payE[v], H/100)
					}
					r.check31()
				}
			case 2, 3:
				if len(commits) == 0 {
					continue
				}
				c := commits[rng.Intn(len(commits))]
				if rng.Intn(2) == 0 { // favour fresh commits so reveals land inside the 200-block window
					c = commits[len(commits)-1-rng.Intn(vMinI(len(commits), 6))]
				}
				todo := []cm{c}
				if len(pairs) > 0 && rng.Intn(2) == 0 { // both signers of the newest same-block pair, in a random order
					p := pairs[len(pairs)-1]
					todo = []cm{p[0], p[1]}
					if rng.Intn(2) == 0 {
						todo = []cm{p[1], p[0]}
					}
				}
				for _, c := range todo {
					err = r.reveal(c.u, c.doc, c.salt)
					b := best[c.doc]
					switch {
					case b == nil || c.h < b.h:
						if err != nil && H > c.h && H <= c.h+200 {
							t.Fatalf("seed %d: an earlier commit refused: %v", seed, err)
						}
						if err == nil {
							best[c.doc] = &rec{c.h, map[string]bool{c.u: true}}
						}
					case c.h == b.h:
						if err == nil {
							b.by[c.u] = true
						}
					default:
						if err == nil {
							t.Fatalf("seed %d: a later commit (%d) replaced %d", seed, c.h, b.h)
						}
					}
				}
			case 4:
				// AUD6-S1: Sponsor 20 refuses less than one fee (250 here). An anonymous call always sends >= 250 (the
				// simulator panics on an anonymous revert with a deposit); a known one may be below it (refused, refunded)
				if rng.Intn(3) == 0 {
					err = w.callAnon(r.sc, "Sponsor", uint64(250+rng.Intn(4751)))
					break
				}
				amt := uint64(1 + rng.Intn(5000))
				err = w.call(r.sc, "Sponsor", u, amt, nil)
				if (err == nil) != (amt >= 250) {
					t.Fatalf("seed %d: known Sponsor of %d: err %v (floor 250)", seed, amt, err)
				}
				if err == nil {
					spE[u] = append(spE[u], H/100)
				}
			case 5:
				err = w.call(r.sc, "RefundSponsor", u, 0, nil, gtU("e", pick(spE[u])))
			case 6:
				e := pick(payE[u])
				if Wv, has := w.vOptU(r.sc, fmt.Sprintf("W%d", e)); has && Wv > 0 {
					if Wv < 2500 {
						below++
					} else {
						above++
					}
				}
				// AUD5-S1: a claim pays the payer's own rebate parts f<e>:<signer> plus at most its boosted-weight share
				// of the subsidy part epool - F<e> (exact bound in 128 bits), never another payer's rebate part
				k := fmt.Sprintf("%d:", e) + w.raw(u)
				own, _ := w.vOptU(r.sc, "f"+k)
				wt, _ := w.vOptU(r.sc, "w"+k)
				Wv, _ := w.vOptU(r.sc, fmt.Sprintf("W%d", e))
				Pv, _ := w.vOptU(r.sc, fmt.Sprintf("P%d", e))
				Sv, _ := w.vOptU(r.sc, fmt.Sprintf("S%d", e))
				Fv, _ := w.vOptU(r.sc, fmt.Sprintf("F%d", e))
				if Wv < 2500 {
					Pv -= Sv
				}
				b0 := w.held(r.sc, crypto.ZEROHASH)
				err = w.call(r.sc, "ClaimRebate", u, 0, nil, gtU("e", e))
				if err == nil {
					pay := b0 - w.held(r.sc, crypto.ZEROHASH)
					hi := new(big.Int).Mul(new(big.Int).SetUint64(Pv-Fv), new(big.Int).SetUint64(wt))
					hi.Div(hi, new(big.Int).SetUint64(Wv)).Add(hi, new(big.Int).SetUint64(own))
					if pay < own || new(big.Int).SetUint64(pay).Cmp(hi) > 0 || Pv < Fv {
						t.Fatalf("seed %d step %d: claim %d outside [own %d, own + share %s] (P %d F %d)", seed, step, pay, own, hi, Pv, Fv)
					}
					claims++
				}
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
			r.check31()
			var sum uint64
			for _, v := range ms {
				sum += v
			}
			if got := w.held(r.sc, r.mat); got != sum {
				t.Fatalf("seed %d step %d: MAT held %d, stakes %d", seed, step, got, sum)
			}
		}
		for doc, b := range best {
			if w.readU(r.sc, "d"+doc) != b.h {
				t.Fatalf("seed %d: d<%s> %d, model %d", seed, doc, w.readU(r.sc, "d"+doc), b.h)
			}
			if len(b.by) > 1 {
				ties++
				if w.read(r.sc, "by"+doc) != "" || w.readU(r.sc, "tie"+doc) != 1 {
					t.Fatalf("seed %d: %s held by %d signers at %d is not contested", seed, doc, len(b.by), b.h)
				}
				continue
			}
			for u := range b.by {
				if w.read(r.sc, "by"+doc) != w.raw(u) {
					t.Fatalf("seed %d: record of %s", seed, doc)
				}
			}
		}
		// AUD1-S1 + AUD6-S1 model: burned == sum over SETTLED epochs whose payers shared a subsidy (epool > F) of
		// all of T<e> (the AUD2-S1 MIN(T<e>, epool - F<e>) let the owner's f - r come back, AUD6-S1)
		var bm uint64
		for e := uint64(0); e <= H/100+1; e++ {
			C, has := w.vOptU(r.sc, fmt.Sprintf("C%d", e))
			if !has || C == 0 || svcUnsettled(w, r.sc, e) {
				continue
			}
			P, S, F := w.readU(r.sc, fmt.Sprintf("P%d", e)), w.readU(r.sc, fmt.Sprintf("S%d", e)), w.readU(r.sc, fmt.Sprintf("F%d", e))
			pool := P
			if w.readU(r.sc, fmt.Sprintf("W%d", e)) < 2500 {
				pool = P - S
			}
			if pool > F {
				bm += w.readU(r.sc, fmt.Sprintf("T%d", e))
			}
		}
		if bm != w.readU(r.sc, "burned") {
			t.Fatalf("seed %d: burned %d, model %d", seed, w.readU(r.sc, "burned"), bm)
		}
		if w.readU(r.sc, "burned") == 0 || w.readU(r.sc, "treasury")+uint64(okBy["WithdrawTreasury"]) == 0 {
			t.Fatalf("seed %d: settle paths: burned %d treasury %d", seed, w.readU(r.sc, "burned"), w.readU(r.sc, "treasury"))
		}
		if ok < 200 || ties == 0 || below == 0 || above == 0 || claims == 0 {
			t.Fatalf("seed %d: only %d calls succeeded, %d contested docs, below/above-minw claims %d/%d", seed, ok, ties, below, above)
		}
		for _, n := range []string{"Commit", "Notarize", "Sponsor", "RefundSponsor", "ClaimRebate", "Sweep", "StakeMAT/UnstakeMAT", "WithdrawTreasury"} {
			if okBy[n] == 0 {
				t.Fatalf("seed %d: no successful %s", seed, n)
			}
		}
		contested[seed] = ties
		t.Logf("v3.1 service random seed %d: %d/700 calls ok %v, %d docs (%d contested), claims on below/above-minw epochs %d/%d (%d paid, each in [own, own + subsidy share], AUD5-S1); burned %d = model; conservation held after every call", seed, ok, okBy, len(best), ties, below, above, claims, bm)
	}
	// AUD7-S1: the sidecar's Invariants paragraph states the measured contested-doc count per seed; it was stale
	// ('16-18') for two rounds. Pin the stated numbers to this run so a change in the walk must update the sidecar.
	md, err := os.ReadFile("../gametheory/contracts/r34/gt_service_v31.md")
	if err != nil {
		t.Fatal(err)
	}
	// only the Invariants paragraph counts (the AUD7-S1 table row quotes the string too)
	inv := string(md)
	if i := strings.Index(inv, "Invariants (TestR34cSvcV31Random"); i >= 0 {
		inv = inv[i:]
		if j := strings.Index(inv, "\n\n"); j >= 0 {
			inv = inv[:j]
		}
	} else {
		t.Fatal("AUD7-S1: gt_service_v31.md has no Invariants (TestR34cSvcV31Random ...) paragraph")
	}
	want := fmt.Sprintf("(%d and %d contested docs, seeds 34 / 3401;", contested[34], contested[3401])
	if !strings.Contains(strings.Join(strings.Fields(inv), " "), want) {
		t.Fatalf("AUD7-S1: the Invariants paragraph of gt_service_v31.md does not state the measured %q", want)
	}
	t.Logf("AUD7-S1: sidecar states the measured %s", want)
}

// v3.1 gas: Commit / Notarize (64-byte doc and salt, including the tie path) and the new SetMinW stay within the limits.
func TestR34cSvcV31Gas(t *testing.T) {
	r := svcStart(t, svcV31, "u1", "u2")
	w := r.w
	w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", 10000))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	doc, salt := strings.Repeat("f", 64), strings.Repeat("e", 64)
	w.at(300)
	for _, u := range []string{"u1", "u2"} {
		if _, _, err := w.callFee(r.sc, "Commit", u, 1000, 20000, gtS("h", sv3H(doc, w.gtAuditAddr(u), salt))); err != nil {
			t.Fatalf("Commit: %v", err)
		}
	}
	w.at(301)
	for _, u := range []string{"u1", "u2"} { // the second reveal takes the tie path
		if _, _, err := w.callFee(r.sc, "Notarize", u, 0, 20000, gtS("doc", doc), gtS("salt", salt)); err != nil {
			t.Fatalf("Notarize: %v", err)
		}
	}
	if w.readU(r.sc, "tie"+doc) != 1 {
		t.Fatalf("tie path not taken")
	}
	w.at(400)
	w.must(r.sc, "ClaimRebate", "u1", 0, nil, gtU("e", 3))
	if _, _, err := w.callFee(r.sc, "ClaimRebate", "u2", 0, 20000, gtU("e", 3)); err != nil { // the last claim settles T3
		t.Fatalf("last ClaimRebate (settle): %v", err)
	}
	vGas(t, w, svcV31+"(v3)")
}

// ---------------------------------------------------------------- sim pre-flight (the gt_cycle m2_epoch flow on v3.1)

// The main flow of playbooks/gt_cycle.py m2_epoch with --service-version v3.1, on the DVM simulator: deploy() sets
// SetParams / SetMAT / Freeze; both wallets Commit, the first Sponsors (a fee-sized subsidy), both Notarize one block
// later, after the epoch both ClaimRebate. Two runs at the default minw 10,000 (AUD1-S2: Freeze needs minw >= 5 boosted
// fees): one commit per wallet (W 2,000 < minw, so the sponsor refunds and the fees' treasury share settles to the
// treasury) and five per wallet, the plan key service_commits = 5 (W = minw: the subsidy is paid, the treasury share
// of that subsidised epoch is burned, AUD1-S1). Record (labels only) to
// $GT_SERVICE_V31_PREFLIGHT_OUT when set.
func TestR34cSvcV31SimPreflight(t *testing.T) {
	var out []map[string]interface{}
	var gsInstall uint64
	minw := uint64(10000)
	for _, k := range []int{1, 5} {
		r := svcStart(t, svcV31, "m1", "m2")
		w := r.w
		if gsInstall == 0 {
			_, _, gs, err := gtInstallCapped(w.s, gtCodeV3(t, svcV31), w.addr["owner"])
			if err != nil {
				t.Fatal(err)
			}
			gsInstall = gs
		}
		w.must(r.sc, "SetParams", "owner", 0, nil, svParams(1000, 50, 100, 400, 100)...)
		w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", minw))
		w.must(r.sc, "Freeze", "owner", 0, nil)
		w.at(800) // epoch 2 (epoch 400)
		for _, n := range []string{"m1", "m2"} {
			for i := 0; i < k; i++ {
				r.commit(n, fmt.Sprintf("doc-%s-%d", n, i), "salt-"+n+"-0123456789abcdef")
			}
		}
		w.must(r.sc, "Sponsor", "m1", 1000, nil)
		w.at(801)
		for _, n := range []string{"m1", "m2"} {
			for i := 0; i < k; i++ {
				if err := r.reveal(n, fmt.Sprintf("doc-%s-%d", n, i), "salt-"+n+"-0123456789abcdef"); err != nil {
					t.Fatalf("Notarize %s: %v", n, err)
				}
			}
		}
		w.at(1201)
		w.must(r.sc, "ClaimRebate", "m1", 0, nil, gtU("e", 2))
		w.must(r.sc, "ClaimRebate", "m2", 0, nil, gtU("e", 2))
		refunded := w.call(r.sc, "RefundSponsor", "m1", 0, nil, gtU("e", 2)) == nil
		r.check31()
		W := w.readU(r.sc, "W2")
		out = append(out, map[string]interface{}{"minw": minw, "W": W, "P": w.readU(r.sc, "P2"), "S": w.readU(r.sc, "S2"), "Q": w.readU(r.sc, "Q2"),
			"docs": w.readU(r.sc, "ndocs"), "treasury": w.readU(r.sc, "treasury"), "burned": w.readU(r.sc, "burned"),
			"service_commits": k, "sponsor_refunded": refunded,
			"held_end": w.held(r.sc, crypto.ZEROHASH)})
		if refunded != (W < minw) || w.readU(r.sc, "ndocs") != uint64(2*k) || (w.readU(r.sc, "burned") > 0) != (W >= minw) {
			t.Fatalf("pre-flight minw %d: W %d refunded %v", minw, W, refunded)
		}
	}
	rec := map[string]interface{}{"kind": "gt_service_v31_sim_preflight", "network": "sim (DVM simulator, dvm/r34c_service_v31_test.go)",
		"source": "gametheory/contracts/r34/gt_service_v31.bas", "ver": 31, "install_storage_gas": gsInstall, "epochs": out,
		"wallets": []string{"m1", "m2"}, "flow": "playbooks/gt_cycle.py m2_epoch (--service-version v3.1)"}
	b, _ := json.MarshalIndent(rec, "", " ")
	if strings.Contains(string(b), "deto1") || strings.Contains(string(b), "dero1") {
		t.Fatalf("the record holds an address")
	}
	if p := os.Getenv("GT_SERVICE_V31_PREFLIGHT_OUT"); p != "" {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("v3.1 pre-flight: install storage gas %d; epochs %v", gsInstall, out)
}

func vMinI(a, b int) int {
	if a < b {
		return a
	}
	return b
}
