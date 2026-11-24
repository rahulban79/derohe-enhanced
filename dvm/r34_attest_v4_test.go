package dvm

// R34c (GT-B42, GT-B43, GT-B44, GT-B59; GT-B60 is off-chain): gt_attest v4, gametheory/contracts/r34/gt_attest_v4.bas,
// a NEW contract file next to the byte-identical live v3 source (gametheory/contracts/gt_attest.bas, mainnet
// a409fd99e526). Design notes: gametheory/contracts/r34/gt_attest_v4.md. D-21 NON-CONSENSUS: contract source and tests
// only; no DVM semantics, gas table or chain code is changed.
//
// The PoCs against the live v3 source are the loop-3 re-audit tests (dvm/r34r3_reaudit_gt_attest_1_test.go):
//   GT-B42 RA1-01  TestR34R3ReauditAttest1TieGriefRatioUnbounded  honest miner burns 72 tf(cb), griefer 16 tf(cb) (9:2)
//   GT-B43 RA1-02  TestR34R3ReauditAttest1SlotFillResidual         32 Sybils take every slot; the honest challenger is refused
//   GT-B44 RA1-03  TestR34R3ReauditAttest1CommitNotBoundToSCID     the vote on deployment B is recovered from A's reveal
//   GT-B59         TestR34CAttestV3HeadroomPoC (here)              v3 installs at >= 95 % of the 20,000 storage-gas cap
// Every TestR34CAttestV4* test below is the regression of one of them on v4.
//
// GT_ATTEST_V4_SRC (optional) names another source file to install instead of the repo's v4: the mutation KAT
// harness/kat/test_gt_attest_v4_r34.py plants one defect per run and requires the named assertion below to catch it.
// Simulator artefact (as in r32/r33/r34): a deposit is credited to the SC without being debited from the sender, so
// deroIs(name, v) means "the SC sent name exactly v"; a party's net is (sent to it) - (deposited by it).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const at4File = "r34/gt_attest_v4.bas"

// at4Code is the v4 source under test (the repo file, or the planted mutant named by GT_ATTEST_V4_SRC).
func at4Code(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("GT_ATTEST_V4_SRC"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("GT_ATTEST_V4_SRC: %v", err)
		}
		return string(b)
	}
	return gtCodeV3(t, at4File)
}

func (w *gtWorld) at4Install(owner string) crypto.Hash {
	w.t.Helper()
	scid, gc, gs, err := gtInstallCapped(w.s, at4Code(w.t), w.addr[owner]) // the chain's SCDATA and storage-gas cap
	if err != nil {
		w.t.Fatalf("install v4: %v", err)
	}
	w.note("gt_attest_v4:Initialize", gc, gs)
	w.owners[scid] = "gt_attest_v4"
	return scid
}

func at4Ready(t *testing.T, extra ...string) (*gtWorld, crypto.Hash) {
	w := gtNew(t, append([]string{"owner", "miner", "chal", "j1", "j2", "j3", "other"}, extra...)...)
	w.at(100)
	scid := w.at4Install("owner")
	w.must(scid, "SetMinFrom", "owner", 0, nil, gtU("h", 1)) // AUD-ATT4-R2-02: Freeze refuses minfrom == 0
	w.must(scid, "Freeze", "owner", 0, nil)
	return w, scid
}

// at4CommitVote is the v4 juror commit (GT-B44): HEX(SHA256(HEX(SCID()) + ":" + ITOA(i) + ":" + ITOA(vote) + ":" +
// salt + ":" + ADDRESS_STRING(SIGNER()))). playbooks/gtlib.py commit_vote(..., scid=) builds the same string.
func at4CommitVote(scid crypto.Hash, i, vote uint64, salt, addr string) string {
	h := sha256.Sum256([]byte(hex.EncodeToString(scid[:]) + ":" + strconv.FormatUint(i, 10) + ":" + strconv.FormatUint(vote, 10) + ":" + salt + ":" + addr))
	return hex.EncodeToString(h[:])
}

func (w *gtWorld) vote4(scid crypto.Hash, i uint64, name string, v uint64, salt string) {
	w.t.Helper()
	w.must(scid, "CommitVote", name, 0, nil, gtU("i", i), gtS("h", at4CommitVote(scid, i, v, salt, w.gtAuditAddr(name))))
}

// at4Conserve: the SC holds exactly treasury + burned + owed (challenger dues not yet pulled) + free stakes + the
// bonds of the open claims listed in open (claim index -> its bond b and n * cb).
func at4Conserve(w *gtWorld, scid crypto.Hash, open uint64, names ...string) {
	w.t.Helper()
	sum := w.readU(scid, "treasury") + w.readU(scid, "burned") + w.readU(scid, "owed") + open
	for _, n := range names {
		if v, ok := w.vOptU(scid, "st"+w.raw(n)); ok {
			sum += v
		}
	}
	if got := w.held(scid, crypto.ZEROHASH); got != sum {
		w.t.Fatalf("CONSERVE: v4 attest holds %d, treasury + burned + owed + stakes + open bonds = %d", got, sum)
	}
}

// at4Tie: claim g is challenged by chal; the honest juror and the liar (equal public weight) reveal opposite votes;
// Finalize; both jurors and the challenger settle (v4: the challenger pulls its due with ClaimChallenger).
func at4Tie(t *testing.T, w *gtWorld, scid crypto.Hash, g, h, cb uint64, honest, liar string, honestVote uint64) {
	t.Helper()
	w.must(scid, "Challenge", "chal", cb, nil, gtU("i", g))
	w.vote4(scid, g, honest, honestVote, fmt.Sprintf("h%d", g))
	w.at(h + at3Window + at3Commitw)
	if w.readU(scid, fmt.Sprintf("c%dw", g)+w.raw(honest)) != w.stakeOf(scid, liar) {
		t.Fatalf("gen %d: liar stake %d does not match honest weight", g, w.stakeOf(scid, liar))
	}
	w.vote4(scid, g, liar, 1-honestVote, fmt.Sprintf("l%d", g))
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", honest, 0, nil, gtU("i", g), gtU("vote", honestVote), gtS("salt", fmt.Sprintf("h%d", g)))
	w.must(scid, "RevealVote", liar, 0, nil, gtU("i", g), gtU("vote", 1-honestVote), gtS("salt", fmt.Sprintf("l%d", g)))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", g))
	w.must(scid, "ClaimJuror", honest, 0, nil, gtU("i", g))
	w.must(scid, "ClaimJuror", liar, 0, nil, gtU("i", g))
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", g))
}

// GT-B59 PoC on the live v3 source: it installs at 19,016 of the 20,000 storage-gas cap (95 %), so no v3 change fits;
// v4 moves every comment to the sidecar and must leave at least 25 % of the cap free (audit r1 added SetMinFrom,
// ClaimChallengerFor, the first-challenger reserve and 17 own-asset refusals: 13,094 -> 14,865; audit r2: 14,966).
func TestR34CAttestV3HeadroomPoC(t *testing.T) {
	w := gtNew(t, "owner")
	_, _, g3, err := gtInstallCapped(w.s, gtCodeV3(t, "gt_attest.bas"), w.addr["owner"])
	if err != nil {
		t.Fatalf("v3 install: %v", err)
	}
	_, _, g4, err := gtInstallCapped(w.s, at4Code(t), w.addr["owner"])
	if err != nil {
		t.Fatalf("HEADROOM: v4 does not install under the cap: %v", err)
	}
	cap := uint64(config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	if g3*100 < cap*95 {
		t.Fatalf("PoC: v3 install storage gas %d is below 95 %% of the cap; the GT-B59 premise moved", g3)
	}
	if g4 > r34InstallTarget[at4File] || g4*100 > cap*75 {
		t.Fatalf("HEADROOM: v4 install storage gas %d above the target %d / 75 %% of the cap", g4, r34InstallTarget[at4File])
	}
	t.Logf("GT-B59: v3 %d (%.1f %% of %d, headroom %d) -> v4 %d (%.1f %%, headroom %d)", g3, 100*float64(g3)/float64(cap), cap, cap-g3,
		g4, 100*float64(g4)/float64(cap), cap-g4)
}

// GT-B42 regression (RA1-01): the same two escalation cycles as TestR34R3ReauditAttest1TieGriefRatioUnbounded (16
// revealed ties on an HONEST claim, the restart in between). v4 charges the claimant tf(cb) on a tie whatever its
// generation, so the honest miner and the griefer burn the same 16 tf(cb): 1:1 (v3: 72:16).
func TestR34CAttestV4TieOneToOne(t *testing.T) {
	w, scid := at4Ready(t, "syb")
	b := 10 * gtBond
	tx := at3TieForfeit(b, 10)
	Y := uint64(500000)
	w.must(scid, "Stake", "j1", Y, nil)
	w.must(scid, "Stake", "syb", Y, nil)
	h := uint64(1000)
	w.at(h)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	var minerDep, minerGot, chalDep, chalGot uint64
	minerDep = b
	for i := uint64(0); i < 16; i++ {
		g := i % 8
		bg := (g + 1) * b
		if w.readU(scid, fmt.Sprintf("c%dg", i)) != g || w.readU(scid, fmt.Sprintf("c%db", i)) != bg {
			t.Fatalf("claim %d: g %d b %d, want %d %d (the escalation of b is kept for a rejection)", i,
				w.readU(scid, fmt.Sprintf("c%dg", i)), w.readU(scid, fmt.Sprintf("c%db", i)), g, bg)
		}
		chalDep += b
		at4Tie(t, w, scid, i, h, b, "j1", "syb", 1)
		if w.readU(scid, fmt.Sprintf("c%ds", i)) != 4 {
			t.Fatalf("claim %d not undecided", i)
		}
		if w.readU(scid, fmt.Sprintf("c%dtf", i)) != tx {
			t.Fatalf("TIE11: claim %d (g %d): claimant forfeit %d, want tf(cb) = %d whatever the generation", i, g,
				w.readU(scid, fmt.Sprintf("c%dtf", i)), tx)
		}
		chalGot += b - tx
		minerGot += bg - tx
		w.deroIs("chal", chalGot)
		w.deroIs("miner", minerGot)
		h = w.s.height + 1
		w.at(h)
		if g < 7 {
			w.must(scid, "ReClaim", "miner", bg+b, nil, gtU("i", i))
			minerDep += bg + b
		} else {
			w.must(scid, "ReClaim", "miner", b, nil, gtU("i", i)) // D-GT-41 restart
			minerDep += b
		}
	}
	griefLoss := chalDep - chalGot
	minerLoss := minerDep - minerGot - b // claim 16 (the restart) is open and holds b
	if griefLoss != 16*tx {
		t.Fatalf("griefer loss %d want %d", griefLoss, 16*tx)
	}
	if minerLoss != griefLoss {
		t.Fatalf("TIE11: honest miner burned %d, griefer %d: not 1:1", minerLoss, griefLoss)
	}
	if w.readU(scid, "burned") != griefLoss+minerLoss || w.readU(scid, "owed") != 0 {
		t.Fatalf("burned %d want %d, owed %d", w.readU(scid, "burned"), griefLoss+minerLoss, w.readU(scid, "owed"))
	}
	at4Conserve(w, scid, b, "j1", "syb")
	// the open restart claim mints after an unopposed window
	w.at(w.readU(scid, "c16h") + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 16))
	w.tokenIs(scid, "miner", 1000)
	at4Conserve(w, scid, 0, "j1", "syb")
	t.Logf("GT-B42 v4: 16 revealed ties on an honest claim: honest miner burned %d, griefer %d (1:1; v3 was 72:16); the range then minted 1000 MAT", minerLoss, griefLoss)
}

// GT-B42: the false claimant who forces ties still pays at least the honest challenger, and a REJECTION of an escalated
// claim still costs the escalated b (the escalation is kept where it deters).
func TestR34CAttestV4EscalationKeptOnReject(t *testing.T) {
	w, scid := at4Ready(t, "syb")
	b := 10 * gtBond
	tx := at3TieForfeit(b, 10)
	w.must(scid, "Stake", "j1", 500000, nil)
	w.must(scid, "Stake", "syb", 500000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	at4Tie(t, w, scid, 0, 1000, b, "j1", "syb", 0)                                           // syb (the claimant's) forces a tie
	h := w.s.height + 1
	w.at(h)
	w.must(scid, "ReClaim", "miner", 2*b, nil, gtU("i", 0))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 1))
	w.vote4(scid, 1, "j1", 0, "r")
	w.at(h + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 1), gtU("vote", 0), gtS("salt", "r"))
	w.at(h + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	if w.readU(scid, "c1s") != 3 {
		t.Fatalf("escalated false claim not rejected")
	}
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 1))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 1))
	// chal: tie (b - tx) then reject (b + 2b/2)
	w.deroIs("chal", b-tx+b+b)
	w.deroIs("miner", b-tx) // the escalated 2b is lost on the rejection
	at4Conserve(w, scid, 0, "j1", "syb")
	t.Logf("GT-B42 v4: the tie cost the false claimant tf(cb) = %d like the challenger; the rejection of the escalated claim took its whole 2b = %d", tx, 2*b)
}

// GT-B43 regression (RA1-02 / RR2-02): no challenger cap. 40 claimant Sybils challenge first; the honest challenger is
// the 41st and is admitted; a rejection is paid by PULL (ClaimChallenger), so Finalize is O(1) in the challengers.
// AUD-ATT4-R3-01 (r34d): the claimant also owns a juror J that votes the truth (coherent); the loser part of the bond
// b - floor(b/2) is burned, so J takes nothing from it and the claimant group still loses >= b - floor(b/2).
func TestR34CAttestV4UncappedChallengers(t *testing.T) {
	syb := r33Names("s", 40)
	w, scid := at4Ready(t, append(syb, "J")...)
	b := 10 * gtBond
	w.must(scid, "Stake", "j1", 500000, nil)
	w.must(scid, "Stake", "J", 500000, nil) // the claimant's juror
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	for j, s := range syb {
		if err := w.call(scid, "Challenge", s, b, nil, gtU("i", 0)); err != nil {
			t.Fatalf("UNCAPPED: challenger %d (%s) refused: %v", j+1, s, err)
		}
	}
	if err := w.call(scid, "Challenge", "chal", b, nil, gtU("i", 0)); err != nil {
		t.Fatalf("UNCAPPED: the honest challenger was refused after 40 Sybils: %v", err)
	}
	if w.readU(scid, "c0nx") != 41 {
		t.Fatalf("UNCAPPED: c0nx %d, want 41", w.readU(scid, "c0nx"))
	}
	w.mustFail(scid, "Challenge", "chal", b, nil, "one slot per challenger", gtU("i", 0))
	w.mustFail(scid, "ClaimChallenger", "chal", 0, nil, "PULL: not finalized yet", gtU("i", 0))
	w.vote4(scid, 0, "j1", 0, "n")
	w.vote4(scid, 0, "J", 0, "J")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "n"))
	w.must(scid, "RevealVote", "J", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "J"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 3 {
		t.Fatalf("not rejected")
	}
	// AUD-ATT4-R1-03 + R2-01: the reserve b/2/2 goes to the challengers of the FIRST block, split equally; here all 41
	// challenged in one block (n0 = 41), so each of them, the honest one included, gets fb = floor(b/2/2 / 41)
	fb := b / 2 / 2 / 41
	each := (b/2 - b/2/2) / 41
	if w.readU(scid, "c0n0") != 41 || w.readU(scid, "c0xr") != b+each || w.readU(scid, "c0xf") != fb || w.readU(scid, "owed") != 41*(b+each)+41*fb {
		t.Fatalf("PULL: c0xr %d xf %d owed %d n0 %d, want %d %d %d 41", w.readU(scid, "c0xr"), w.readU(scid, "c0xf"), w.readU(scid, "owed"), w.readU(scid, "c0n0"), b+each, fb, 41*(b+each)+41*fb)
	}
	w.deroIs("chal", 0) // nothing pushed by Finalize
	if w.readU(scid, "burned") != b-41*fb-41*each || w.readU(scid, "c0pot") != 0 || w.vExists(scid, "c0pool") {
		t.Fatalf("SELFJURY: burned %d pot %d, want b - 41 fb - 41 each = %d and 0 (the loser bond part burned, AUD-ATT4-R3-01)",
			w.readU(scid, "burned"), w.readU(scid, "c0pot"), b-41*fb-41*each)
	}
	at4Conserve(w, scid, 2*500000, append([]string{"j1", "J"}, syb...)...) // + j1's and J's escrow, unsettled
	w.mustFail(scid, "ClaimChallenger", "other", 0, nil, "PULL: not a challenger", gtU("i", 0))
	w.mustFail(scid, "ClaimChallenger", "chal", 1, nil, "PULL: no deposit", gtU("i", 0))
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	w.mustFail(scid, "ClaimChallenger", "chal", 0, nil, "PULL: paid once", gtU("i", 0))
	w.deroIs("chal", b+each+fb)
	for _, s := range syb {
		w.must(scid, "ClaimChallenger", s, 0, nil, gtU("i", 0))
		w.deroIs(s, b+each+fb)
	}
	p0 := w.readU(scid, "c0paid")
	w.must(scid, "ClaimJuror", "J", 0, nil, gtU("i", 0))
	jpay := w.readU(scid, "c0paid") - p0
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	if w.readU(scid, "owed") != 0 {
		t.Fatalf("PULL: owed %d after every challenger claimed", w.readU(scid, "owed"))
	}
	at4Conserve(w, scid, 0, append([]string{"j1", "J"}, syb...)...)
	groupLoss := b + 40*b - 40*(b+each+fb) - jpay
	if groupLoss < b-b/2 || each == 0 || jpay != 0 {
		t.Fatalf("DILUTION bound: claimant group loss %d below b - b/2 = %d (self-juror pay %d), or honest challenger gain %d", groupLoss, b-b/2, jpay, each)
	}
	t.Logf("GT-B43 v4: 40 Sybils + the honest challenger (41st) admitted; rejection pulled: honest +%d, claimant group (40 Sybils + a coherent self-juror, paid %d) lost %d (>= b - b/2 = %d, burned)", each+fb, jpay, groupLoss, b-b/2)
}

// GT-B43: Finalize no longer loops over the challengers: its compute gas with 100 challengers equals that with 1
// (v3 pays per challenger, and capped them at 32 to bound it: TestR34V3AttestTieGas32).
func TestR34CAttestV4FinalizeGasFlat(t *testing.T) {
	gas := func(n int) uint64 {
		names := r33Names("g", n)
		w, scid := at4Ready(t, names...)
		b := gtBond
		w.at(1000)
		w.must(scid, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
		for _, s := range names {
			w.must(scid, "Challenge", s, b, nil, gtU("i", 0))
		}
		w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
		a := rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
			{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: "Finalize"}, gtU("i", 0)}
		gc, _, err := w.s.RunSC(map[crypto.Hash]uint64{}, a, w.addr["other"], 0)
		if err != nil {
			t.Fatalf("Finalize with %d challengers: %v", n, err)
		}
		if w.readU(scid, "c0s") != 4 || w.readU(scid, "owed") != uint64(n)*(b-at3TieForfeit(b, 10)) {
			t.Fatalf("jurorless: status %d owed %d", w.readU(scid, "c0s"), w.readU(scid, "owed"))
		}
		return gc
	}
	g1, g100 := gas(1), gas(100)
	if g100 > g1+1000 {
		t.Fatalf("GASFLAT: Finalize compute gas grows with the challengers: %d (1) -> %d (100)", g1, g100)
	}
	t.Logf("GT-B43 v4: Finalize compute gas %d with 1 challenger, %d with 100 (O(1))", g1, g100)
}

// GT-B44 regression (RA1-03 / RR2-04): the commit preimage carries HEX(SCID()). The same index and salt on two v4
// deployments give different commits; A's reveal tells an observer nothing about B's vote under the v4 formula, and
// a commit in the v3 format (no SCID) cannot be revealed on v4.
func TestR34CAttestV4CommitBoundToSCID(t *testing.T) {
	w, a := at4Ready(t)
	bsc := w.at4Install("owner")
	w.must(bsc, "SetMinFrom", "owner", 0, nil, gtU("h", 1))
	w.must(bsc, "Freeze", "owner", 0, nil)
	if a == bsc {
		t.Fatalf("two installs share a SCID")
	}
	b := gtBond
	for _, sc := range []crypto.Hash{a, bsc} {
		w.must(sc, "Stake", "j1", 500000, nil)
		w.must(sc, "Stake", "j2", 500000, nil)
	}
	w.at(1000)
	for _, sc := range []crypto.Hash{a, bsc} {
		w.must(sc, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
		w.must(sc, "Challenge", "chal", b, nil, gtU("i", 0))
		w.vote4(sc, 0, "j1", 1, "reused")
	}
	key := "c0v" + w.raw("j1")
	if w.read(a, key) == w.read(bsc, key) {
		t.Fatalf("SCIDBIND: the same index + salt give the same commit on two deployments")
	}
	// j2 commits in the v3 format (no SCID) on A: its reveal must be refused
	w.must(a, "CommitVote", "j2", 0, nil, gtU("i", 0), gtS("h", gtCommitVote(0, 1, "old", w.gtAuditAddr("j2"))))
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(a, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "reused"))
	if err := w.call(a, "RevealVote", "j2", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "old")); err == nil {
		t.Fatalf("SCIDBIND: a v3-format commit (no SCID) was revealed on v4")
	}
	hidden := w.read(bsc, key)
	for v := uint64(0); v <= 1; v++ {
		if gtCommitVote(0, v, "reused", w.gtAuditAddr("j1")) == hidden || at4CommitVote(a, 0, v, "reused", w.gtAuditAddr("j1")) == hidden {
			t.Fatalf("SCIDBIND: the vote on B (%d) matched a commit built from A's reveal", v)
		}
	}
	if _, ok := w.vOptU(bsc, "c0r"+w.raw("j1")); ok {
		t.Fatalf("B vote already revealed")
	}
	t.Logf("GT-B44 v4: commits differ across deployments; A's reveal does not open B's commit; a v3-format commit is refused")
}

// at4CommitVector pins the commit string shared with playbooks/gtlib.py (the KAT checks Python gives the same hex).
const at4CommitVector = "edc7d86028c1b9ae4b164a1a1a40fe43900b71390dd67e917099efde77e6e695"

func TestR34CAttestV4CommitVector(t *testing.T) {
	var sc crypto.Hash
	for i := range sc {
		sc[i] = 0x11
	}
	got := at4CommitVote(sc, 7, 1, "s4lt", "dero1qy-test-juror")
	if got != at4CommitVector {
		t.Fatalf("VECTOR: v4 commit of the fixed inputs is %s, want %s", got, at4CommitVector)
	}
}

// v4 outcomes: upheld (the challenger pulls 0, the claimant gets b + half of n*cb + MAT), juror-less undecided (both
// sides tf(cb)), the rule key and version, the removed maxch; conservation after every settle.
func TestR34CAttestV4Outcomes(t *testing.T) {
	w, scid := at4Ready(t)
	if w.readU(scid, "ver") != 4 || w.read(scid, "maxch") != nil {
		t.Fatalf("ver %v maxch %v", w.read(scid, "ver"), w.read(scid, "maxch"))
	}
	if r, _ := w.read(scid, "m1rule").(string); !strings.Contains(r, "normal miniblocks") || !strings.Contains(r, "final") {
		t.Fatalf("RULE: m1rule %q does not state the GT-B60 rule", r)
	}
	b := 10 * gtBond
	tx := at3TieForfeit(b, 10)
	w.must(scid, "Stake", "j1", 500000, nil)
	// upheld
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	w.vote4(scid, 0, "j1", 1, "y")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 1), gtS("salt", "y"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	if w.readU(scid, "c0s") != 2 || w.readU(scid, "c0xr") != 0 {
		t.Fatalf("upheld: s %d xr %d", w.readU(scid, "c0s"), w.readU(scid, "c0xr"))
	}
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0)) // pays 0, marks it settled
	w.mustFail(scid, "ClaimChallenger", "chal", 0, nil, "paid once", gtU("i", 0))
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	w.deroIs("chal", 0)
	w.deroIs("miner", b/2+b)
	w.tokenIs(scid, "miner", 1000)
	if w.readU(scid, "burned") != b-b/2 || w.readU(scid, "treasury") != 0 {
		t.Fatalf("upheld: burned %d treasury %d, want the loser part lb - floor(lb/2) = %d burned (AUD-ATT4-R3-01) and 0", w.readU(scid, "burned"), w.readU(scid, "treasury"), b-b/2)
	}
	at4Conserve(w, scid, 0, "j1")
	// juror-less undecided
	w.at(3000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 2990), gtU("upto", 2999), gtU("k", 10))
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 1))
	w.at(3000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	if w.readU(scid, "c1s") != 4 || w.readU(scid, "c1tf") != tx || w.readU(scid, "c1xr") != b-tx {
		t.Fatalf("juror-less: s %d tf %d xr %d", w.readU(scid, "c1s"), w.readU(scid, "c1tf"), w.readU(scid, "c1xr"))
	}
	at4Conserve(w, scid, 0, "j1")
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 1))
	w.deroIs("chal", b-tx)
	w.deroIs("miner", b/2+b+b-tx)
	if w.readU(scid, "burned") != (b-b/2)+2*tx || w.readU(scid, "owed") != 0 {
		t.Fatalf("burned %d owed %d", w.readU(scid, "burned"), w.readU(scid, "owed"))
	}
	at4Conserve(w, scid, 0, "j1")
	// an unchallenged claim: nobody can pull from it
	w.at(5000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 4990), gtU("upto", 4999), gtU("k", 10))
	w.at(5000 + at3Window + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 2))
	w.mustFail(scid, "ClaimChallenger", "chal", 0, nil, "not a challenger of claim 2", gtU("i", 2))
	at4Conserve(w, scid, 0, "j1")
	t.Logf("v4 outcomes: upheld (challenger pulls 0), juror-less (tf(cb) = %d each side), unchallenged mint; owed back to 0", tx)
}

// GT-B60 on v4 (playbooks/gt_watch.py --drill --attest-version 4): the watcher's decisions (gt_external.b60_rule with
// ver 4) executed on gt_attest v4. v4 states the rule (m1rule), so the final band (k = normal + final) is an over-claim
// and is challenged; every challenged claim must end REJECTED with nothing minted, the challenger pulls cb + its share.
func TestR34WatchDrillV4(t *testing.T) {
	var in struct {
		Claims []ws2Claim `json:"claims"`
	}
	if !ws2ReadJSON(t, "GT_WATCH_DRILL_IN", &in) {
		in.Claims = []ws2Claim{ // 18 normal + 2 final miniblocks of the key in each range
			{Name: "honest", K: 18, From: 950, Upto: 999, H: 1000},
			{Name: "final-band", K: 20, From: 1950, Upto: 1999, H: 2000, Challenge: true, Reject: true},
			{Name: "over-claim", K: 23, From: 2950, Upto: 2999, H: 3000, Challenge: true, Reject: true},
		}
	}
	w, scid := at4Ready(t)
	for _, j := range []string{"j1", "j2"} {
		w.must(scid, "Stake", j, 200000, nil)
	}
	var out []ws2ClaimOut
	var chalGot uint64
	for i, c := range in.Claims {
		if i > 0 && c.H <= in.Claims[i-1].H+at3Window+at3Commitw+at3Revealw+1 {
			t.Fatalf("claim %s: heights must be spaced past the previous dispute", c.Name)
		}
		b := c.K * gtBond
		w.at(c.H)
		m0 := w.readU(scid, "minted")
		w.must(scid, "Claim", "miner", b, nil, gtU("from", c.From), gtU("upto", c.Upto), gtU("k", c.K))
		idx := uint64(i)
		if c.Challenge {
			w.at(c.H + at3Window)
			w.must(scid, "Challenge", "chal", b, nil, gtU("i", idx))
			vote := uint64(1)
			if c.Reject {
				vote = 0
			}
			for _, j := range []string{"j1", "j2"} {
				w.vote4(scid, idx, j, vote, "ws2"+j+c.Name)
			}
			w.at(c.H + at3Window + at3Commitw + 1)
			for _, j := range []string{"j1", "j2"} {
				w.must(scid, "RevealVote", j, 0, nil, gtU("i", idx), gtU("vote", vote), gtS("salt", "ws2"+j+c.Name))
			}
		}
		w.at(c.H + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", idx))
		if c.Challenge {
			for _, j := range []string{"j1", "j2"} {
				w.must(scid, "ClaimJuror", j, 0, nil, gtU("i", idx))
			}
			w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", idx))
			chalGot += w.readU(scid, "c"+r34itoa(idx)+"xr") // chal is the only (so the first) challenger: + xf on a rejection
			if xf, ok := w.vOptU(scid, "c"+r34itoa(idx)+"xf"); ok {
				chalGot += xf
			}
			w.deroIs("chal", chalGot)
		}
		out = append(out, ws2ClaimOut{Name: c.Name, I: idx, Status: w.readU(scid, "c"+r34itoa(idx)+"s"),
			Minted: w.readU(scid, "minted") - m0, Challenged: c.Challenge})
	}
	for k, o := range out {
		c := in.Claims[k]
		switch {
		case c.Challenge && c.Reject && (o.Status != 3 || o.Minted != 0):
			t.Fatalf("%s: a challenged over-claim ended status %d minted %d, want rejected (3) and nothing minted", o.Name, o.Status, o.Minted)
		case !c.Challenge && (o.Status != 2 || o.Minted != c.K*w.readU(scid, "reward")):
			t.Fatalf("%s: an unchallenged claim ended status %d minted %d, want finalized (2) and k x reward", o.Name, o.Status, o.Minted)
		}
	}
	at4Conserve(w, scid, 0, "j1", "j2")
	ws2WriteJSON(t, "GT_WATCH_DRILL_OUT", map[string]interface{}{"claims": out, "source": "gametheory/contracts/r34/gt_attest_v4.bas (v4)"})
}
