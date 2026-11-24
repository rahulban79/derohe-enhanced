package dvm

// R34c gt_attest v4, independent audit round 2 (AUD-ATT4-R2-01..04): the auditor's PoCs (dvm/r34c_audit_attest_r2_test.go,
// not committed by the auditor) turned into regressions on the FIXED v4 source (gametheory/contracts/r34/gt_attest_v4.bas;
// notes in r34/gt_attest_v4.md, "Audit round 2"). D-21 NON-CONSENSUS: contract source and tests only. GT_ATTEST_V4_SRC
// (see at4Code) lets the mutation KAT harness/kat/test_gt_attest_v4_r34.py plant one defect per run; each assertion
// message starts with the tag the KAT looks for. Each test also plants its own source mutant (the defect the finding
// names) and requires the same check to report it: a check that cannot see the defect is not a regression.
//
//   AUD-ATT4-R2-01  TestR34CAttestV4R2SameBlockFrontRun  the reserve fb is split over the challengers of the FIRST block
//   AUD-ATT4-R2-02  TestR34CAttestV4R2MinFromBounded     SetMinFrom(h) needs h <= BLOCK_HEIGHT(); Freeze needs minfrom >= 1
//   AUD-ATT4-R2-03  TestR34CAttestV4R2SidecarEachFormula the sidecar states the due the code pays
//   AUD-ATT4-R2-04  TestR34CAttestV4R2NoDeadIncKey       c<i>inc is no longer written (no reader existed)

import (
	"math"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// at4R2Install installs src (the v4 source or a mutant), sets minfrom 1 and freezes it.
func at4R2Install(t *testing.T, w *gtWorld, src, tag string) crypto.Hash {
	t.Helper()
	scid, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install %s: %v", tag, err)
	}
	w.owners[scid] = tag
	w.must(scid, "SetMinFrom", "owner", 0, nil, gtU("h", 1))
	w.must(scid, "Freeze", "owner", 0, nil)
	return scid
}

// at4R2FrontRun runs the AUD-ATT4-R2-01 scenario on src: claim 0 (false, b = 10 bonds) at 1000; at height 1050 three
// claimant Sybils s0, s1, s2 execute BEFORE the honest watcher chal (a fee-priority front-run in one block); s3
// challenges one block later; j1 rejects, and so does J, a juror the claimant owns (AUD-ATT4-R3-01). It returns the violations of the round-2 rule (empty = the rule holds) and
// the watcher's pulled due (measured as the fall of owed when it pulls).
func at4R2FrontRun(t *testing.T, src, tag string) ([]string, *gtWorld, crypto.Hash, uint64) {
	t.Helper()
	w := gtNew(t, "owner", "miner", "chal", "j1", "other", "s0", "s1", "s2", "s3", "J")
	w.at(100)
	scid := at4R2Install(t, w, src, tag)
	b := 10 * gtBond
	w.must(scid, "Stake", "j1", 500000, nil)
	w.must(scid, "Stake", "J", 500000, nil)
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10)) // false claim
	w.at(1050)
	for _, n := range []string{"s0", "s1", "s2", "chal"} {
		w.must(scid, "Challenge", n, b, nil, gtU("i", 0))
	}
	w.at(1051)
	w.must(scid, "Challenge", "s3", b, nil, gtU("i", 0))
	w.vote4(scid, 0, "j1", 0, "n")
	w.vote4(scid, 0, "J", 0, "J")
	w.at(1000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j1", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "n"))
	w.must(scid, "RevealVote", "J", 0, nil, gtU("i", 0), gtU("vote", 0), gtS("salt", "J"))
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	var bad []string
	if w.readU(scid, "c0s") != 3 {
		bad = append(bad, "not rejected")
		return bad, w, scid, 0
	}
	half := b / 2
	fb := half / 2 / 4          // the reserve, split over the 4 challengers of the first block (height 1050)
	each := (half - half/2) / 5 // the rest, over all 5
	if n0, ok := w.vOptU(scid, "c0n0"); !ok || n0 != 4 {
		bad = append(bad, "c0n0 is not 4 (the challengers of the first block)")
	}
	if h0, ok := w.vOptU(scid, "c0h0"); !ok || h0 != 1050 {
		bad = append(bad, "c0h0 is not the first challenge height 1050")
	}
	if w.readU(scid, "c0xf") != fb || w.readU(scid, "c0xr") != b+each || w.readU(scid, "owed") != 5*(b+each)+4*fb {
		bad = append(bad, "xf / xr / owed differ from fb = floor(floor(b/2)/2 / n0), cb + floor((floor(b/2) - floor(b/2)/2) / n)")
	}
	o := w.readU(scid, "owed")
	w.must(scid, "ClaimChallenger", "chal", 0, nil, gtU("i", 0))
	got := o - w.readU(scid, "owed")
	if got != b+each+fb {
		bad = append(bad, "the front-run watcher's due is not cb + each + fb (it lost its share of the reserve)")
	}
	o = w.readU(scid, "owed")
	w.must(scid, "ClaimChallenger", "s3", 0, nil, gtU("i", 0))
	if o-w.readU(scid, "owed") != b+each {
		bad = append(bad, "a later-block challenger got a share of the reserve")
	}
	return bad, w, scid, got
}

// AUD-ATT4-R2-01: under fee-priority ordering the first EXECUTED challenge of a block is not the first submitted, so
// v4 no longer gives the reserve fb = floor(floor(b/2)/2) to slot 0 alone: every challenger whose Challenge executes at
// the same BLOCK_HEIGHT as the first one (c<i>h0; their count c<i>n0) gets floor(fb / n0). A claimant that front-runs
// the honest watcher with m Sybils in its block now takes m/(m+1) of fb, not all of it, and pays a deposit per Sybil.
// Before the fix (the planted mutant: n0 frozen at 1 = slot 0 only) the watcher got cb + each only.
func TestR34CAttestV4R2SameBlockFrontRun(t *testing.T) {
	src := at4Code(t)
	bad, w, scid, got := at4R2FrontRun(t, src, "gt_attest_v4")
	if len(bad) != 0 {
		t.Fatalf("FRONTRUN: %v", bad)
	}
	b := 10 * gtBond
	half := b / 2
	fb := half / 2 / 4
	each := (half - half/2) / 5
	w.deroIs("chal", b+each+fb)
	w.deroIs("s3", b+each)
	for _, n := range []string{"s0", "s1", "s2"} {
		w.must(scid, "ClaimChallenger", n, 0, nil, gtU("i", 0))
		w.deroIs(n, b+each+fb) // slot 0 earns nothing over the watcher inside the block
	}
	p0 := w.readU(scid, "c0paid")
	w.must(scid, "ClaimJuror", "J", 0, nil, gtU("i", 0))
	jpay := w.readU(scid, "c0paid") - p0
	w.must(scid, "ClaimJuror", "j1", 0, nil, gtU("i", 0))
	if w.readU(scid, "owed") != 0 {
		t.Fatalf("FRONTRUN: owed %d after every pull", w.readU(scid, "owed"))
	}
	at4Conserve(w, scid, 0, "j1", "J")
	// claimant b + 4 Sybil deposits (s0..s3) - what came back, the coherent self-juror J's pay included
	groupLoss := b + 4*b - 3*(b+each+fb) - (b + each) - jpay
	if groupLoss < b-half {
		t.Fatalf("FRONTRUN: claimant group loss %d below b - floor(b/2) = %d", groupLoss, b-half)
	}
	// the planted pre-fix rule (n0 stays 1: the reserve to slot 0 alone) must be reported by the same check
	mut := strings.Replace(src, `150 IF BLOCK_HEIGHT() != LOAD(p + "h0") THEN GOTO 160`, `150 IF n > 0 THEN GOTO 160`, 1)
	if mut == src {
		t.Fatalf("FRONTRUN: line 150 not found in the source")
	}
	mbad, _, _, mgot := at4R2FrontRun(t, mut, "mut")
	if len(mbad) == 0 {
		t.Fatalf("FRONTRUN: the slot-0-only mutant passed the check (the regression cannot see the finding)")
	}
	t.Logf("AUD-ATT4-R2-01 fixed: 3 claimant Sybils executed before the watcher in its block: watcher due %d = cb + each %d + fb %d "+
		"(profit %d; slot-0-only rule: %d, profit %d); later-block challenger cb + each; claimant group loss %d >= b - floor(b/2) = %d; "+
		"mutant caught: %v", got, each, fb, got-b, mgot, mgot-b, groupLoss, b-half, mbad)
}

// at4R2MinFrom checks the AUD-ATT4-R2-02 rule on src: at install height 100 Freeze refuses minfrom == 0,
// SetMinFrom refuses h > BLOCK_HEIGHT() (2^64-1 and 101), takes h = 100; after Freeze a range at or above minfrom is
// claimable once the chain passes it (the deployment cannot be frozen dead). Returns the violations.
func at4R2MinFrom(t *testing.T, src, tag string) []string {
	t.Helper()
	w := gtNew(t, "owner", "miner", "j1", "other")
	w.at(100)
	scid, _, _, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install %s: %v", tag, err)
	}
	w.owners[scid] = tag
	var bad []string
	if w.call(scid, "Freeze", "owner", 0, nil) == nil {
		return append(bad, "Freeze accepted minfrom == 0 (the cutover left to tooling)")
	}
	for _, h := range []uint64{math.MaxUint64, 101} {
		if w.call(scid, "SetMinFrom", "owner", 0, nil, gtU("h", h)) == nil {
			return append(bad, "SetMinFrom accepted h above BLOCK_HEIGHT()")
		}
	}
	w.must(scid, "SetMinFrom", "owner", 0, nil, gtU("h", 100))
	w.must(scid, "Freeze", "owner", 0, nil)
	if w.readU(scid, "minfrom") != 100 {
		bad = append(bad, "minfrom not stored")
	}
	w.at(5000)
	if w.call(scid, "Claim", "miner", gtBond, nil, gtU("from", 99), gtU("upto", 99), gtU("k", 1)) == nil {
		bad = append(bad, "Claim below minfrom accepted")
	}
	if err := w.call(scid, "Claim", "miner", gtBond, nil, gtU("from", 100), gtU("upto", 100), gtU("k", 1)); err != nil {
		bad = append(bad, "a Claim at minfrom was refused: the deployment is dead")
	}
	w.must(scid, "Stake", "j1", 200000, nil)
	w.must(scid, "Unstake", "j1", 0, nil, gtU("amount", 200000))
	return bad
}

// AUD-ATT4-R2-02: SetMinFrom(h) refuses h > BLOCK_HEIGHT() (a cutover is one past a range already attested, so it is
// never above the current height), and Freeze refuses minfrom == 0, so the owner can neither freeze a v4 that refuses
// every Claim for ever nor freeze one with the cutover forgotten (a deployment without a predecessor sets 1). Each
// guard is removed in turn (planted mutant) and the same check must report it.
func TestR34CAttestV4R2MinFromBounded(t *testing.T) {
	src := at4Code(t)
	if bad := at4R2MinFrom(t, src, "gt_attest_v4"); len(bad) != 0 {
		t.Fatalf("MINFROM2: %v", bad)
	}
	caught := 0
	for _, m := range [][2]string{
		{"37 IF h > BLOCK_HEIGHT() THEN GOTO 900\n", ""},
		{"19 IF LOAD(\"minfrom\") == 0 THEN GOTO 900\n", ""},
	} {
		mut := strings.Replace(src, m[0], m[1], 1)
		if mut == src {
			t.Fatalf("MINFROM2: guard %q not found", m[0])
		}
		if len(at4R2MinFrom(t, mut, "mut")) == 0 {
			t.Fatalf("MINFROM2: the mutant without %q passed the check", strings.TrimSpace(m[0]))
		}
		caught++
	}
	t.Logf("AUD-ATT4-R2-02 fixed: SetMinFrom(2^64-1) and SetMinFrom(height+1) refused, Freeze refused at minfrom 0; a claim at "+
		"minfrom accepted after Freeze; stakes withdrawable; %d/2 guard mutants caught", caught)
}

// AUD-ATT4-R2-03: the sidecar states the rejected-claim due the code pays: every challenger cb + floor((floor(b/2) -
// floor(b/2)/2) / n), the first-block challengers also floor(floor(b/2)/2 / n0). The stale v3 formula cb + floor(b/2 / n)
// is no longer given as v4's due.
func TestR34CAttestV4R2SidecarEachFormula(t *testing.T) {
	w, scid := at4Ready(t, "c2")
	b := at4R1Reject(t, w, scid, "chal", "c2") // one block: n = n0 = 2
	half := b / 2
	code := b + (half-half/2)/2
	fb := half / 2 / 2
	if w.readU(scid, "c0xr") != code || w.readU(scid, "c0xf") != fb {
		t.Fatalf("SIDECAR: xr %d xf %d, want %d %d", w.readU(scid, "c0xr"), w.readU(scid, "c0xf"), code, fb)
	}
	w.must(scid, "ClaimChallenger", "c2", 0, nil, gtU("i", 0))
	w.deroIs("c2", code+fb)
	md, err := os.ReadFile("../gametheory/contracts/r34/gt_attest_v4.md")
	if err != nil {
		t.Fatalf("SIDECAR: %v", err)
	}
	doc := string(md)
	for _, need := range []string{"`each = floor((floor(b/2) - fb0) / n)`", "`fb0 = floor(floor(b/2) / 2)`", "`floor(fb0 / n0)`"} {
		if !strings.Contains(doc, need) {
			t.Fatalf("SIDECAR: the sidecar does not state %s", need)
		}
	}
	for _, stale := range []string{"`each = floor(b/2 / n)`", "each challenger is owed `cb + floor(b/2 / n)`"} {
		if strings.Contains(doc, stale) {
			t.Fatalf("SIDECAR: the sidecar still states the stale due %s", stale)
		}
	}
	t.Logf("AUD-ATT4-R2-03 fixed: slot-1 due %d + first-block reserve share %d (code) as stated in the sidecar", code, fb)
}

// AUD-ATT4-R2-04: c<i>inc was written on every disputed Finalize and read by no code and no tool; v4 no longer stores it.
// The three outcomes (tie, upheld, rejected) run and no c<i>inc exists; the source holds no "inc" key.
func TestR34CAttestV4R2NoDeadIncKey(t *testing.T) {
	if strings.Contains(at4Code(t), `"inc"`) {
		t.Fatalf("NOINC: the source still names the key \"inc\"")
	}
	w, scid := at4Ready(t)
	b := at4R1Reject(t, w, scid, "chal") // claim 0 rejected
	if w.vExists(scid, "c0inc") {
		t.Fatalf("NOINC: c0inc written on a rejection")
	}
	w.must(scid, "Stake", "j2", 500000, nil)
	w.at(3000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 2990), gtU("upto", 2999), gtU("k", 10)) // claim 1: upheld
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 1))
	w.vote4(scid, 1, "j2", 1, "y")
	w.at(3000 + at3Window + at3Commitw + 1)
	w.must(scid, "RevealVote", "j2", 0, nil, gtU("i", 1), gtU("vote", 1), gtS("salt", "y"))
	w.at(3000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 1))
	if w.readU(scid, "c1s") != 2 || w.vExists(scid, "c1inc") {
		t.Fatalf("NOINC: claim 1 status %d, c1inc written %v", w.readU(scid, "c1s"), w.vExists(scid, "c1inc"))
	}
	w.at(5000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 4990), gtU("upto", 4999), gtU("k", 10)) // claim 2: no reveal = undecided
	w.must(scid, "Challenge", "chal", b, nil, gtU("i", 2))
	w.at(5000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 2))
	if w.readU(scid, "c2s") != 4 || w.vExists(scid, "c2inc") {
		t.Fatalf("NOINC: claim 2 status %d, c2inc written %v", w.readU(scid, "c2s"), w.vExists(scid, "c2inc"))
	}
	t.Logf("AUD-ATT4-R2-04 fixed: no c<i>inc after a rejection, an upheld and an undecided Finalize")
}
