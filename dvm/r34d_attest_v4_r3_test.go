package dvm

// R34d gt_attest v4, audit round 3 (AUD-ATT4-R3-01..04): the auditor's PoCs (TestR34CAuditAttestR3SelfJuryRecoversPool,
// TestR34CAuditAttestR3DeadRzKey) turned into regressions. Each regression runs its check on the current source (it
// must hold) and on a planted mutant that restores the defect (the same check must report it).

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// at4R3Case is one AUD-ATT4-R3-01 scenario: m claimant Sybil challengers (in the watcher's block before it, or in the
// next block when late), a claimant juror J of weight jstake that votes the TRUTH (coherent), optionally a claimant
// juror Jw that votes the lie and a claimant juror Ju that never reveals, an honest juror j1 (500,000), and optionally
// an outside juror o1 (200,000) that votes the lie. upheld flips the case: an HONEST claim, m+1 griefer challengers
// (chal is the griefer's too), the griefer's juror J votes the truth (uphold).
type at4R3Case struct {
	m            int
	jstake       uint64
	late, roles  bool
	outsideWrong bool
	upheld       bool
}

// at4R3SelfJury runs c on src. It returns the violations of the r34d bound (empty = it holds), the group loss L, the
// outside forfeit Cout and the stated floor (b - floor(b/2) on a rejection, lb - floor(lb/2) on an upheld claim).
// The group (claimant, or griefer) is charged conservatively: its deposits minus every DERO it got back, its jurors'
// pot shares and cuts, and every treasury increase of the claim (the owner may be the claimant).
func at4R3SelfJury(t *testing.T, src, tag string, c at4R3Case) (bad []string, loss, cout, floor uint64) {
	t.Helper()
	names := []string{"owner", "miner", "chal", "j1", "o1", "other", "J", "Jw", "Ju"}
	syb := r33Names("s", c.m)
	w := gtNew(t, append(names, syb...)...)
	w.at(100)
	scid := at4R2Install(t, w, src, tag)
	b := 10 * gtBond
	stake := map[string]uint64{"j1": 500000, "J": c.jstake}
	if c.roles {
		stake["Jw"], stake["Ju"] = 200000, 200000
	}
	if c.outsideWrong {
		stake["o1"] = 200000
	}
	for n, v := range stake {
		w.must(scid, "Stake", n, v, nil)
	}
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 990), gtU("upto", 999), gtU("k", 10))
	w.at(1050)
	if c.late {
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
		w.at(1051)
	}
	for _, n := range syb {
		w.must(scid, "Challenge", n, b, nil, gtU("i", 0))
	}
	if !c.late {
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", 0))
	}
	truth := uint64(0) // a false claim: the truth is reject (0)
	if c.upheld {
		truth = 1
	}
	votes := map[string]uint64{"j1": truth, "J": truth}
	if c.roles {
		votes["Jw"] = 1 - truth
	}
	if c.outsideWrong {
		votes["o1"] = 1 - truth
	}
	for n := range stake {
		v, ok := votes[n]
		if !ok {
			v = truth // Ju commits the truth and never reveals
		}
		w.vote4(scid, 0, n, v, "s"+n)
	}
	w.at(1000 + at3Window + at3Commitw + 1)
	for n, v := range votes {
		w.must(scid, "RevealVote", n, 0, nil, gtU("i", 0), gtU("vote", v), gtS("salt", "s"+n))
	}
	tr0 := w.readU(scid, "treasury")
	w.at(1000 + at3Window + at3Commitw + at3Revealw + 1)
	w.must(scid, "Finalize", "other", 0, nil, gtU("i", 0))
	want := uint64(3)
	if c.upheld {
		want = 2
	}
	if w.readU(scid, "c0s") != want {
		return []string{fmt.Sprintf("status %d, want %d", w.readU(scid, "c0s"), want)}, 0, 0, 0
	}
	pull := func(n string) uint64 {
		o := w.readU(scid, "owed")
		w.must(scid, "ClaimChallenger", n, 0, nil, gtU("i", 0))
		return o - w.readU(scid, "owed")
	}
	var back uint64
	for _, n := range syb {
		back += pull(n)
	}
	watcher := pull("chal")
	group := map[string]bool{"J": true, "Jw": true, "Ju": true}
	var gpay, gcut uint64
	for n, v := range stake {
		p0 := w.readU(scid, "c0paid")
		w.must(scid, "ClaimJuror", n, 0, nil, gtU("i", 0))
		pay := w.readU(scid, "c0paid") - p0
		cut := v - w.stakeOf(scid, n)
		if group[n] {
			gpay, gcut = gpay+pay, gcut+cut
		} else {
			cout += cut
		}
	}
	at4Conserve(w, scid, 0, "j1", "o1", "J", "Jw", "Ju")
	dtr := w.readU(scid, "treasury") - tr0
	n := uint64(c.m) + 1
	if c.upheld {
		// the griefer group: every challenger (chal too) and J; the honest claimant got b + floor(lb/2) + MAT
		lb := n * b
		floor = lb - lb/2
		dep := lb
		loss = dep - back - watcher - gpay + gcut - dtr
	} else {
		floor = b - b/2
		dep := b + uint64(c.m)*b
		loss = dep - back - gpay + gcut - dtr
	}
	if loss+cout < floor {
		bad = append(bad, fmt.Sprintf("group loss %d + outside forfeit %d below the stated floor %d", loss, cout, floor))
	}
	t.Logf("%s %+v: group loss %d (%.2f %% of b; self-juror pay %d, cuts %d, treasury +%d), outside forfeit %d, floor %d; watcher due %d",
		tag, c, loss, 100*float64(loss)/float64(b), gpay, gcut, dtr, cout, floor, watcher)
	return bad, loss, cout, floor
}

// at4R3PotMutant plants the pre-r34d rule on src: on a rejection the loser part b - floor(b/2) goes to the coherent
// jurors' pot again (pool), and the last juror's sweep adds the pool to the treasury.
func at4R3PotMutant(t *testing.T, src string) string {
	t.Helper()
	pairs := [][2]string{
		{"420 STORE(\"burned\", LOAD(\"burned\") + b - fb * f - each * n)\n422 STORE(p + \"pot\", (LOAD(p + \"cw\") - no) * LOAD(\"slash\") / 100)\n",
			"420 STORE(\"burned\", LOAD(\"burned\") + half - fb * f - each * n)\n421 STORE(p + \"pool\", b - half)\n422 STORE(p + \"pot\", b - half + (LOAD(p + \"cw\") - no) * LOAD(\"slash\") / 100)\n"},
		{"420 STORE(\"treasury\", LOAD(\"treasury\") + LOAD(p + \"cuts\") - LOAD(p + \"paid\"))\n",
			"420 STORE(\"treasury\", LOAD(\"treasury\") + LOAD(p + \"pool\") + LOAD(p + \"cuts\") - LOAD(p + \"paid\"))\n"},
	}
	for _, p := range pairs {
		if strings.Count(src, p[0]) != 1 {
			t.Fatalf("SELFJURY: mutant anchor not found: %q", p[0])
		}
		src = strings.Replace(src, p[0], p[1], 1)
	}
	return src
}

// AUD-ATT4-R3-01 (medium): a claimant-owned juror that votes the truth on its own false claim is coherent, so before
// r34d it took back the juror pool b - floor(b/2) and a caught false claim cost only 0.53 % .. 25.27 % of b (the
// auditor's measurements, reproduced on the mutant below). r34d burns the loser part of the bond (Finalize lines 320
// and 420) and pays coherent jurors only from the forfeited escrow (pot = floor((cw - cwin) * slash / 100)). The bound
// that now holds, whatever roles the claimant owns (challengers in any block, coherent, incoherent and unrevealed
// jurors, the owner's treasury): group loss >= b - floor(b/2) - Cout, Cout = the forfeits of jurors OUTSIDE the group
// (0 when every outside juror reveals the truth). The same holds for a griefer on an upheld claim with lb - floor(lb/2).
func TestR34DAttestV4R3SelfJuryBound(t *testing.T) {
	src := at4Code(t)
	cases := []at4R3Case{
		{m: 0, jstake: 5000000}, {m: 9, jstake: 5000000}, {m: 99, jstake: 1000000000}, {m: 99, jstake: 1000000000, late: true},
		{m: 9, jstake: 5000000, roles: true}, {m: 99, jstake: 1000000000, roles: true, outsideWrong: true},
		{m: 3, jstake: 1000000000, upheld: true}, {m: 3, jstake: 1000000000, upheld: true, roles: true, outsideWrong: true},
	}
	for _, c := range cases {
		bad, loss, cout, floor := at4R3SelfJury(t, src, "gt_attest_v4", c)
		if len(bad) != 0 {
			t.Fatalf("SELFJURY %+v: %v", c, bad)
		}
		if cout == 0 && loss < floor {
			t.Fatalf("SELFJURY %+v: loss %d below %d with no outside forfeit", c, loss, floor)
		}
	}
	// the planted pre-fix rule (loser bond part back in the jurors' pot) must be reported by the same check
	mut := at4R3PotMutant(t, src)
	caught := 0
	for _, c := range cases[:4] {
		if bad, _, _, _ := at4R3SelfJury(t, mut, "mut", c); len(bad) != 0 {
			caught++
		}
	}
	if caught < 3 { // m = 0 is above the bound even on the mutant (the auditor's own first case: 54.55 % of b)
		t.Fatalf("SELFJURY: the pool-to-pot mutant was reported in %d of the 3 Sybil cases (the regression cannot see the finding)", caught)
	}
	t.Logf("AUD-ATT4-R3-01 fixed: every case holds group loss + outside forfeit >= the floor; the pool-to-pot mutant reported in %d/4 cases", caught)
}

// AUD-ATT4-R3-02 (info): c<i>rz was written on the D-GT-41 restart and read by nothing. r34d removes the STORE; the
// restart is visible as c<i>rc plus the new claim's g == 0. The check runs on the source and on a mutant that puts it
// back.
func at4R3RestartKeys(t *testing.T, src, tag string) []string {
	t.Helper()
	w := gtNew(t, "owner", "miner", "chal", "other")
	w.at(100)
	scid := at4R2Install(t, w, src, tag)
	b := gtBond
	w.at(1000)
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 999), gtU("upto", 999), gtU("k", 1))
	for i := uint64(0); i < 8; i++ {
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", i))
		w.at(w.readU(scid, fmt.Sprintf("c%dh", i)) + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", i)) // juror-less tie
		dep := w.readU(scid, fmt.Sprintf("c%db", i)) + b
		if i == 7 {
			dep = b // the restart (D-GT-41)
		}
		w.must(scid, "ReClaim", "miner", dep, nil, gtU("i", i))
		w.at(w.s.height + 1)
	}
	var bad []string
	if w.readU(scid, "c8g") != 0 || w.readU(scid, "c7rc") != 8 || w.readU(scid, "c8b") != b {
		bad = append(bad, "the restart is not visible as c7rc = 8 + c8g = 0 + c8b = cb")
	}
	for i := 0; i <= 8; i++ {
		if w.vExists(scid, fmt.Sprintf("c%drz", i)) {
			bad = append(bad, fmt.Sprintf("dead key c%drz written", i))
		}
	}
	return bad
}

func TestR34DAttestV4R3NoDeadRzKey(t *testing.T) {
	src := at4Code(t)
	if strings.Contains(src, `"rz"`) {
		t.Fatalf("NORZ: the source still names \"rz\"")
	}
	if bad := at4R3RestartKeys(t, src, "gt_attest_v4"); len(bad) != 0 {
		t.Fatalf("NORZ: %v", bad)
	}
	anchor := "210 STORE(p + \"rc\", LOAD(\"nc\"))\n230 IF mk("
	if strings.Count(src, anchor) != 1 {
		t.Fatalf("NORZ: ReClaim restart lines 210/230 not found")
	}
	mut := strings.Replace(src, anchor, "210 STORE(p + \"rc\", LOAD(\"nc\"))\n220 STORE(p + \"rz\", 1)\n230 IF mk(", 1)
	if bad := at4R3RestartKeys(t, mut, "mut"); len(bad) == 0 {
		t.Fatalf("NORZ: the mutant that writes c<i>rz passed the check")
	}
	t.Logf("AUD-ATT4-R3-02 fixed: no c<i>rz after the D-GT-41 restart (c7rc = 8, c8g = 0); the mutant is reported")
}

// at4R3FinalizeGas: the compute gas of a juror-less Finalize (tie) of a claim with n challengers.
func at4R3FinalizeGas(t *testing.T, n int) uint64 {
	t.Helper()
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
	if err != nil || w.readU(scid, "c0s") != 4 {
		t.Fatalf("Finalize with %d challengers: %v (status %d)", n, err, w.readU(scid, "c0s"))
	}
	return gc
}

func at4R3Commas(v uint64) string {
	s := fmt.Sprint(v)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// at4R3GasStated: the sidecar states the measured figure (and not the old one).
func at4R3GasStated(side string, g1, g100 uint64) []string {
	var bad []string
	if g1 != g100 {
		bad = append(bad, fmt.Sprintf("Finalize gas not flat: %d vs %d", g1, g100))
	}
	if !strings.Contains(side, "Finalize compute gas "+at4R3Commas(g1)+" with 1 and with 100 challengers") {
		bad = append(bad, "the sidecar does not state the measured Finalize compute gas "+at4R3Commas(g1))
	}
	if strings.Contains(side, "compute gas 503,800") {
		bad = append(bad, "the sidecar still states compute gas 503,800")
	}
	return bad
}

// AUD-ATT4-R3-03 (info): the sidecar stated 503,800 for the Finalize compute gas; the measurement is the source of the
// figure now (r34d: 468,400 after the round-3 change dropped two STOREs from the tie path). A sidecar carrying the old
// number is reported.
func TestR34DAttestV4R3FinalizeGasStated(t *testing.T) {
	b, err := os.ReadFile("../gametheory/contracts/r34/gt_attest_v4.md")
	if err != nil {
		t.Fatalf("sidecar: %v", err)
	}
	side := string(b)
	g1, g100 := at4R3FinalizeGas(t, 1), at4R3FinalizeGas(t, 100)
	if bad := at4R3GasStated(side, g1, g100); len(bad) != 0 {
		t.Fatalf("GASSTATED: %v", bad)
	}
	old := strings.Replace(side, "Finalize compute gas "+at4R3Commas(g1), "Finalize compute gas 503,800", 1)
	if bad := at4R3GasStated(old, g1, g100); len(bad) == 0 {
		t.Fatalf("GASSTATED: a sidecar with the old figure passed the check")
	}
	t.Logf("AUD-ATT4-R3-03 fixed: Finalize compute gas measured %d with 1 and %d with 100 challengers, as stated in the sidecar", g1, g100)
}

// at4R3Fresh checks the AUD-ATT4-R3-04 rule on src: Claim refuses a range whose upto is more than maxage (50,000)
// blocks old and takes one exactly maxage old; ReClaim of an undecided claim is refused after h + window + commitw +
// 11 * revealw (the settle-for timeout) and taken at it. Returns the violations.
func at4R3Fresh(t *testing.T, src, tag string) []string {
	t.Helper()
	w := gtNew(t, "owner", "miner", "chal", "other")
	w.at(100)
	scid := at4R2Install(t, w, src, tag)
	var bad []string
	if w.readU(scid, "maxage") != 50000 {
		bad = append(bad, fmt.Sprintf("maxage %d, want 50000", w.readU(scid, "maxage")))
	}
	b := gtBond
	w.at(60000)
	if err := w.call(scid, "Claim", "miner", b, nil, gtU("from", 9999), gtU("upto", 9999), gtU("k", 1)); err == nil {
		bad = append(bad, "a claim of a range 50,001 blocks old was accepted")
	}
	w.must(scid, "Claim", "miner", b, nil, gtU("from", 10000), gtU("upto", 10000), gtU("k", 1)) // exactly maxage old
	h := w.readU(scid, "c0h")
	for i, late := range []bool{true, false} {
		ci := uint64(i)
		if i == 1 {
			w.at(70000)
			w.must(scid, "Claim", "miner", b, nil, gtU("from", 69990), gtU("upto", 69990), gtU("k", 1))
			ci = w.readU(scid, "nc") - 1
			h = w.readU(scid, fmt.Sprintf("c%dh", ci))
		}
		w.must(scid, "Challenge", "chal", b, nil, gtU("i", ci))
		w.at(h + at3Window + at3Commitw + at3Revealw + 1)
		w.must(scid, "Finalize", "other", 0, nil, gtU("i", ci)) // juror-less tie
		dl := h + at3Window + at3Commitw + 11*at3Revealw
		dep := w.readU(scid, fmt.Sprintf("c%db", ci)) + b
		if late {
			w.at(dl + 1)
			if err := w.call(scid, "ReClaim", "miner", dep, nil, gtU("i", ci)); err == nil {
				bad = append(bad, "ReClaim accepted after h + window + commitw + 11 * revealw")
			}
		} else {
			w.at(dl)
			if err := w.call(scid, "ReClaim", "miner", dep, nil, gtU("i", ci)); err != nil {
				bad = append(bad, "ReClaim refused at the deadline: "+err.Error())
			}
		}
	}
	return bad
}

// AUD-ATT4-R3-04 (info, PLAUSIBLE): claims had no freshness bound and ReClaim no deadline, so a watcher had to check
// any range at any age. r34d: Claim line 75 refuses BLOCK_HEIGHT() - upto > maxage (Initialize line 151, 50,000
// blocks, frozen at install), ReClaim line 65 refuses after h + window + commitw + 11 * revealw. Both guard mutants
// are reported.
func TestR34DAttestV4R3Freshness(t *testing.T) {
	src := at4Code(t)
	if bad := at4R3Fresh(t, src, "gt_attest_v4"); len(bad) != 0 {
		t.Fatalf("FRESH: %v", bad)
	}
	for _, g := range []string{
		"75 IF BLOCK_HEIGHT() - upto > LOAD(\"maxage\") THEN GOTO 900\n",
		"65 IF BLOCK_HEIGHT() > LOAD(p + \"h\") + LOAD(\"window\") + LOAD(\"commitw\") + 11 * LOAD(\"revealw\") THEN GOTO 900\n",
	} {
		if strings.Count(src, g) != 1 {
			t.Fatalf("FRESH: guard not found: %q", g)
		}
		if bad := at4R3Fresh(t, strings.Replace(src, g, "", 1), "mut"); len(bad) == 0 {
			t.Fatalf("FRESH: the mutant without %q passed the check", strings.TrimSpace(g))
		}
	}
	t.Logf("AUD-ATT4-R3-04 fixed: a claim older than maxage = 50000 refused, exactly maxage accepted; ReClaim refused after the settle-for timeout, accepted at it; 2/2 guard mutants reported")
}
